# censcan

Central security scanning for the `kere-sifon` repos. Each repo carries a three-line caller;
everything else (which scans run, the scanner versions, the gates, the exceptions) lives here.

```
repo push / PR
   │  .github/workflows/security-scan.yml  (thin caller, added by the enroll job)
   ▼
censcan scan.yml  (runs on the ARC scale set in the home k8s cluster)
   ├─ detect   reads the repo's files + .scan-profile.yml + policy.yml → scan plan
   ├─ scan     one parallel job per scan type in the plan
   └─ report   merge → gate → S3 (ci-triage) → ntfy → pass/fail
                              │
                              ▼
          s3://<bucket>/<prefix/>kere-sifon__<repo>/<sha>/trivy.json, semgrep.json, …
                              │
                              ▼
          ci-triage MCP (list_findings / triage_findings / get_scan_summary, sha="latest")
```

## How the scan type is chosen

| Repo contains | Scan | Tool |
|---|---|---|
| anything (always, can't be skipped) | `secrets` | gitleaks (current files), values redacted |
| source code | `sast` | Semgrep: `p/default` + `p/owasp-top-ten`, plus packs per language/dependency (`semgrep_*` in `policy.yml`) |
| lockfiles / manifests | `sca` | Trivy fs |
| Terraform, Dockerfile, k8s manifests, Helm, Kustomize, CloudFormation, Bicep | `iac` | Trivy config |
| a root `Dockerfile` (or `dockerfiles:` in `.scan-profile.yml`) | `image` | builds it in the scan job (never pushed), Trivy image |
| an image ref (`image:` or the `image-ref` input) | `container` | Trivy image from the registry |
| `dast_target:` in `.scan-profile.yml` or the `dast-target` input | `dast` | OWASP ZAP baseline (passive) |
| ansible.cfg, roles, playbooks | `ansible` | ansible-lint |

Weekly, `censcan-history-scan` checks **every commit on every branch** of every repo for secrets
(gitleaks git mode). Report-only, with ntfy: the fix for a secret in history is rotating it.

The plan and the reason for each scan show at the top of every run's summary.
`scans:` as a workflow input limits a run to some scan types, e.g. a post-deploy `dast` job.
A Dockerfile that can't be built without build args or secrets gives a non-blocking
`image-build-failed` finding; set `image_scan: false` for that repo or list the Dockerfiles that do build.

## Policy, modes and exceptions

- `policy.yml` sets the blocking severities per scan type, the ntfy threshold, scanner settings,
  and per-repo mode overrides.
- **enforce** (the default) fails the scan until it passes: a finding at a blocking severity,
  an expired exception, or a planned scan that produced no output (e.g. a scanner crashed)
  all fail it. The only ways through are fixing the finding or adding an exception.
- **audit** reports and never fails. Only `policy.yml` can put a repo in audit (under `repos:`);
  a repo's own `.scan-profile.yml` can tighten to enforce but can't relax itself.
- `disabled:` in `policy.yml` is the off switch: a listed repo skips every scan and passes at once,
  so its pipeline carries on, and the enroll job leaves it alone. Remove the line to turn scanning back on.
- `exceptions.yml` accepts specific findings. Each needs `id`, `reason`, `owner`, `expires`.
  Expired entries stop matching and block in enforce mode.

## ci-triage hand-off

Results land in the same bucket and layout `mcp-triage` reads (`scan_reader.py`):
all Trivy runs merged into one `trivy.json`, plus `semgrep.json`. `gitleaks.json`,
`ansible-lint.json` and `verdict.json` are stored alongside for later use; ci-triage ignores
them today. `SCAN_RESULTS_S3_PREFIX` must match on both sides.

## Setup (once)

Settings live in `config.yml` in this repo, not in org variables: GitHub Free doesn't share
org variables or secrets with private repos. Private repos need no secrets at all; the AWS
role is assumed via OIDC, and its trust policy only accepts kere-sifon repos.

1. **AWS role:** `cd terraform && terraform init && terraform apply -var bucket_name=<ci-triage bucket>`.
2. **Fill in `config.yml`:** `runner` (ARC scale set name), `s3_bucket` / `s3_prefix` /
   `aws_region` (same as the ci-triage MCP server), `aws_role_arn` (terraform output), `ntfy_url`.
3. **Push** this folder as public `kere-sifon/censcan` (callers check out its scripts without a token,
   and personal-account repos can only call a public reusable workflow).
4. **GitHub App for enroll** (org-owned, installed on all kere-sifon repos): Contents, Pull requests
   and Workflows read/write. Save its Client ID as the censcan **repo** variable `CENSCAN_APP_CLIENT_ID` and its
   private key as the **repo** secret `CENSCAN_APP_PRIVATE_KEY`.
5. **Check it:** censcan's own push runs `security-scan` against itself. Then run **censcan-enroll**
   by hand with `apply` unchecked and read the dry-run table, then once with `apply` ticked.

Optional repo-level secrets on a repo that needs them: `NTFY_TOKEN` (if the ntfy topic needs
auth), `CENSCAN_REGISTRY_USER` / `CENSCAN_REGISTRY_TOKEN` (private image pulls).

## Gating deploys

Every repo that deploys calls censcan as the first job of its deploy workflow, and the deploy job
`needs:` it (`templates/pipeline-gate.yml`). The deploy only runs after a clean scan: no blocking
findings under `policy.yml`. Repos without a deploy use the standalone caller (`templates/security-scan.yml`).

## Repo rules (scan "policy")

- **censcan is the only scanner.** Other scanners in workflows or a `.github/dependabot.yml` raise
  `other-scanner` findings (`other_scanners` in `policy.yml`).
- **Every deploy waits for censcan.** A workflow job that deploys (`deploy_patterns`) without depending
  on a censcan scan job, directly or via other jobs, raises `ungated-deploy` (`ungated_deploys`).

Both block in enforce mode, and both show in the weekly enroll table.

## Automation

- **New repos:** the weekly enroll job opens a PR adding the caller. Merge it and scanning starts.
- **Tool and policy changes** take effect everywhere on the next run, since callers track `@main`.
  Pin a caller to a tag (`scan.yml@v1` plus `censcan-ref: v1`) for a repo that needs stability.
- **Scanner versions** are pinned in `scripts/run-scan.sh` and checked against release checksums;
  third-party actions are pinned to commit SHAs.

## Limits

- GitHub only lets you *require* a workflow org-wide on Enterprise plans. Here, blocking comes
  from the run failing, from `needs:` in the repo's pipeline, and from required status checks
  (on GitHub Free those work for public repos only).
- `secrets` scans the checked-out tree, not git history.
- Repos under the personal `keresifon` account aren't covered by enroll; copy the caller in by hand.

## Local use

```bash
pip install -r requirements.txt pytest && python -m pytest -q tests
python scripts/detect.py --repo-root ~/homelab-k8s --policy policy.yml --repo kere-sifon/homelab-k8s
```
