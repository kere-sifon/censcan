# censcan

Central security scanning for the `kere-sifon` repos. Each repo carries a three-line caller;
everything else (which scans run, the scanner versions, the gates, the exceptions) lives here.

## At a glance

**Security scanning as a platform service.** censcan centralizes CI security for every repository
in the `kere-sifon` GitHub organization: one reusable workflow, one policy file, one set of pinned
scanner versions. Each repo opts in with a three-line caller; censcan reads the repo's contents,
selects the scans that apply, and blocks the deploy job until the scan passes. It gates **28
repositories**, including services that deploy to a self-hosted Kubernetes cluster, and its first
enforced rollout surfaced and drove fixes for critical and high findings, from vulnerable framework
versions to secrets in git history.

- **Picks the scans itself.** Reads each repo's files and runs only what applies: secrets
  (gitleaks), SAST (Semgrep, rulesets chosen per language and framework), dependencies, IaC,
  Ansible and built container images (Trivy), passive DAST (OWASP ZAP) and code quality
  (SonarQube Cloud). No per-repo config needed; an optional `.scan-profile.yml` can only add or
  narrow, never weaken.
- **A real gate, not a report.** Deploy jobs `needs:` the scan, so a blocking finding stops the
  release. Blocking severities are set per scan type in one `policy.yml`; repos default to enforce.
- **Exceptions that expire.** Accepted findings live in `exceptions.yml` with an owner, a reason and
  an expiry date. An expired exception blocks again, so the list can't turn into a quiet bypass.
- **One scanner, enforced.** Detects other scanners or deploy workflows that skip the gate and
  fails the repo on them. A weekly job finds repos with no caller and opens the enrolment PR.
- **Looks back as well as forward.** A weekly scan of every commit on every branch of every repo
  finds secrets that were committed and later deleted.
- **Feeds an AI triage agent.** Results go to S3 for [ci-triage](https://github.com/kere-sifon/mcp-triage),
  an MCP server that classifies findings with a LangGraph/Bedrock pipeline. Alerts go to ntfy.
- **Supply-chain hygiene in the scanner itself.** Every action pinned to a commit SHA, every tool
  download checksum-verified, AWS access via OIDC (no stored keys), scans run on an ARC runner
  scale set in a home Kubernetes cluster, and code from fork PRs only ever runs on GitHub-hosted
  runners.

**Stack:** GitHub Actions (reusable workflows), Python, Bash, Trivy, Semgrep, gitleaks,
ansible-lint, OWASP ZAP, SonarQube Cloud, AWS (S3, IAM OIDC, Terraform), Kubernetes (ARC), ntfy.

```
repo push / PR
   │  deploy.yml with a censcan job first (repos that deploy, templates/pipeline-gate.yml)
   │  or security-scan.yml (repos that don't, added by the enroll job)
   ▼
censcan scan.yml  (runs on the ARC scale set in the home k8s cluster)
   ├─ detect   reads the repo's files + .scan-profile.yml + policy.yml → scan plan
   ├─ scan     one parallel job per scan type in the plan
   └─ report   merge → gate → S3 (ci-triage) → ntfy → pass/fail
                                                           │
                                       deploy job `needs:` censcan, so it only runs on a pass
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
| listed under `sonar_projects` in `policy.yml` | `quality` | SonarQube Cloud (quality gate, bugs, code smells, duplication) |
| ansible.cfg, roles, playbooks | `ansible` | ansible-lint |

Weekly, `censcan-history-scan` checks **every commit on every branch** of every repo for secrets
(gitleaks git mode). Report-only, with ntfy: the fix for a secret in history is rotating it.

The plan and the reason for each scan show at the top of every run's summary.
`scans:` as a workflow input limits a run to some scan types, e.g. a post-deploy `dast` job.
A Dockerfile that can't be built without build args or secrets gives a non-blocking
`image-build-failed` finding; set `image_scan: false` for that repo or list the Dockerfiles that do build.

## SonarQube Cloud (`quality`)

Free plan: up to 50k lines of private code, pull request + default-branch analysis. Currently
receipt-ai and finance-agent (`sonar_projects` in `policy.yml`; organization and host in `config.yml`).

- **Report-only:** `gates.quality: []`. A failed quality gate shows in the summary, ntfy and the
  Sonar dashboard but doesn't block. `[HIGH]` makes it block.
- **Every open issue and every security hotspot still to review becomes a finding**, not just the gate
  result. Sonar's impact severity maps as BLOCKER→CRITICAL, HIGH, MEDIUM, LOW, INFO (legacy issues:
  CRITICAL→HIGH, MAJOR→MEDIUM, MINOR→LOW). They show in the run summary (top 50 by severity) and
  in full in `verdict.json` / `sonar.json` in the results bucket. A failed gate is still its own finding.
- **Coverage is excluded** (`sonar_coverage: false`) because no test coverage is sent yet; otherwise
  the default "Sonar way" gate fails every PR at 0%.
- **Pushes to other branches are skipped** (the Free plan only analyses PRs and the default branch).
- Each repo passes a `SONAR_TOKEN` repo secret to censcan (`secrets: SONAR_TOKEN: ...` on the censcan
  job). The scanner is the official `@sonar/scan` npm package, pinned in `install-tools.sh`.
- In SonarQube Cloud, turn **off Automatic Analysis** for these projects (CI analysis and automatic
  analysis can't both run) and make sure the project's main branch name matches the repo's default branch.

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
all Trivy runs (sca, iac, image, container) merged into one `trivy.json`, plus `semgrep.json`.
`gitleaks.json`, `ansible-lint.json`, `zap.json` and `verdict.json` are stored alongside;
ci-triage ignores them today. `SCAN_RESULTS_S3_PREFIX` must match on both sides.
The ci-triage MCP tools then work on any scanned repo with `sha="latest"`.

## Setup (once)

Settings live in `config.yml` in this repo, not in org variables: GitHub Free doesn't share
org variables or secrets with private repos. Private repos need no secrets at all; the AWS
role is assumed via OIDC, and its trust policy only accepts kere-sifon repos.

1. **AWS role:** `cd terraform && terraform init && terraform apply -var bucket_name=<ci-triage bucket>`.
2. **Fill in `config.yml`:** `runner` (ARC scale set name), `s3_bucket` / `s3_prefix` /
   `aws_region` (same as the ci-triage MCP server), `aws_role_arn` (terraform output), `ntfy_url`.
3. **Push** this folder as public `kere-sifon/censcan` (callers check out its scripts without a token,
   and personal-account repos can only call a public reusable workflow).
4. **GitHub App for enroll and the history scan** (org-owned, installed on all kere-sifon repos):
   Contents, Pull requests and Workflows read/write. Save its Client ID as the censcan **repo**
   variable `CENSCAN_APP_CLIENT_ID` and its private key as the **repo** secret `CENSCAN_APP_PRIVATE_KEY`.
   censcan's own workflows (CI, enroll, history scan, its self-scan) run on GitHub-hosted runners
   because the repo is public; repos that call `scan.yml` still run on `CENSCAN_RUNNER`.
   Add the censcan **repo** secret `NTFY_TOKEN` so those jobs can post alerts.
5. **Check it:** censcan's own push runs `security-scan` against itself. Then run **censcan-enroll**
   by hand with `apply` unchecked and read the dry-run table, then once with `apply` ticked.

**ntfy:** the topic is write-protected. Scans on the homelab runners use the `NTFY_TOKEN` env var
the ARC runner pods get from the `censcan-ntfy` secret in `arc-runners`, so repos need nothing.
A repo can still pass its own `NTFY_TOKEN` secret explicitly (never `secrets: inherit`).
Jobs on GitHub-hosted runners can't reach the in-cluster address, so they post to
`ntfy_public_url` (same topic, internet-facing) with the `NTFY_TOKEN` secret instead.
`CENSCAN_REGISTRY_USER` / `CENSCAN_REGISTRY_TOKEN` are optional, for private image pulls.

**Runners:** scan jobs run on the ARC scale set from `config.yml`; the tiny detect job and any
PR from a fork run on GitHub-hosted runners, so outside code never runs in the home cluster.
The `image` and `dast` scans need Docker on the runner (the homelab runners have it).

## Gating deploys

Every repo that deploys calls censcan as the first job of its deploy workflow, and the deploy job
`needs:` it (`templates/pipeline-gate.yml`). The deploy only runs after a clean scan: no blocking
findings under `policy.yml`. Repos without a deploy use the standalone caller (`templates/security-scan.yml`),
which scans PRs and pushes to `main`, `master`, `develop` and `dev`.

To also stop merges, make `censcan / report` a required status check on the branch (or the
`censcan / ...` check name your deploy workflow shows). Do this when you remove a repo's old CI
workflows, or PRs will wait forever for checks that no longer exist.

Deploys that happen outside GitHub Actions (e.g. Vercel building `main`) can't `needs:` censcan;
gate them by only letting `main` change through PRs that require the censcan check.

## Repo rules (scan "policy")

- **censcan is the only scanner.** Other scanners in workflows or a `.github/dependabot.yml` raise
  `other-scanner` findings (`other_scanners` in `policy.yml`).
- **Every deploy waits for censcan.** A workflow job that deploys (`deploy_patterns`) without depending
  on a censcan scan job, directly or via other jobs, raises `ungated-deploy` (`ungated_deploys`).

Both block in enforce mode (`block` / `warn` / `off` in `policy.yml`), and both show in the weekly
enroll table, which has a column for each next to every repo's enrollment status.

Deploy roles: the repos' `deploy/ci/rbac.yaml` only allow update/patch on their own Service and
HTTPRoute by name, which Trivy's KSV-0056 still flags; each has a dated exception in `exceptions.yml`.

## Automation

- **New repos:** the weekly enroll job opens a PR adding the caller. Merge it and scanning starts.
- **Tool and policy changes** take effect everywhere on the next run, since callers track `@main`.
  Pin a caller to a tag (`scan.yml@v1` plus `censcan-ref: v1`) for a repo that needs stability.
- **Scanner versions** are pinned in `scripts/install-tools.sh` (Trivy, gitleaks, Semgrep, ansible-lint,
  the ZAP image) and checked against release checksums; third-party actions are pinned to commit SHAs.
- **History:** `censcan-history-scan` runs Sundays across every repo; results in its run summary and ntfy.

## Limits

- GitHub only lets you *require* a workflow org-wide on Enterprise plans. Here, blocking comes
  from the run failing, from `needs:` in the repo's pipeline, and from required status checks
  (on GitHub Free those work for public repos only).
- Push scans check the current files for secrets; git history is covered weekly by the history scan,
  which reports but can't block (the fix is rotating the secret).
- Scanning switched on in GitHub settings (CodeQL default setup, Dependabot alerts) isn't visible in
  files, so the `other-scanner` rule can't see it; turn those off under the org's Code security settings.
- The `ungated-deploy` rule only reads GitHub Actions workflows, not external deployers like Vercel.
- The `image` scan builds images without the build args or secrets a deploy passes; Dockerfiles that
  need them to build show as `image-build-failed`.
- Repos under the personal `keresifon` account aren't covered by enroll; copy the caller in by hand.

## Local use

```bash
pip install -r requirements.txt pytest && python -m pytest -q tests
python scripts/detect.py --repo-root ~/homelab-k8s --policy policy.yml --config config.yml --repo kere-sifon/homelab-k8s
```
