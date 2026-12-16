#!/usr/bin/env python3
"""Classify a repo and decide which scans apply.

Looks at the files git tracks, merges the repo's optional .scan-profile.yml and
the central policy.yml, and prints the plan as JSON. With --github-output it also
writes the plan as step outputs for the scan matrix.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

ALL_SCANS = ["secrets", "sast", "sca", "iac", "container", "image", "dast", "quality", "ansible"]

SOURCE_EXT = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".kt",
    ".rb", ".php", ".cs", ".swift", ".rs", ".c", ".cc", ".cpp", ".h", ".scala", ".sh",
}
SCA_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pipfile.lock", "poetry.lock",
    "uv.lock", "go.sum", "cargo.lock", "gemfile.lock", "composer.lock", "pom.xml",
    "build.gradle", "build.gradle.kts", "gradle.lockfile", "packages.lock.json",
    "package.resolved", "pubspec.lock", "mix.lock",
}
SCA_PATTERNS = ["requirements*.txt", "*.csproj"]
IAC_PATTERNS = ["*.tf", "*.tofu", "dockerfile", "dockerfile.*", "*.dockerfile", "containerfile",
                "chart.yaml", "kustomization.yaml", "kustomization.yml", "*.bicep"]
K8S_RE = re.compile(r"^apiVersion:\s*\S+.*^kind:\s*\S+", re.M | re.S)
CFN_RE = re.compile(r"AWSTemplateFormatVersion")
YAML_SNIFF_LIMIT = 256 * 1024


def tracked_files(root: Path) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True,
                             capture_output=True).stdout.decode()
        return [f for f in out.split("\0") if f]
    except (subprocess.CalledProcessError, FileNotFoundError):
        return [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def load_yaml(path: Path) -> dict:
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise SystemExit(f"{path} must be a YAML mapping")
    return data


def excluded(path: str, prefixes: list[str]) -> bool:
    return any(path.startswith(p) or f"/{p}" in f"/{path}" for p in prefixes)


def sniff_yaml(root: Path, rel: str) -> str:
    p = root / rel
    try:
        if p.stat().st_size > YAML_SNIFF_LIMIT:
            return ""
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def is_playbook(text: str) -> bool:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return False
    return isinstance(doc, list) and any(isinstance(i, dict) and "hosts" in i for i in doc)


def classify(root: Path, files: list[str]) -> tuple[set[str], dict[str, list[str]], bool]:
    found: set[str] = {"secrets"}
    why: dict[str, list[str]] = {"secrets": ["always on"]}
    has_dockerfile = False

    def hit(scan: str, path: str) -> None:
        found.add(scan)
        reasons = why.setdefault(scan, [])
        if len(reasons) < 3:
            reasons.append(path)

    for rel in files:
        name = os.path.basename(rel).lower()
        ext = os.path.splitext(name)[1]
        if ext in SOURCE_EXT:
            hit("sast", rel)
        if name in SCA_FILES or any(fnmatch.fnmatch(name, p) for p in SCA_PATTERNS):
            hit("sca", rel)
        if any(fnmatch.fnmatch(name, p) for p in IAC_PATTERNS):
            hit("iac", rel)
            if name.startswith(("dockerfile", "containerfile")) or name.endswith(".dockerfile"):
                has_dockerfile = True
        if name == "ansible.cfg" or re.search(r"(^|/)roles/[^/]+/tasks/[^/]+\.ya?ml$", rel):
            hit("ansible", rel)
        if ext in (".yaml", ".yml", ".json") and not name.startswith(".scan-profile"):
            text = sniff_yaml(root, rel)
            if ext != ".json" and K8S_RE.search(text):
                hit("iac", rel)
            elif CFN_RE.search(text):
                hit("iac", rel)
            elif ext != ".json" and "hosts:" in text and is_playbook(text):
                hit("ansible", rel)
    return found, why, has_dockerfile


def other_scanners(root: Path, policy: dict, repo: str) -> list[dict]:
    """Scanning set up outside censcan: workflow files or Dependabot config that match a pattern."""
    mode = policy.get("other_scanners", "block")
    if mode == "off" or repo.endswith("/censcan"):
        return []
    pattern = re.compile("|".join(policy.get("other_scanner_patterns") or []), re.I)
    if not pattern.pattern:
        return []
    hits: list[dict] = []
    gh = root / ".github"
    candidates = sorted((gh / "workflows").glob("*.y*ml")) if (gh / "workflows").is_dir() else []
    for wf in candidates:
        for n, line in enumerate(wf.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if "censcan" in line or line.lstrip().startswith("#"):
                continue
            m = pattern.search(line)
            if m:
                hits.append({"path": str(wf.relative_to(root)), "line": n, "match": m.group(0).lower()})
    for name in ("dependabot.yml", "dependabot.yaml"):
        if (gh / name).is_file():
            hits.append({"path": f".github/{name}", "line": 1, "match": "dependabot"})
    return hits


def ungated_deploys(root: Path, policy: dict, repo: str) -> list[dict]:
    """Workflow jobs that deploy without depending (directly or transitively) on a censcan scan job."""
    if policy.get("ungated_deploys", "block") == "off" or repo.endswith("/censcan"):
        return []
    pats = policy.get("deploy_patterns") or []
    if not pats:
        return []
    deploy_re = re.compile("|".join(pats), re.I)
    wf_dir = root / ".github" / "workflows"
    hits: list[dict] = []
    for wf in sorted(wf_dir.glob("*.y*ml")) if wf_dir.is_dir() else []:
        try:
            doc = yaml.safe_load(wf.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, dict):
            continue
        scan_jobs = {j for j, spec in jobs.items()
                     if isinstance(spec, dict) and "censcan/.github/workflows/scan.yml" in str(spec.get("uses", ""))}

        def needs(j: str) -> list[str]:
            n = (jobs.get(j) or {}).get("needs") or []
            return [n] if isinstance(n, str) else list(n)

        def gated(j: str, seen: set) -> bool:
            for n in needs(j):
                if n in scan_jobs or (n not in seen and gated(n, seen | {n})):
                    return True
            return False

        for j, spec in jobs.items():
            if not isinstance(spec, dict) or j in scan_jobs:
                continue
            runs = " ".join(str(st.get("run", "")) for st in spec.get("steps") or [] if isinstance(st, dict))
            m = deploy_re.search(runs)
            if m and not gated(j, {j}):
                hits.append({"rule": "ungated-deploy", "path": str(wf.relative_to(root)), "line": None,
                             "job": j, "match": m.group(0).lower()})
    return hits


def semgrep_rulesets(root: Path, files: list[str], policy: dict) -> list[str]:
    """Base rulesets plus language/framework packs that match what the repo contains."""
    rules = list(policy.get("semgrep_base") or ["p/default"])
    exts = {os.path.splitext(f)[1].lower() for f in files}
    by_ext = policy.get("semgrep_by_extension") or {}
    for ext, packs in by_ext.items():
        if ext in exts:
            rules += packs
    deps: set[str] = set()
    for f in files:
        if os.path.basename(f) == "package.json" and "node_modules" not in f:
            try:
                pkg = json.loads((root / f).read_text(encoding="utf-8"))
                deps |= set(pkg.get("dependencies") or {}) | set(pkg.get("devDependencies") or {})
            except (OSError, ValueError):
                pass
    for dep, packs in (policy.get("semgrep_by_dependency") or {}).items():
        if dep in deps:
            rules += packs
    seen: list[str] = []
    for r in rules:
        if r not in seen:
            seen.append(r)
    return seen


def plan(root: Path, policy: dict, repo: str, image_input: str = "", only: str = "",
         dast_input: str = "") -> dict:
    profile = load_yaml(root / ".scan-profile.yml") or load_yaml(root / ".scan-profile.yaml")
    excludes = list(policy.get("exclude_paths") or []) + list(profile.get("paths_ignore") or [])
    files = [f for f in tracked_files(root) if not excluded(f, excludes)]
    found, why, has_dockerfile = classify(root, files)
    notes: list[str] = []

    image = image_input or profile.get("image") or ""
    if image:
        found.add("container")
        why["container"] = [f"image {image}"]
    # Build-and-scan the images this repo ships (before they're pushed or deployed).
    dockerfiles = [d for d in (profile.get("dockerfiles") or []) if d in files]
    if not dockerfiles and "Dockerfile" in files:
        dockerfiles = ["Dockerfile"]
    if dockerfiles and policy.get("image_scan", "auto") != "off" and not profile.get("image_scan") is False:
        found.add("image")
        why["image"] = dockerfiles[:3]
    elif has_dockerfile and not image:
        notes.append("Dockerfile found outside the repo root: list it under `dockerfiles:` in .scan-profile.yml "
                     "to build and scan the image.")
    sonar_key = (policy.get("sonar_projects") or {}).get(repo, "")
    if sonar_key:
        found.add("quality")
        why["quality"] = [f"SonarQube project {sonar_key}"]
    dast_target = dast_input or profile.get("dast_target") or ""
    if dast_target:
        found.add("dast")
        why["dast"] = [dast_target]

    for s in profile.get("add") or []:
        if s not in ALL_SCANS:
            raise SystemExit(f".scan-profile.yml: unknown scan type in add: {s}")
        if s == "container" and not image:
            notes.append("add: container ignored, no image ref set.")
            continue
        found.add(s)
        why.setdefault(s, []).append("added by .scan-profile.yml")
    for s in profile.get("skip") or []:
        if s == "secrets":
            notes.append("skip: secrets ignored, the secrets scan always runs.")
            continue
        if s in found:
            found.discard(s)
            notes.append(f"{s} skipped by .scan-profile.yml")

    central = (policy.get("repos") or {}).get(repo, {}).get("mode")
    mode = central or policy.get("default_mode", "enforce")
    wanted = profile.get("mode")
    if wanted and not central:
        if wanted == "enforce":
            mode = "enforce"
        elif wanted != mode:
            notes.append("mode: audit in .scan-profile.yml ignored; only policy.yml can relax a repo to audit.")
    if mode not in ("audit", "enforce"):
        raise SystemExit(f"invalid mode: {mode}")

    scans = [s for s in ALL_SCANS if s in found]
    if only:
        wanted = [x.strip() for x in only.split(",") if x.strip()]
        unknown = [x for x in wanted if x not in ALL_SCANS]
        if unknown:
            raise SystemExit(f"unknown scan type(s) in scans input: {unknown}")
        scans = [x for x in scans if x in wanted]
        notes.append(f"Limited to: {', '.join(wanted)} (scans input).")
    disabled = repo in (policy.get("disabled") or [])
    if disabled:
        scans = []
        notes.insert(0, "Scanning is disabled for this repo in censcan's policy.yml (disabled:). Nothing was scanned.")
    others = [] if disabled else other_scanners(root, policy, repo)
    for o in others:
        o["rule"] = "other-scanner"
    ungated = [] if disabled else ungated_deploys(root, policy, repo)
    if others:
        notes.append(f"{len(others)} scanner reference(s) outside censcan; see the policy findings in the report.")
    if ungated:
        notes.append("Deploy job(s) not gated on censcan: " + ", ".join(f"{u['path']}:{u['job']}" for u in ungated))
    return {
        "repo": repo,
        "disabled": disabled,
        "other_scanners": others,
        "ungated_deploys": ungated,
        "scans": scans,
        "mode": mode,
        "image": image,
        "reasons": {s: why.get(s, []) for s in scans},
        "notes": notes,
        "semgrep_config": ",".join([profile["semgrep_config"]] if profile.get("semgrep_config")
                                   else semgrep_rulesets(root, files, policy) + list(profile.get("semgrep_extra") or [])),
        "dockerfiles": dockerfiles,
        "sonar_project": sonar_key,
        "sonar_coverage": bool(policy.get("sonar_coverage", False)),
        "dast_target": dast_target,
        "ignore_unfixed": bool(policy.get("ignore_unfixed", True)),
        "exclude_paths": excludes,
    }


CONFIG_ENV = {  # config.yml key -> env var holding a visible org/repo variable that overrides it
    "runner": "VAR_CENSCAN_RUNNER",
    "s3_bucket": "VAR_SCAN_RESULTS_S3_BUCKET",
    "s3_prefix": "VAR_SCAN_RESULTS_S3_PREFIX",
    "aws_region": "VAR_SCAN_RESULTS_AWS_REGION",
    "aws_role_arn": "VAR_CENSCAN_AWS_ROLE_ARN",
    "ntfy_url": "VAR_NTFY_URL",
    "ntfy_public_url": "VAR_NTFY_PUBLIC_URL",
    "trivy_db_repository": "VAR_TRIVY_DB_REPOSITORY",
    "sonar_host": "VAR_SONAR_HOST",
    "sonar_organization": "VAR_SONAR_ORGANIZATION",
}


def settings(config: dict, runner_input: str = "") -> dict:
    out = {k: (os.environ.get(env) or str(config.get(k) or "")) for k, env in CONFIG_ENV.items()}
    out["runner"] = runner_input or out["runner"] or "ubuntu-latest"
    # Never run code from a fork PR on the home cluster: send it to a GitHub-hosted runner.
    if os.environ.get("IS_FORK_PR") == "true":
        out["runner"] = "ubuntu-latest"
    out["aws_region"] = out["aws_region"] or "us-east-1"
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--config", default="")
    ap.add_argument("--runner", default="")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "local/repo"))
    ap.add_argument("--image", default="")
    ap.add_argument("--only", default="", help="comma list: run only these scan types (if detected)")
    ap.add_argument("--dast-target", default="")
    ap.add_argument("--github-output", action="store_true")
    args = ap.parse_args()

    result = plan(Path(args.repo_root), load_yaml(Path(args.policy)), args.repo, args.image, args.only, args.dast_target)
    result["settings"] = settings(load_yaml(Path(args.config)) if args.config else {}, args.runner)
    print(json.dumps(result, indent=2))

    if args.github_output:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write(f"scans={json.dumps(result['scans'])}\n")
            fh.write(f"disabled={str(result['disabled']).lower()}\n")
            fh.write(f"other_scanners={json.dumps(result['other_scanners'] + result['ungated_deploys'])}\n")
            fh.write(f"other_scanners_mode={load_yaml(Path(args.policy)).get('other_scanners', 'block')}\n")
            fh.write(f"mode={result['mode']}\n")
            fh.write(f"image={result['image']}\n")
            fh.write(f"semgrep_config={result['semgrep_config']}\n")
            fh.write(f"dockerfiles={','.join(result['dockerfiles'])}\n")
            fh.write(f"dast_target={result['dast_target']}\n")
            fh.write(f"sonar_project={result['sonar_project']}\n")
            fh.write(f"sonar_coverage={str(result['sonar_coverage']).lower()}\n")
            fh.write(f"ignore_unfixed={str(result['ignore_unfixed']).lower()}\n")
            fh.write(f"exclude_paths={','.join(result['exclude_paths'])}\n")
            for k, v in result["settings"].items():
                fh.write(f"{k}={v}\n")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as fh:
                if result["disabled"]:
                    fh.write("### censcan: disabled\n\n> " + result["notes"][0] + "\n")
                    return 0
                fh.write(f"### censcan plan ({result['mode']} mode)\n\n| Scan | Why |\n|---|---|\n")
                for s in result["scans"]:
                    fh.write(f"| {s} | {', '.join(result['reasons'][s])} |\n")
                for n in result["notes"]:
                    fh.write(f"\n> {n}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
