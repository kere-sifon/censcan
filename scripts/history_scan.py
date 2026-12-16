#!/usr/bin/env python3
"""Weekly git-history secret scan across the org.

Pushes only scan the current files; this looks at every commit on every branch, so a key that
was committed and later deleted (still recoverable from history) gets found. Report-only: history
can't be fixed by a code change, the fix is rotating the secret (and optionally rewriting history).

Clones each repo with the GitHub App token, runs `gitleaks git --redact` (values never printed),
drops findings accepted in exceptions.yml (id = gitleaks rule id), and writes a summary.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
import gate  # noqa: E402  (reuse exception matching)


def sh(*cmd: str, cwd: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, check=check, capture_output=True, text=True)


def list_repos(org: str) -> list[str]:
    out = sh("gh", "repo", "list", org, "--limit", "500", "--no-archived", "--source",
             "--json", "nameWithOwner", "--jq", ".[].nameWithOwner").stdout
    return [r for r in out.split() if r]


def still_in_tree(repo_dir: str, path: str) -> bool:
    return sh("git", "cat-file", "-e", f"HEAD:{path}", cwd=repo_dir, check=False).returncode == 0


def scan_repo(repo: str, workdir: Path, token: str) -> list[dict]:
    dest = workdir / repo.replace("/", "__")
    url = f"https://x-access-token:{token}@github.com/{repo}.git"
    sh("git", "clone", "--quiet", "--no-tags", url, str(dest))
    sh("git", "fetch", "--quiet", "origin", "+refs/heads/*:refs/remotes/origin/*", cwd=str(dest))
    report = dest.parent / f"{dest.name}.gitleaks.json"
    sh("gitleaks", "git", str(dest), "--redact", "--no-banner", "--exit-code", "0",
       "--log-opts=--all", "--report-format", "json", "--report-path", str(report))
    leaks = json.loads(report.read_text() or "[]") if report.is_file() else []
    out = []
    for l in leaks:
        out.append({"repo": repo, "id": l.get("RuleID"), "path": l.get("File"), "line": l.get("StartLine"),
                    "commit": (l.get("Commit") or "")[:10], "date": (l.get("Date") or "")[:10],
                    "author": l.get("Author"), "in_current_tree": still_in_tree(str(dest), l.get("File") or ""),
                    "severity": "HIGH", "scan": "secrets"})
    shutil.rmtree(dest, ignore_errors=True)
    report.unlink(missing_ok=True)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--org", required=True)
    ap.add_argument("--policy", required=True)
    ap.add_argument("--exceptions", required=True)
    ap.add_argument("--workdir", default=os.environ.get("RUNNER_TEMP", "/tmp") + "/history")
    ap.add_argument("--out", default="history.json")
    a = ap.parse_args()

    token = os.environ["GH_TOKEN"]
    policy = yaml.safe_load(open(a.policy)) or {}
    skip = set(policy.get("enroll_skip") or []) | set(policy.get("disabled") or [])
    exceptions = (yaml.safe_load(open(a.exceptions)) or {}).get("exceptions") or []
    today = dt.date.today()
    work = Path(a.workdir); work.mkdir(parents=True, exist_ok=True)

    rows, errors = [], []
    for repo in list_repos(a.org):
        if repo in skip:
            continue
        try:
            for f in scan_repo(repo, work, token):
                exc = gate.match_exception(f, repo, exceptions)
                if exc and dt.date.fromisoformat(str(exc["expires"])) >= today:
                    continue
                rows.append(f)
        except subprocess.CalledProcessError as e:
            errors.append(f"{repo}: {(e.stderr or str(e)).strip().splitlines()[-1][:160]}")

    run_url = (f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
               if os.environ.get("GITHUB_RUN_ID") else None)
    Path(a.out).write_text(json.dumps({"org": a.org, "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                                       "run_url": run_url, "leaks": rows, "errors": errors}, indent=1))
    repos_hit = sorted({r["repo"] for r in rows})
    headline = (f"history secrets: {len(rows)} in {len(repos_hit)} repo(s)" if rows
                else "history secrets: none found")
    md = [f"## {'❌' if rows else '✅'} censcan {headline}", ""]
    if rows:
        md += ["Values are redacted. **Rotate each secret**; deleting the file doesn't remove it from history.", "",
               "| Repo | Rule | File | Commit | Date | Still in current files |", "|---|---|---|---|---|---|"]
        for r in sorted(rows, key=lambda r: (r["repo"], r["date"])):
            md.append(f"| {r['repo']} | `{r['id']}` | {r['path']}:{r['line']} | `{r['commit']}` | {r['date']} | "
                      f"{'yes' if r['in_current_tree'] else 'no (history only)'} |")
    if errors:
        md += ["", "### Repos that couldn't be scanned", ""] + [f"- {e}" for e in errors]
    text = "\n".join(md)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        Path(os.environ["GITHUB_STEP_SUMMARY"]).write_text(text + "\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as fh:
            fh.write(f"total={len(rows)}\nheadline={headline}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
