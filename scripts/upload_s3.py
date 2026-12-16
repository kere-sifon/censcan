#!/usr/bin/env python3
"""Upload results to the ci-triage bucket.

Layout must match mcp-triage's scan_reader.py exactly:
  s3://{bucket}/{prefix/}{repo_slug}/{sha}/trivy.json|semgrep.json
repo_slug is the repo name with anything outside [a-zA-Z0-9._-] replaced by "__".

--history FILE uploads the weekly git-history scan instead, outside the per-repo layout so it never
counts as a repo's "latest" scan:
  s3://{bucket}/{prefix/}_history/{YYYY-MM-DD}/history.json  and  .../_history/latest.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import re
from pathlib import Path

import boto3

FILES = ["trivy.json", "semgrep.json", "gitleaks.json", "ansible-lint.json", "zap.json", "sonar.json", "verdict.json"]


def repo_slug(repo: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "__", repo.strip("/"))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--bucket", required=True)
    ap.add_argument("--prefix", default="")
    ap.add_argument("--repo")
    ap.add_argument("--sha")
    ap.add_argument("--history", help="history.json from history_scan.py")
    a = ap.parse_args()

    prefix = f"{a.prefix.strip('/')}/" if a.prefix.strip("/") else ""
    if a.history:
        s3 = boto3.client("s3")
        day = dt.datetime.now(dt.timezone.utc).date().isoformat()
        for key in (f"{prefix}_history/{day}/history.json", f"{prefix}_history/latest.json"):
            s3.upload_file(a.history, a.bucket, key, ExtraArgs={"ContentType": "application/json"})
            print(f"s3://{a.bucket}/{key}")
        return
    if not (a.repo and a.sha):
        ap.error("--repo and --sha are required (or --history)")
    root = f"{prefix}{repo_slug(a.repo)}/{a.sha}"
    s3 = boto3.client("s3")
    for name in FILES:
        p = Path(a.dir) / name
        if p.is_file():
            s3.upload_file(str(p), a.bucket, f"{root}/{name}", ExtraArgs={"ContentType": "application/json"})
            print(f"s3://{a.bucket}/{root}/{name}")


if __name__ == "__main__":
    main()
