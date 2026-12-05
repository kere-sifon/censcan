#!/usr/bin/env python3
"""Upload results to the ci-triage bucket.

Layout must match mcp-triage's scan_reader.py exactly:
  s3://{bucket}/{prefix/}{repo_slug}/{sha}/trivy.json|semgrep.json
repo_slug is the repo name with anything outside [a-zA-Z0-9._-] replaced by "__".
"""
from __future__ import annotations

import argparse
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
    ap.add_argument("--repo", required=True)
    ap.add_argument("--sha", required=True)
    a = ap.parse_args()

    prefix = f"{a.prefix.strip('/')}/" if a.prefix.strip("/") else ""
    root = f"{prefix}{repo_slug(a.repo)}/{a.sha}"
    s3 = boto3.client("s3")
    for name in FILES:
        p = Path(a.dir) / name
        if p.is_file():
            s3.upload_file(str(p), a.bucket, f"{root}/{name}", ExtraArgs={"ContentType": "application/json"})
            print(f"s3://{a.bucket}/{root}/{name}")


if __name__ == "__main__":
    main()
