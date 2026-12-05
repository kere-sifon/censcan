#!/usr/bin/env python3
"""Judge normalized findings against policy.yml and exceptions.yml.

Writes verdict.json and a step summary. Exit code: 1 when the run should fail
(enforce mode and a gate is hit, or an expired exception is still needed), else 0.
Also writes GitHub outputs: blocking, notify, headline.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import sys
from collections import Counter
from pathlib import Path

import yaml

ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]


def load_yaml(p: str) -> dict:
    return yaml.safe_load(Path(p).read_text(encoding="utf-8")) or {}


def match_exception(f: dict, repo: str, exceptions: list[dict]) -> dict | None:
    for e in exceptions:
        if e.get("id") != f.get("id"):
            continue
        if not fnmatch.fnmatch(repo, e.get("repo", "*")):
            continue
        if e.get("path") and not fnmatch.fnmatch(f.get("path") or "", e["path"]):
            continue
        return e
    return None


def judge(findings: list[dict], policy: dict, exceptions: list[dict], repo: str, mode: str,
          today: dt.date, expected_scans: list[str], present_scans: list[str]) -> dict:
    gates = policy.get("gates") or {}
    notify_on = set(policy.get("notify_on") or [])
    blocking, accepted, expired, other = [], [], [], []

    for e in exceptions:
        missing = [k for k in ("id", "reason", "owner", "expires") if not e.get(k)]
        if missing:
            raise SystemExit(f"exception {e.get('id')} is missing {missing}")

    for f in findings:
        exc = match_exception(f, repo, exceptions)
        if exc:
            exp = exc["expires"] if isinstance(exc["expires"], dt.date) else dt.date.fromisoformat(str(exc["expires"]))
            if exp >= today:
                accepted.append({**f, "exception": exc["reason"], "expires": str(exp)})
                continue
            expired.append({**f, "exception": exc["reason"], "expired": str(exp)})
            continue
        if f["severity"] in (gates.get(f["scan"]) or []):
            blocking.append(f)
        else:
            other.append(f)

    missing_scans = sorted(set(expected_scans) - set(present_scans))
    counts = Counter(f["severity"] for f in blocking + other + expired)
    # A missing scan blocks only if that scan can block; report-only scans (empty gate) just warn.
    missing_blocking = [s for s in missing_scans if gates.get(s)]
    should_fail = mode == "enforce" and bool(blocking or expired or missing_blocking)
    notify = bool(should_fail or any(f["severity"] in notify_on for f in blocking + other + expired))
    parts = [f"{counts[s]} {s.lower()}" for s in ORDER if counts.get(s)]
    headline = f"{repo}: " + (", ".join(parts) if parts else "no open findings")
    if missing_scans:
        headline += f" | scans missing: {', '.join(missing_scans)}"
    return {"repo": repo, "mode": mode, "fail": should_fail, "notify": notify, "headline": headline,
            "counts": {s: counts.get(s, 0) for s in ORDER}, "missing_scans": missing_scans,
            "blocking": blocking, "expired_exceptions": expired, "accepted": accepted, "other": other}


def policy_findings(others: list[dict], policy: dict) -> list[dict]:
    """Turn scanner references found outside censcan into findings the gate can judge."""
    out = []
    for o in others:
        rule = o.get("rule", "other-scanner")
        mode = policy.get("ungated_deploys" if rule == "ungated-deploy" else "other_scanners", "block")
        if mode == "off":
            continue
        if rule == "ungated-deploy":
            title = f"Job '{o.get('job')}' deploys ({o['match']}) without waiting for censcan; add `needs:` on the censcan job"
        else:
            title = f"Scanning outside censcan ({o['match']}); remove it, censcan is the only scanner"
        out.append({"scan": "policy", "tool": "censcan", "id": rule, "severity": "HIGH" if mode == "block" else "MEDIUM",
                    "title": title, "path": o["path"], "line": o.get("line")})
    return out


def row_rank(f: dict) -> tuple:
    """Severity first; within a severity, Sonar code-quality rows go after everything security-related."""
    title = (f.get("title") or "").upper()
    quality_only = f.get("scan") == "quality" and f.get("id") != "sonar-quality-gate" \
        and "SECURITY" not in title[:40] and not str(f.get("id", "")).startswith("hotspot:")
    return (ORDER.index(f["severity"]), quality_only)


def summary_md(v: dict) -> str:
    icon = "❌" if v["fail"] else ("⚠️" if v["blocking"] or v["expired_exceptions"] else "✅")
    lines = [f"## {icon} censcan: {v['headline']}", "",
             f"Mode: **{v['mode']}**" + ("" if v["mode"] == "enforce" else " (report only, nothing fails)"), ""]
    if v["missing_scans"]:
        lines += [f"**Scans that produced no results:** {', '.join(v['missing_scans'])}", ""]

    def table(title, rows, extra=None):
        if not rows:
            return []
        out = [f"### {title} ({len(rows)})", "", "| Sev | Scan | ID | Where | " + (extra or "Title") + " |",
               "|---|---|---|---|---|"]
        for f in sorted(rows, key=row_rank)[:50]:
            where = f"{f.get('path') or ''}" + (f":{f['line']}" if f.get("line") else "")
            limit = 400 if f.get("id") == "sonar-quality-gate" else 90
            last = f.get("exception") if extra else (f.get("title") or "")[:limit]
            out.append(f"| {f['severity']} | {f['scan']} | `{f.get('id')}` | {where} | {last} |")
        if len(rows) > 50:
            out.append(f"| | | | | …and {len(rows) - 50} more in verdict.json |")
        return out + [""]

    lines += table("Blocking", v["blocking"])
    lines += table("Expired exceptions", v["expired_exceptions"], "Exception reason")
    lines += table("Below gate", v["other"])
    lines += table("Accepted by exception", v["accepted"], "Exception reason")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    ap.add_argument("--policy", required=True)
    ap.add_argument("--exceptions", required=True)
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "local/repo"))
    ap.add_argument("--mode", default="audit")
    ap.add_argument("--expected", default="[]", help="JSON list of scans the plan ran")
    ap.add_argument("--present", default="[]", help="JSON list of scans that produced output")
    ap.add_argument("--other", default="[]", help="JSON list of scanner references outside censcan")
    ap.add_argument("--out", default="verdict.json")
    ap.add_argument("--today", default=None)
    a = ap.parse_args()

    today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
    policy = load_yaml(a.policy)
    findings = json.loads(Path(a.findings).read_text()) + policy_findings(json.loads(a.other or "[]"), policy)
    v = judge(findings, policy,
              load_yaml(a.exceptions).get("exceptions") or [], a.repo, a.mode, today,
              json.loads(a.expected), json.loads(a.present))
    Path(a.out).write_text(json.dumps(v, indent=1), encoding="utf-8")
    md = summary_md(v)
    print(md)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write(f"blocking={str(v['fail']).lower()}\nnotify={str(v['notify']).lower()}\n")
            fh.write(f"headline={v['headline']}\n")
    return 1 if v["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
