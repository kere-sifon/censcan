#!/usr/bin/env python3
"""Merge per-scan artifacts into the files ci-triage reads, plus one normalized list.

Input dir holds whatever the scan jobs produced (trivy-*.json, semgrep.json,
gitleaks.json, ansible-lint.json). Output dir gets:
  trivy.json      every Trivy run merged into one report (ci-triage contract)
  semgrep.json    as produced (ci-triage contract)
  gitleaks.json   redacted secrets report (stored alongside, ci-triage ignores it today)
  ansible-lint.json
  findings.json   normalized findings for gate.py
"""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

ANSIBLE_SEV = {"blocker": "CRITICAL", "critical": "HIGH", "major": "MEDIUM", "minor": "LOW", "info": "INFO"}
SEMGREP_SEV = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
PRODUCED_BY = {"gitleaks.json": "secrets", "semgrep.json": "sast", "trivy-sca.json": "sca",
               "trivy-iac.json": "iac", "trivy-container.json": "container", "ansible-lint.json": "ansible",
               "trivy-image-*.json": "image", "image-build-failed.jsonl": "image", "zap.json": "dast",
               "sonar.json": "quality"}
TRIVY_SCAN = {"trivy-sca.json": "sca", "trivy-iac.json": "iac", "trivy-container.json": "container",
              "trivy-image-*.json": "image"}
ZAP_SEV = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
# SonarQube Cloud impact severities (Clean Code taxonomy), then the legacy issue severities as a fallback.
SONAR_IMPACT_SEV = {"BLOCKER": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFO": "INFO"}
SONAR_LEGACY_SEV = {"BLOCKER": "CRITICAL", "CRITICAL": "HIGH", "MAJOR": "MEDIUM", "MINOR": "LOW", "INFO": "INFO"}
SEV_RANK = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]


# Which issues sit behind a failed gate condition, by metric name (with or without the new_ prefix).
METRIC_QUALITY = {"security_rating": "SECURITY", "reliability_rating": "RELIABILITY", "sqale_rating": "MAINTAINABILITY",
                  "maintainability_rating": "MAINTAINABILITY", "vulnerabilities": "SECURITY", "bugs": "RELIABILITY",
                  "code_smells": "MAINTAINABILITY"}
RATING = {"1": "A", "2": "B", "3": "C", "4": "D", "5": "E"}


def gate_condition(c: dict, sq: dict) -> str:
    """One failed gate condition, in words, with the issues that caused it where Sonar can tell us."""
    metric = c.get("metric") or ""
    base = metric.removeprefix("new_")
    actual, limit = str(c.get("actual")), str(c.get("threshold"))
    if base.endswith("_rating"):
        actual, limit = RATING.get(actual.split(".")[0], actual), RATING.get(limit.split(".")[0], limit)
    text = f"{metric} {actual} (limit {limit})"
    if base == "security_hotspots_reviewed":
        spots = sq.get("hotspots") or []
        causes = [f"{h.get('rule')} at {h.get('file')}:{h.get('line')}" for h in spots]
    elif base in METRIC_QUALITY:
        quality = METRIC_QUALITY[base]
        hits = [i for i in sq.get("issues") or [] if any(m.get("quality") == quality for m in i.get("impacts") or [])]
        hits.sort(key=lambda i: SEV_RANK.index(sonar_issue_sev(i)))
        causes = [f"{i.get('rule')} at {i.get('file')}:{i.get('line')}" for i in hits]
    else:
        causes = []
    if causes:
        text += ". Caused by: " + ", ".join(causes[:3]) + (f" (+{len(causes) - 3} more)" if len(causes) > 3 else "")
    return text


def sonar_issue_sev(issue: dict) -> str:
    sevs = [SONAR_IMPACT_SEV.get((m.get("severity") or "").upper()) for m in issue.get("impacts") or []]
    sevs = [s for s in sevs if s] or [SONAR_LEGACY_SEV.get((issue.get("severity") or "").upper(), "UNKNOWN")]
    return min(sevs, key=SEV_RANK.index)


def load(path: Path):
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def sev(value: str | None) -> str:
    v = (value or "UNKNOWN").upper()
    return v if v in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"} else "UNKNOWN"


def collect(src: Path, dst: Path) -> list[dict]:
    dst.mkdir(parents=True, exist_ok=True)
    findings: list[dict] = []

    merged = None
    trivy_files = [(p, scan) for pattern, scan in TRIVY_SCAN.items() for p in sorted(src.glob(pattern))]
    for p, scan in trivy_files:
        report = load(p)
        for result in report.get("Results") or []:
            target = result.get("Target")
            for v in result.get("Vulnerabilities") or []:
                findings.append({"scan": scan, "tool": "trivy", "id": v.get("VulnerabilityID"),
                                 "severity": sev(v.get("Severity")), "title": v.get("Title") or v.get("VulnerabilityID"),
                                 "path": target, "package": v.get("PkgName"),
                                 "fixed": v.get("FixedVersion")})
            for m in result.get("Misconfigurations") or []:
                if m.get("Status", "FAIL") != "FAIL":
                    continue
                findings.append({"scan": scan, "tool": "trivy", "id": m.get("ID") or m.get("AVDID"),
                                 "severity": sev(m.get("Severity")), "title": m.get("Title"),
                                 "path": target, "line": (m.get("CauseMetadata") or {}).get("StartLine")})
        if merged is None:
            merged = report
            merged["Results"] = list(report.get("Results") or [])
        else:
            merged["Results"].extend(report.get("Results") or [])
    if merged is not None:
        merged["ArtifactName"] = "censcan-merged"
        (dst / "trivy.json").write_text(json.dumps(merged), encoding="utf-8")

    p = src / "semgrep.json"
    if p.is_file():
        shutil.copy(p, dst / "semgrep.json")
        for r in load(p).get("results") or []:
            extra = r.get("extra") or {}
            findings.append({"scan": "sast", "tool": "semgrep", "id": r.get("check_id"),
                             "severity": SEMGREP_SEV.get((extra.get("severity") or "").upper(), "UNKNOWN"),
                             "title": (extra.get("message") or "")[:200], "path": r.get("path"),
                             "line": (r.get("start") or {}).get("line")})

    p = src / "gitleaks.json"
    if p.is_file():
        shutil.copy(p, dst / "gitleaks.json")
        for r in load(p) or []:
            findings.append({"scan": "secrets", "tool": "gitleaks", "id": r.get("RuleID"),
                             "severity": "HIGH", "title": r.get("Description"), "path": r.get("File"),
                             "line": r.get("StartLine")})

    p = src / "ansible-lint.json"
    if p.is_file():
        shutil.copy(p, dst / "ansible-lint.json")
        text = p.read_text(encoding="utf-8").strip()
        for r in (json.loads(text) if text else []):
            loc = r.get("location") or {}
            line = ((loc.get("lines") or {}).get("begin")) or ((loc.get("positions") or {}).get("begin") or {}).get("line")
            findings.append({"scan": "ansible", "tool": "ansible-lint", "id": r.get("check_name"),
                             "severity": ANSIBLE_SEV.get((r.get("severity") or "").lower(), "UNKNOWN"),
                             "title": r.get("description"), "path": loc.get("path"), "line": line})

    p = src / "image-build-failed.jsonl"
    if p.is_file():
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                df = json.loads(line)["dockerfile"]
                findings.append({"scan": "image", "tool": "docker", "id": "image-build-failed", "severity": "MEDIUM",
                                 "title": "Image couldn't be built for scanning (needs build args or secrets?); "
                                          "set image_scan: false or fix the build", "path": df})

    p = src / "zap.json"
    if p.is_file():
        shutil.copy(p, dst / "zap.json")
        for site in load(p).get("site") or []:
            for a in site.get("alerts") or []:
                inst = (a.get("instances") or [{}])[0]
                findings.append({"scan": "dast", "tool": "zap", "id": f"zap-{a.get('pluginid')}",
                                 "severity": ZAP_SEV.get(str(a.get("riskcode")), "UNKNOWN"),
                                 "title": a.get("name") or a.get("alert"), "path": inst.get("uri") or site.get("@name"),
                                 "count": a.get("count")})

    p = src / "sonar.json"
    if p.is_file():
        shutil.copy(p, dst / "sonar.json")
        sq = load(p)
        status = sq.get("status")
        if status == "ERROR":
            failed = [c for c in sq.get("conditions", []) if c.get("status") == "ERROR"]
            why = "; ".join(gate_condition(c, sq) for c in failed) or "see dashboard"
            findings.append({"scan": "quality", "tool": "sonarqube", "id": "sonar-quality-gate", "severity": "HIGH",
                             "title": f"SonarQube quality gate failed: {why}", "path": sq.get("url")})
        elif status == "NOT_CONFIGURED":
            findings.append({"scan": "quality", "tool": "sonarqube", "id": "sonar-not-configured", "severity": "MEDIUM",
                             "title": "Repo is in sonar_projects but no SONAR_TOKEN was passed to censcan", "path": None})
        for i in sq.get("issues") or []:
            qualities = "/".join(sorted({m["quality"] for m in i.get("impacts") or [] if m.get("quality")})) or i.get("type")
            findings.append({"scan": "quality", "tool": "sonarqube", "id": i.get("rule"),
                             "severity": sonar_issue_sev(i),
                             "title": f"[{qualities}] {i.get('message') or ''}"[:200],
                             "path": i.get("file"), "line": i.get("line")})
        for h in sq.get("hotspots") or []:
            findings.append({"scan": "quality", "tool": "sonarqube", "id": f"hotspot:{h.get('rule')}",
                             "severity": sev(h.get("probability")),
                             "title": f"[Security hotspot, review] {h.get('message') or ''}"[:200],
                             "path": h.get("file"), "line": h.get("line")})
        if status == "SCANNER_FAILED":
            findings.append({"scan": "quality", "tool": "sonarqube", "id": "sonar-scanner-failed", "severity": "MEDIUM",
                             "title": f"SonarQube Cloud analysis failed: {sq.get('reason')}", "path": None})

    (dst / "findings.json").write_text(json.dumps(findings, indent=1), encoding="utf-8")
    present = sorted({scan for pattern, scan in PRODUCED_BY.items() if any(src.glob(pattern))})
    (dst / "present.json").write_text(json.dumps(present), encoding="utf-8")
    return findings


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("dst")
    a = ap.parse_args()
    f = collect(Path(a.src), Path(a.dst))
    print(f"collected {len(f)} findings into {a.dst}")


if __name__ == "__main__":
    main()
