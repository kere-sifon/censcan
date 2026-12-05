#!/usr/bin/env python3
"""After sonar-scanner: wait for SonarQube to process the analysis, then save the quality gate
result, every open issue and every security hotspot still to review as sonar.json for collect.py.

Reads .scannerwork/report-task.txt (written by the scanner), polls the Compute Engine task until
it finishes, then asks for the gate status of that exact analysis. Uses SONAR_TOKEN.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path


def api(url: str, token: str) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": "Basic " + base64.b64encode(f"{token}:".encode()).decode()})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


MAX_PAGES = 20  # 500 per page; the issues API itself stops at 10,000


def fetch_all(host: str, path: str, params: dict, key: str, token: str) -> list[dict]:
    items: list[dict] = []
    for page in range(1, MAX_PAGES + 1):
        data = api(f"{host}{path}?" + urllib.parse.urlencode({**params, "ps": 500, "p": page}), token)
        batch = data.get(key) or []
        items += batch
        total = (data.get("paging") or {}).get("total", data.get("total", 0))
        if not batch or len(items) >= total:
            break
    return items


def file_of(component: str) -> str:
    return component.split(":", 1)[1] if ":" in component else component


def slim_issue(i: dict) -> dict:
    impacts = i.get("impacts") or []
    return {"key": i.get("key"), "rule": i.get("rule"), "type": i.get("type"), "severity": i.get("severity"),
            "impacts": [{"quality": m.get("softwareQuality"), "severity": m.get("severity")} for m in impacts],
            "file": file_of(i.get("component", "")), "line": i.get("line"), "message": i.get("message"),
            "effort": i.get("effort")}


def slim_hotspot(h: dict) -> dict:
    return {"key": h.get("key"), "rule": h.get("ruleKey"), "probability": h.get("vulnerabilityProbability"),
            "category": h.get("securityCategory"), "file": file_of(h.get("component", "")),
            "line": h.get("line"), "message": h.get("message")}


def main() -> int:
    out = Path(sys.argv[1])
    token = os.environ["SONAR_TOKEN"]
    task = dict(l.split("=", 1) for l in Path(".scannerwork/report-task.txt").read_text().splitlines() if "=" in l)
    host = task["serverUrl"].rstrip("/")
    project = task["projectKey"]

    analysis_id = None
    for _ in range(60):  # up to ~5 minutes
        ce = api(task["ceTaskUrl"], token)["task"]
        if ce["status"] == "SUCCESS":
            analysis_id = ce.get("analysisId")
            break
        if ce["status"] in ("FAILED", "CANCELED"):
            raise SystemExit(f"SonarQube processing {ce['status']}: {ce.get('errorMessage', '')}")
        time.sleep(5)
    if not analysis_id:
        raise SystemExit("timed out waiting for SonarQube to process the analysis")

    gate = api(f"{host}/api/qualitygates/project_status?analysisId={analysis_id}", token)["projectStatus"]
    scope = {}
    if os.environ.get("SONAR_PR"):
        scope = {"pullRequest": os.environ["SONAR_PR"]}
    issues = api(f"{host}/api/issues/search?" + urllib.parse.urlencode(
        {"componentKeys": project, "resolved": "false", "ps": 1,
         "facets": "impactSeverities,impactSoftwareQualities", **scope}), token)
    facets = {f["property"]: {v["val"]: v["count"] for v in f["values"]} for f in issues.get("facets", [])}
    all_issues = fetch_all(host, "/api/issues/search",
                           {"componentKeys": project, "resolved": "false", **scope}, "issues", token)
    hotspots = fetch_all(host, "/api/hotspots/search",
                         {"projectKey": project, "status": "TO_REVIEW", **scope}, "hotspots", token)
    result = {
        "project": project,
        "status": gate.get("status"),
        "conditions": [{"metric": c.get("metricKey"), "status": c.get("status"), "actual": c.get("actualValue"),
                        "threshold": c.get("errorThreshold"), "comparator": c.get("comparator")}
                       for c in gate.get("conditions", [])],
        "open_issues": issues.get("total"),
        "by_severity": facets.get("impactSeverities", {}),
        "by_quality": facets.get("impactSoftwareQualities", {}),
        "url": task.get("dashboardUrl"),
        "issues": [slim_issue(i) for i in all_issues],
        "hotspots": [slim_hotspot(h) for h in hotspots],
        "scope": scope or {"branch": "main"},
    }
    out.write_text(json.dumps(result, indent=1))
    print(f"quality gate {result['status']}, {result['open_issues']} open issues, "
          f"{len(result['hotspots'])} hotspots to review: {result['url']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
