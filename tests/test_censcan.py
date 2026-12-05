import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import collect  # noqa: E402
import detect  # noqa: E402
import gate  # noqa: E402
import upload_s3  # noqa: E402

POLICY = {"default_mode": "audit", "exclude_paths": ["node_modules/"],
          "gates": {"secrets": ["HIGH"], "sca": ["CRITICAL"], "iac": ["CRITICAL", "HIGH"]},
          "notify_on": ["CRITICAL"], "repos": {"o/strict": {"mode": "enforce"}}}


def make_repo(tmp: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    subprocess.run(["git", "init", "-q", str(tmp)], check=True)
    subprocess.run(["git", "-C", str(tmp), "add", "-A"], check=True)
    return tmp


def test_detect_mixed_repo(tmp_path):
    repo = make_repo(tmp_path, {
        "app/main.py": "print(1)\n",
        "requirements.txt": "flask==2.0\n",
        "infra/main.tf": 'resource "x" "y" {}\n',
        "k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\n",
        "site.yml": "- hosts: all\n  tasks: []\n",
        "Dockerfile": "FROM alpine\n",
        "node_modules/x/index.js": "x\n",
    })
    p = detect.plan(repo, POLICY, "o/r")
    assert p["scans"] == ["secrets", "sast", "sca", "iac", "ansible"]
    assert p["mode"] == "audit"
    assert any("Dockerfile" in n for n in p["notes"])


def test_detect_profile_and_policy_override(tmp_path):
    repo = make_repo(tmp_path, {
        "README.md": "docs only\n",
        ".scan-profile.yml": "skip: [secrets]\nimage: reg/app:1\nmode: audit\n",
    })
    p = detect.plan(repo, POLICY, "o/strict")
    assert p["scans"] == ["secrets", "container"]   # secrets can't be skipped
    assert p["mode"] == "enforce"                   # central policy wins
    assert p["image"] == "reg/app:1"


def test_collect_merges_trivy(tmp_path):
    src, dst = tmp_path / "raw", tmp_path / "out"
    src.mkdir()
    (src / "trivy-sca.json").write_text(json.dumps({"Results": [{"Target": "requirements.txt",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "PkgName": "flask"}]}]}))
    (src / "trivy-iac.json").write_text(json.dumps({"Results": [{"Target": "main.tf",
        "Misconfigurations": [{"ID": "AVD-1", "Severity": "HIGH", "Status": "FAIL"},
                              {"ID": "AVD-2", "Severity": "HIGH", "Status": "PASS"}]}]}))
    (src / "gitleaks.json").write_text(json.dumps([{"RuleID": "aws-key", "File": "a.py", "StartLine": 3}]))
    f = collect.collect(src, dst)
    assert {x["id"] for x in f} == {"CVE-1", "AVD-1", "aws-key"}
    merged = json.loads((dst / "trivy.json").read_text())
    assert len(merged["Results"]) == 2
    assert json.loads((dst / "present.json").read_text()) == ["iac", "sca", "secrets"]


def test_gate_modes_and_exceptions():
    findings = [
        {"scan": "sca", "id": "CVE-1", "severity": "CRITICAL", "path": "requirements.txt"},
        {"scan": "sca", "id": "CVE-2", "severity": "CRITICAL", "path": "requirements.txt"},
        {"scan": "iac", "id": "AVD-9", "severity": "MEDIUM", "path": "main.tf"},
    ]
    exc = [{"id": "CVE-1", "repo": "o/*", "reason": "r", "owner": "k", "expires": "2027-01-01"},
           {"id": "CVE-2", "reason": "r", "owner": "k", "expires": "2026-01-01"}]
    today = dt.date(2026, 12, 3)
    audit = gate.judge(findings, POLICY, exc, "o/r", "audit", today, ["sca", "iac"], ["sca", "iac"])
    assert not audit["fail"] and audit["notify"]
    assert [x["id"] for x in audit["accepted"]] == ["CVE-1"]
    assert [x["id"] for x in audit["expired_exceptions"]] == ["CVE-2"]
    enforce = gate.judge(findings, POLICY, exc, "o/r", "enforce", today, ["sca", "iac"], ["sca", "iac"])
    assert enforce["fail"]
    clean = gate.judge(findings[2:], POLICY, [], "o/r", "enforce", today, ["iac"], ["iac"])
    assert not clean["fail"] and not clean["notify"]
    missing = gate.judge([], POLICY, [], "o/r", "enforce", today, ["sca"], [])
    assert missing["fail"] and missing["missing_scans"] == ["sca"]


def test_repo_slug_matches_ci_triage():
    assert upload_s3.repo_slug("kere-sifon/censcan") == "kere-sifon__censcan"


def test_default_enforce_and_profile_cannot_relax(tmp_path):
    policy = {"default_mode": "enforce", "repos": {"o/tuning": {"mode": "audit"}}}
    repo = make_repo(tmp_path, {"a.py": "x=1\n", ".scan-profile.yml": "mode: audit\n"})
    p = detect.plan(repo, policy, "o/r")
    assert p["mode"] == "enforce"
    assert any("only policy.yml can relax" in n for n in p["notes"])
    assert detect.plan(repo, policy, "o/tuning")["mode"] == "audit"


def test_settings_config_with_variable_override(monkeypatch):
    cfg = {"runner": "arc-set", "s3_bucket": "b", "aws_region": ""}
    s = detect.settings(cfg)
    assert s["runner"] == "arc-set" and s["s3_bucket"] == "b" and s["aws_region"] == "us-east-1"
    monkeypatch.setenv("VAR_SCAN_RESULTS_S3_BUCKET", "from-var")
    assert detect.settings(cfg)["s3_bucket"] == "from-var"
    assert detect.settings({}, "input-runner")["runner"] == "input-runner"
    assert detect.settings({})["runner"] == "ubuntu-latest"


def test_fork_pr_never_uses_home_runner(monkeypatch):
    monkeypatch.setenv("IS_FORK_PR", "true")
    assert detect.settings({"runner": "homelab-k8s"})["runner"] == "ubuntu-latest"


def test_disabled_repo_plans_no_scans(tmp_path):
    repo = make_repo(tmp_path, {"a.py": "x=1\n", "main.tf": "x\n"})
    p = detect.plan(repo, {"default_mode": "enforce", "disabled": ["o/off"]}, "o/off")
    assert p["disabled"] and p["scans"] == []
    assert not detect.plan(repo, {"disabled": ["o/off"]}, "o/on")["disabled"]
    v = gate.judge([], {}, [], "o/off", "enforce", dt.date(2026, 12, 3), [], [])
    assert not v["fail"] and not v["notify"]


def test_other_scanners_detected_and_blocking(tmp_path):
    policy = {"other_scanners": "block", "other_scanner_patterns": ["github/codeql-action", "npm audit", "semgrep"],
              "gates": {"policy": ["HIGH"]}}
    repo = make_repo(tmp_path, {
        "a.py": "x=1\n",
        ".github/workflows/ci.yml": "steps:\n  - uses: github/codeql-action/init@v3\n  - run: npm audit\n  # semgrep later\n",
        ".github/workflows/security-scan.yml": "    uses: kere-sifon/censcan/.github/workflows/scan.yml@main\n",
        ".github/dependabot.yml": "version: 2\n",
    })
    p = detect.plan(repo, policy, "o/r")
    assert [(o["path"], o["match"]) for o in p["other_scanners"]] == [
        (".github/workflows/ci.yml", "github/codeql-action"), (".github/workflows/ci.yml", "npm audit"),
        (".github/dependabot.yml", "dependabot")]
    f = gate.policy_findings(p["other_scanners"], policy)
    v = gate.judge(f, policy, [], "o/r", "enforce", dt.date(2026, 12, 4), [], [])
    assert v["fail"] and len(v["blocking"]) == 3
    assert gate.policy_findings(p["other_scanners"], {**policy, "other_scanners": "warn"})[0]["severity"] == "MEDIUM"
    assert detect.plan(repo, {**policy, "other_scanners": "off"}, "o/r")["other_scanners"] == []
    assert detect.plan(repo, policy, "kere-sifon/censcan")["other_scanners"] == []


def test_ungated_deploy_detected(tmp_path):
    policy = {"ungated_deploys": "block", "deploy_patterns": ["kubectl (apply|set image)", "deploy\\.sh"],
              "gates": {"policy": ["HIGH"]}}
    gated = """jobs:
  censcan:
    uses: kere-sifon/censcan/.github/workflows/scan.yml@main
  build:
    needs: censcan
    runs-on: x
    steps: [{run: make}]
  deploy:
    needs: build
    runs-on: x
    steps: [{run: deploy/deploy.sh all}]
"""
    ungated = """jobs:
  deploy:
    runs-on: x
    steps: [{run: kubectl apply -f k8s/}]
"""
    repo = make_repo(tmp_path, {".github/workflows/deploy.yml": gated, ".github/workflows/hotfix.yml": ungated})
    p = detect.plan(repo, policy, "o/r")
    assert [(u["path"], u["job"]) for u in p["ungated_deploys"]] == [(".github/workflows/hotfix.yml", "deploy")]
    f = gate.policy_findings(p["ungated_deploys"], policy)
    assert f[0]["id"] == "ungated-deploy" and f[0]["severity"] == "HIGH"
    assert detect.plan(repo, {**policy, "ungated_deploys": "off"}, "o/r")["ungated_deploys"] == []
