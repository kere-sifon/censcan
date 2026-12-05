#!/usr/bin/env bash
# Open a PR adding templates/security-scan.yml to every kere-sifon repo that lacks it.
#   enroll.sh <org> [--apply]      (dry run without --apply)
# Needs GH_TOKEN with contents:write, pull_requests:write and workflows:write on the repos.
# Repos listed under enroll_skip in policy.yml, forks, archived repos and censcan itself are left alone.
set -euo pipefail

ORG="${1:?org}"; APPLY="${2:-}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TEMPLATE="$HERE/templates/security-scan.yml"
TARGET=".github/workflows/security-scan.yml"
BRANCH="censcan/enroll"
SKIP="$(python3 -c "import yaml;p=yaml.safe_load(open('$HERE/policy.yml'));print('\n'.join((p.get('enroll_skip') or [])+(p.get('disabled') or [])))")"
SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/stdout}"

echo "| Repo | Status | Other scanning (censcan should be the only one) | Deploys not gated on censcan |" >> "$SUMMARY"; echo "|---|---|---|---|" >> "$SUMMARY"
# Anything here in a repo's workflows means scanning outside censcan.
OTHER_SCANNERS="$(python3 -c "import yaml;print('|'.join(yaml.safe_load(open('$HERE/policy.yml')).get('other_scanner_patterns') or ['^\$']))")"
row() { echo "| $1 | $2 | ${3:-none} | ${UNGATED:-none} |" >> "$SUMMARY"; }
# Same check as the gate (scripts/detect.py ungated_deploys) on a repo's downloaded workflows.
ungated_for() {
  python3 - "$1" "$HERE" "$2" <<'PYX'
import sys; from pathlib import Path
sys.path.insert(0, sys.argv[2] + "/scripts")
import detect, yaml
policy = yaml.safe_load(open(sys.argv[2] + "/policy.yml"))
hits = detect.ungated_deploys(Path(sys.argv[1]), policy, sys.argv[3])
print(", ".join(f"{Path(h['path']).name}:{h['job']}" for h in hits))
PYX
}
CONTENT_B64="$(base64 -w0 < "$TEMPLATE")"
PR_BODY="$(cat <<BODY
Adds the thin caller for [censcan](https://github.com/$ORG/censcan). Scans are picked from this repo's contents; tune them with an optional \`.scan-profile.yml\`.

The scan runs in **enforce** mode: it fails until findings are fixed or accepted in censcan's \`exceptions.yml\`.

If this repo has its own build/deploy workflow, call censcan from that instead (see censcan's \`templates/pipeline-gate.yml\`) so later jobs wait on the scan. The enroll job counts either as enrolled.

Opened automatically by censcan's enroll job.
BODY
)"

gh repo list "$ORG" --limit 500 --no-archived --source --json nameWithOwner,defaultBranchRef \
  --jq '.[] | select(.defaultBranchRef != null) | "\(.nameWithOwner) \(.defaultBranchRef.name)"' |
while read -r repo branch; do
  [ "$repo" = "$ORG/censcan" ] && continue
  UNGATED=""
  if grep -qx "$repo" <<< "$SKIP"; then row "$repo" "skipped (enroll_skip/disabled)" "not checked"; continue; fi

  # Enrolled already if any workflow calls censcan's scan.yml (standalone caller or pipeline gate).
  gated=""
  # gh api prints GitHub's error body on stdout for a 404, so only trust output when it succeeded.
  wfs=""
  if out="$(gh api "repos/$repo/contents/.github/workflows?ref=$branch" --jq '.[] | select(.type=="file") | .path' 2>/dev/null)"; then
    wfs="$out"
  fi
  others=""; UNGATED=""
  wfcopy="$(mktemp -d)"; mkdir -p "$wfcopy/.github/workflows"
  for wf in $wfs; do
    body="$(gh api -H "Accept: application/vnd.github.raw" "repos/$repo/contents/$wf?ref=$branch" 2>/dev/null)" || continue
    printf '%s\n' "$body" > "$wfcopy/$wf"
    if [ "$wf" != "$TARGET" ] && grep -q "$ORG/censcan/.github/workflows/scan.yml@" <<< "$body"; then gated="$wf"; fi
    hits="$(grep -v "censcan" <<< "$body" | grep -ioE "$OTHER_SCANNERS" | tr 'A-Z' 'a-z' | sort -u | paste -sd, - || true)"
    [ -n "$hits" ] && others="${others:+$others; }$(basename "$wf"): $hits"
  done
  UNGATED="$(ungated_for "$wfcopy" "$repo" 2>/dev/null || echo "check failed")"; rm -rf "$wfcopy"
  if gh api "repos/$repo/contents/.github/dependabot.yml?ref=$branch" >/dev/null 2>&1; then
    others="${others:+$others; }dependabot.yml"
  fi
  if [ -n "$gated" ]; then row "$repo" "enrolled (pipeline gate in $gated)" "$others"; continue; fi

  current=""
  if out="$(gh api "repos/$repo/contents/$TARGET?ref=$branch" --jq .content 2>/dev/null)"; then
    current="$(tr -d '\n' <<< "$out")"
  fi
  if [ -n "$current" ]; then
    if [ "$current" = "$CONTENT_B64" ]; then status="enrolled"; else status="enrolled (differs from template)"; fi
    row "$repo" "$status" "$others"; continue
  fi
  if [ -n "$(gh pr list -R "$repo" --head "$BRANCH" --state open --json number --jq '.[].number' 2>/dev/null || true)" ]; then
    row "$repo" "PR already open" "$others"; continue
  fi
  if [ "$APPLY" != "--apply" ]; then row "$repo" "would open PR (dry run)" "$others"; continue; fi

  base_sha="$(gh api "repos/$repo/git/ref/heads/$branch" --jq .object.sha)"
  gh api -X POST "repos/$repo/git/refs" -f ref="refs/heads/$BRANCH" -f sha="$base_sha" >/dev/null 2>&1 || \
    gh api -X PATCH "repos/$repo/git/refs/heads/$BRANCH" -f sha="$base_sha" -F force=true >/dev/null
  gh api -X PUT "repos/$repo/contents/$TARGET" -f message="ci: enroll in censcan security scanning" \
    -f content="$CONTENT_B64" -f branch="$BRANCH" >/dev/null
  url="$(gh pr create -R "$repo" --base "$branch" --head "$BRANCH" \
    --title "ci: enroll in censcan security scanning" \
    --body "$PR_BODY")"
  row "$repo" "PR opened: $url" "$others"
done
