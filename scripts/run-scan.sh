#!/usr/bin/env bash
# Run one scan type and write its raw JSON into OUT_DIR.
#   run-scan.sh <secrets|sast|sca|iac|container|image|dast|ansible> <out-dir>
# Env (set by scan.yml from the detect plan):
#   IMAGE_REF, SEMGREP_CONFIG (comma list), IGNORE_UNFIXED (true|false), EXCLUDE_PATHS (comma list)
#   DOCKERFILES (comma list, for image), DAST_TARGET (URL, for dast)
#   SONAR_* (for quality): SONAR_TOKEN, SONAR_HOST, SONAR_ORG, SONAR_PROJECT, SONAR_COVERAGE,
#   SONAR_PR / SONAR_PR_BRANCH / SONAR_PR_BASE on pull requests, SONAR_SKIP_REASON to skip
#   TRIVY_DB_REPOSITORY (optional, e.g. a Nexus proxy of ghcr.io/aquasecurity/trivy-db)
# Findings never fail this script; only a broken scanner does. The report job gates.
set -euo pipefail

SCAN="${1:?scan type}"
OUT="${2:?out dir}"
mkdir -p "$OUT"

. "$(dirname "$0")/install-tools.sh"

pip_tool() { python3 -m pip install --quiet --disable-pip-version-check "$@"; }

trivy_skip_args() {
  local args=() p
  IFS=',' read -ra parts <<< "${EXCLUDE_PATHS:-}"
  for p in "${parts[@]}"; do [ -n "$p" ] && args+=(--skip-dirs "${p%/}"); done
  if [ ${#args[@]} -gt 0 ]; then printf '%s\n' "${args[@]}"; fi
}

TRIVY_COMMON=(--format json --quiet --timeout 15m)
[ -n "${TRIVY_DB_REPOSITORY:-}" ] && export TRIVY_DB_REPOSITORY
UNFIXED=(); [ "${IGNORE_UNFIXED:-true}" = "true" ] && UNFIXED=(--ignore-unfixed)

case "$SCAN" in
  secrets)
    install_gitleaks
    # Current tree only, values redacted so nothing secret lands in artifacts or S3.
    gitleaks dir . --redact --no-banner --exit-code 0 \
      --report-format json --report-path "$OUT/gitleaks.json"
    ;;
  sast)
    pip_tool "semgrep==${SEMGREP_VERSION}"
    EXCL=(); IFS=',' read -ra parts <<< "${EXCLUDE_PATHS:-}"
    for p in "${parts[@]}"; do [ -n "$p" ] && EXCL+=(--exclude "${p%/}"); done
    CFG=(); IFS=',' read -ra cfgs <<< "${SEMGREP_CONFIG:-p/default}"
    for c in "${cfgs[@]}"; do [ -n "$c" ] && CFG+=(--config "$c"); done
    semgrep scan "${CFG[@]}" --metrics=off --json \
      --output "$OUT/semgrep.json" "${EXCL[@]}" .
    ;;
  sca)
    install_trivy
    mapfile -t SKIP < <(trivy_skip_args)
    trivy fs --scanners vuln "${UNFIXED[@]}" "${TRIVY_COMMON[@]}" "${SKIP[@]}" -o "$OUT/trivy-sca.json" .
    ;;
  iac)
    install_trivy
    mapfile -t SKIP < <(trivy_skip_args)
    trivy config "${TRIVY_COMMON[@]}" "${SKIP[@]}" -o "$OUT/trivy-iac.json" .
    ;;
  container)
    install_trivy
    : "${IMAGE_REF:?container scan needs IMAGE_REF}"
    # Private registries: set TRIVY_USERNAME / TRIVY_PASSWORD from secrets.
    trivy image --scanners vuln "${UNFIXED[@]}" "${TRIVY_COMMON[@]}" -o "$OUT/trivy-container.json" "$IMAGE_REF"
    ;;
  image)
    # Build each Dockerfile locally (never pushed) and scan the result, so the image that
    # ships is checked before deploy. Needs Docker on the runner (your deploy runners have it).
    install_trivy
    command -v docker >/dev/null || { echo "image scan needs docker on the runner" >&2; exit 1; }
    : "${DOCKERFILES:?image scan needs DOCKERFILES}"
    IFS=',' read -ra dfs <<< "$DOCKERFILES"
    n=0
    for df in "${dfs[@]}"; do
      [ -n "$df" ] || continue
      n=$((n + 1)); tag="censcan-local/scan-${GITHUB_RUN_ID:-local}-$n:latest"
      echo "building $df as $tag"
      if ! DOCKER_BUILDKIT=1 docker build --pull -q -f "$df" -t "$tag" "$(dirname "$df")" > "$OUT/build-$n.log" 2>&1; then
        # A Dockerfile that needs build args/secrets the scan doesn't have: report it, don't break the gate.
        tail -5 "$OUT/build-$n.log" >&2
        python3 -c "import json,sys;print(json.dumps({'dockerfile':sys.argv[1]}))" "$df" >> "$OUT/image-build-failed.jsonl"
        continue
      fi
      rm -f "$OUT/build-$n.log"
      trivy image --image-src docker --scanners vuln "${UNFIXED[@]}" "${TRIVY_COMMON[@]}" \
        -o "$OUT/trivy-image-$n.json" "$tag"
      docker rmi -f "$tag" >/dev/null 2>&1 || true
    done
    ;;
  dast)
    # OWASP ZAP baseline: passive scan of a running site (headers, cookies, info leaks).
    # Doesn't attack the target. Report-only flags (-I) so ZAP itself never fails the job.
    : "${DAST_TARGET:?dast scan needs DAST_TARGET}"
    command -v docker >/dev/null || { echo "dast scan needs docker on the runner" >&2; exit 1; }
    chmod 777 "$OUT"
    set +e
    docker run --rm -v "$OUT":/zap/wrk:rw "$ZAP_IMAGE" \
      zap-baseline.py -t "$DAST_TARGET" -J zap.json -I -m 3
    rc=$?
    set -e
    [ -f "$OUT/zap.json" ] || { echo "ZAP produced no report (rc=$rc)" >&2; exit 1; }
    ;;
  quality)
    # SonarQube Cloud analysis. The scanner (official @sonar/scan npm package) uploads the code;
    # sonar_result.py then fetches the quality gate result. Report-only by default (policy gates).
    if [ -n "${SONAR_SKIP_REASON:-}" ]; then
      python3 -c "import json,sys;print(json.dumps({'status':'SKIPPED','reason':sys.argv[1]}))" "$SONAR_SKIP_REASON" > "$OUT/sonar.json"
      echo "quality skipped: $SONAR_SKIP_REASON"; exit 0
    fi
    if [ -z "${SONAR_TOKEN:-}" ]; then
      python3 -c "import json;print(json.dumps({'status':'NOT_CONFIGURED'}))" > "$OUT/sonar.json"
      echo "::warning::SONAR_TOKEN not passed to censcan; quality scan skipped"; exit 0
    fi
    ARGS=(-Dsonar.host.url="$SONAR_HOST" -Dsonar.organization="$SONAR_ORG" -Dsonar.projectKey="$SONAR_PROJECT"
          -Dsonar.sources=. -Dsonar.scm.provider=git)
    EXCL="**/node_modules/**,**/.next/**,**/dist/**,**/build/**,**/coverage/**,**/*.min.js"
    ARGS+=(-Dsonar.exclusions="$EXCL")
    [ "${SONAR_COVERAGE:-false}" = "true" ] || ARGS+=(-Dsonar.coverage.exclusions="**/*")
    if [ -n "${SONAR_PR:-}" ]; then
      ARGS+=(-Dsonar.pullrequest.key="$SONAR_PR" -Dsonar.pullrequest.branch="$SONAR_PR_BRANCH" -Dsonar.pullrequest.base="$SONAR_PR_BASE")
    fi
    # A Sonar-side failure (bad token, wrong org/project key, outage) must not fail the scan job:
    # quality is report-only, so record it as a finding and carry on.
    if ! npx --yes "@sonar/scan@${SONAR_SCAN_VERSION}" "${ARGS[@]}" 2>&1 | tee "$OUT/sonar-scanner.log"; then
      reason=$(grep -m1 -E '\[ERROR\]' "$OUT/sonar-scanner.log" | sed -E 's/.*\[ERROR\] *(ScannerEngine: |Bootstrapper: )?//' || true)
      python3 -c "import json,sys;print(json.dumps({'status':'SCANNER_FAILED','reason':sys.argv[1] or 'scanner exited non-zero'}))" "$reason" > "$OUT/sonar.json"
      echo "::warning::SonarQube Cloud analysis failed: ${reason:-see log}"; exit 0
    fi
    python3 "$(dirname "$0")/sonar_result.py" "$OUT/sonar.json" || {
      python3 -c "import json;print(json.dumps({'status':'SCANNER_FAILED','reason':'could not fetch quality gate result'}))" > "$OUT/sonar.json"
      echo "::warning::could not fetch SonarQube quality gate result"; }
    ;;
  ansible)
    pip_tool "ansible-lint==${ANSIBLE_LINT_VERSION}"
    set +e
    ansible-lint --offline --nocolor -f json > "$OUT/ansible-lint.json"
    rc=$?
    set -e
    # 0 = clean, 2 = violations found; anything else means ansible-lint itself broke.
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then echo "ansible-lint failed (rc=$rc)" >&2; exit "$rc"; fi
    ;;
  *)
    echo "unknown scan type: $SCAN" >&2; exit 1 ;;
esac

echo "$SCAN done: $(ls "$OUT")"
