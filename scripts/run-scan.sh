#!/usr/bin/env bash
# Run one scan type and write its raw JSON into OUT_DIR.
#   run-scan.sh <secrets|sast|sca|iac|container|ansible> <out-dir>
# Env (set by scan.yml from the detect plan):
#   IMAGE_REF, SEMGREP_CONFIG, IGNORE_UNFIXED (true|false), EXCLUDE_PATHS (comma list)
#   TRIVY_DB_REPOSITORY (optional, e.g. a Nexus proxy of ghcr.io/aquasecurity/trivy-db)
# Findings never fail this script; only a broken scanner does. The report job gates.
set -euo pipefail

SCAN="${1:?scan type}"
OUT="${2:?out dir}"
mkdir -p "$OUT"

# Pinned scanner versions. Bump here; checksums are verified on download.
TRIVY_VERSION="0.77.0"
GITLEAKS_VERSION="8.30.1"
SEMGREP_VERSION="1.188.0"
ANSIBLE_LINT_VERSION="26.11.1"

BIN="${RUNNER_TEMP:-/tmp}/censcan-bin"
mkdir -p "$BIN"
export PATH="$BIN:$PATH"

case "$(uname -m)" in
  x86_64)  TRIVY_ARCH="Linux-64bit"; GL_ARCH="linux_x64" ;;
  aarch64|arm64) TRIVY_ARCH="Linux-ARM64"; GL_ARCH="linux_arm64" ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac

fetch_verified() {  # url checksums_url asset_name
  local url="$1" sums="$2" asset="$3" tmp
  tmp="$(mktemp -d)"
  curl -fsSL --retry 3 -o "$tmp/$asset" "$url"
  curl -fsSL --retry 3 -o "$tmp/sums.txt" "$sums"
  (cd "$tmp" && grep " ${asset}\$" sums.txt | sha256sum -c -) >&2
  tar -xzf "$tmp/$asset" -C "$BIN"
  rm -rf "$tmp"
}

install_trivy() {
  command -v trivy >/dev/null && trivy --version | grep -q "$TRIVY_VERSION" && return
  local a="trivy_${TRIVY_VERSION}_${TRIVY_ARCH}.tar.gz"
  fetch_verified "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/$a" \
    "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" "$a"
}

install_gitleaks() {
  local a="gitleaks_${GITLEAKS_VERSION}_${GL_ARCH}.tar.gz"
  fetch_verified "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/$a" \
    "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" "$a"
}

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
    semgrep scan --config "${SEMGREP_CONFIG:-p/default}" --metrics=off --json \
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
