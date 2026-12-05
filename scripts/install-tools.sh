#!/usr/bin/env bash
# Pinned scanner installers shared by run-scan.sh and the weekly history scan.
# Source it: . scripts/install-tools.sh ; then install_trivy / install_gitleaks.
# Pinned scanner versions. Bump here; checksums are verified on download.
TRIVY_VERSION="0.77.0"
GITLEAKS_VERSION="8.30.1"
SEMGREP_VERSION="1.188.0"
ANSIBLE_LINT_VERSION="26.11.1"
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy:2.17.1"   # OWASP ZAP for the dast scan
SONAR_SCAN_VERSION="5.1.0"                  # official SonarSource npm scanner (@sonar/scan)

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

