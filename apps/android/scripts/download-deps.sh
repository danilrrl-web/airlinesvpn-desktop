#!/usr/bin/env bash
# Downloads pinned binary dependencies for AirlinesVPN Android with strict SHA-256 verification.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="${SCRIPT_DIR}/../app"
LIBS_DIR="${APP_DIR}/libs"
ASSETS_DIR="${APP_DIR}/src/main/assets"

mkdir -p "${LIBS_DIR}" "${ASSETS_DIR}"

LIBV2RAY_URL="https://github.com/2dust/AndroidLibXrayLite/releases/download/v26.11.26/libv2ray.aar"
LIBV2RAY_SHA256="7d428665a2c56f6f9beefe3b18e785af1100cc0dc1da39fbfc0691bff7526859"

GEOIP_URL="https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/download/202611272338/geoip.dat"
GEOIP_SHA256="e3827bf79d1fbba9bd94a92214909d4b250358356a6c72729848875c8f331579"

GEOSITE_URL="https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/download/202611272338/geosite.dat"
GEOSITE_SHA256="f41d3b9cf49cf39c94a8bf90d848dfe61fdf7b2c391090d3ddd62a799498bcd6"

download_and_verify() {
  local url="$1"
  local dest="$2"
  local expected="$3"
  local label="$4"

  if [ -f "${dest}" ]; then
    local existing
    existing="$(sha256sum "${dest}" | awk '{print $1}')"
    if [ "${existing}" = "${expected}" ]; then
      echo "[OK] ${label} already present & verified (${existing:0:12}...)"
      return 0
    fi
    rm -f "${dest}"
  fi

  echo "[DL] Downloading ${label}..."
  curl -fsSL --retry 3 --retry-delay 2 -o "${dest}.tmp" "${url}"
  local actual
  actual="$(sha256sum "${dest}.tmp" | awk '{print $1}')"
  if [ "${actual}" != "${expected}" ]; then
    rm -f "${dest}.tmp"
    echo "[ERROR] SHA-256 mismatch for ${label}: expected ${expected}, got ${actual}" >&2
    exit 1
  fi
  mv "${dest}.tmp" "${dest}"
  echo "[OK] ${label} verified (${actual:0:12}...)"
}

download_and_verify "${LIBV2RAY_URL}" "${LIBS_DIR}/libv2ray.aar" "${LIBV2RAY_SHA256}" "libv2ray.aar (Xray v26.11.9)"
download_and_verify "${GEOIP_URL}" "${ASSETS_DIR}/geoip.dat" "${GEOIP_SHA256}" "geoip.dat (runetfreedom)"
download_and_verify "${GEOSITE_URL}" "${ASSETS_DIR}/geosite.dat" "${GEOSITE_SHA256}" "geosite.dat (runetfreedom)"
