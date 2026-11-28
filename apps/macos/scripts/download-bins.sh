#!/usr/bin/env bash
set -euo pipefail

# Downloads AND SHA-256 verifies official Xray-core v26.11.9, tun2socks v2.7.0 (arm64 + x64)
# and pinned runetfreedom geoip.dat / geosite.dat (tag 202611272338) for AirlinesVPN macOS build.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_DIR="$APP_DIR/bin"

XRAY_VER="v26.11.9"
T2S_VER="v2.7.0"
GEO_TAG="202611272338"

SHA_XRAY_ARM64="233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26"
SHA_XRAY_X64="488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0"
SHA_T2S_ARM64="7c5ebfe2ffb60ecf6e958cc5bbf3e06e74b8b33575ffbb4ba4f6f785a647f1ad"
SHA_T2S_X64="6e654da8bab9ca1645862f0e251a69980e0966680713011feea7b1e5901b2a95"
SHA_GEOIP="e3827bf79d1fbba9bd94a92214909d4b250358356a6c72729848875c8f331579"
SHA_GEOSITE="f41d3b9cf49cf39c94a8bf90d848dfe61fdf7b2c391090d3ddd62a799498bcd6"

verify_sha256() {
  local file="$1"
  local expected="$2"
  local actual
  if command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    actual="$(sha256sum "$file" | awk '{print $1}')"
  fi
  if [ "$actual" != "$expected" ]; then
    echo "FATAL: SHA-256 mismatch for $file (expected $expected, got $actual)" >&2
    exit 1
  fi
  echo "  [SHA256 OK] $(basename "$file")"
}

mkdir -p "$BIN_DIR/arm64" "$BIN_DIR/x64" "$BIN_DIR/geo"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "=== Downloading & verifying Xray-core $XRAY_VER (arm64 + x64) ==="
curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VER/Xray-macos-arm64-v8a.zip" -o "$TMP/xray-arm64.zip"
verify_sha256 "$TMP/xray-arm64.zip" "$SHA_XRAY_ARM64"
unzip -qo "$TMP/xray-arm64.zip" xray -d "$BIN_DIR/arm64"
chmod 755 "$BIN_DIR/arm64/xray"

curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VER/Xray-macos-64.zip" -o "$TMP/xray-x64.zip"
verify_sha256 "$TMP/xray-x64.zip" "$SHA_XRAY_X64"
unzip -qo "$TMP/xray-x64.zip" xray -d "$BIN_DIR/x64"
chmod 755 "$BIN_DIR/x64/xray"

echo "=== Downloading & verifying tun2socks $T2S_VER (arm64 + x64) ==="
curl -fsSL "https://github.com/xjasonlyu/tun2socks/releases/download/$T2S_VER/tun2socks-darwin-arm64.zip" -o "$TMP/t2s-arm64.zip"
verify_sha256 "$TMP/t2s-arm64.zip" "$SHA_T2S_ARM64"
unzip -qo "$TMP/t2s-arm64.zip" -d "$TMP/t2s-arm64"
mv "$TMP/t2s-arm64/tun2socks-darwin-arm64" "$BIN_DIR/arm64/tun2socks"
chmod 755 "$BIN_DIR/arm64/tun2socks"

curl -fsSL "https://github.com/xjasonlyu/tun2socks/releases/download/$T2S_VER/tun2socks-darwin-amd64.zip" -o "$TMP/t2s-x64.zip"
verify_sha256 "$TMP/t2s-x64.zip" "$SHA_T2S_X64"
unzip -qo "$TMP/t2s-x64.zip" -d "$TMP/t2s-x64"
mv "$TMP/t2s-x64/tun2socks-darwin-amd64" "$BIN_DIR/x64/tun2socks"
chmod 755 "$BIN_DIR/x64/tun2socks"

echo "=== Downloading & verifying runetfreedom geoip.dat + geosite.dat ($GEO_TAG) ==="
curl -fsSL "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/download/$GEO_TAG/geoip.dat" -o "$BIN_DIR/geo/geoip.dat"
verify_sha256 "$BIN_DIR/geo/geoip.dat" "$SHA_GEOIP"

curl -fsSL "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/download/$GEO_TAG/geosite.dat" -o "$BIN_DIR/geo/geosite.dat"
verify_sha256 "$BIN_DIR/geo/geosite.dat" "$SHA_GEOSITE"

echo "=== All binaries verified and ready in $BIN_DIR ==="
ls -lh "$BIN_DIR/arm64" "$BIN_DIR/x64" "$BIN_DIR/geo"
