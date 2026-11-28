#!/usr/bin/env bash
set -euo pipefail

# One-command macOS builder for AirlinesVPN (produces .dmg + .zip for Apple Silicon M1-M4 & Intel)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$APP_DIR"

if [ ! -f "bin/arm64/xray" ] || [ ! -f "bin/x64/xray" ] || [ ! -f "bin/geo/geoip.dat" ]; then
  bash scripts/download-bins.sh
fi

npm ci
node test_core.js
npm run build

echo ""
echo "=== AirlinesVPN macOS build complete! ==="
ls -lh dist/*.dmg dist/*.zip
