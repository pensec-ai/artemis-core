#!/usr/bin/env bash
# One-time setup for the GUI harnesses on a fresh (ephemeral) container.
# Installs the native deps the Tauri app + the screenshot tooling need,
# then the frontend's node deps (incl. playwright for Level 1).
#
# Safe to re-run. See gui-harness/README.md for usage after this.
set -euo pipefail

echo "== apt deps (Tauri webview + virtual display + screenshot/input) =="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \
  librsvg2-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev libxdo-dev \
  patchelf pkg-config build-essential \
  xvfb x11-utils scrot xdotool libgl1-mesa-dri mesa-utils

echo "== frontend node deps =="
cd "$(dirname "$0")/../frontend/apps/desktop"
pnpm install

echo "== done. Next: =="
echo "  Level 1 (browser + mocked backend):"
echo "    pnpm dev &                         # Vite on :1420"
echo "    node gui-harness/run.mjs           # screenshots -> gui-harness/shots/"
echo "  Level 2 (real Tauri app under Xvfb):"
echo "    pnpm build                         # frontend -> dist/"
echo "    (cd ../../.. && cargo build -p artemis-desktop --bin artemis-desktop)"
echo "    (cd ../../.. && bash scripts/gui-xvfb.sh 9 /tmp/artemis.png)"
