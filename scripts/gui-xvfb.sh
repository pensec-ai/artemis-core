#!/usr/bin/env bash
# Launch the real Artemis desktop app inside a virtual X display and
# screenshot it. Full stack: real React + Tauri IPC + Rust backend.
#
# Usage: scripts/gui-xvfb.sh [seconds_to_wait] [out.png]
# WebKitGTK under Xvfb needs software GL + compositing off.
set -u

WAIT="${1:-6}"
OUT="${2:-/tmp/artemis-gui.png}"
BIN="target/debug/artemis-desktop"
DISP=":99"

export DISPLAY="$DISP"
export WEBKIT_DISABLE_COMPOSITING_MODE=1
export WEBKIT_DISABLE_DMABUF_RENDERER=1
export LIBGL_ALWAYS_SOFTWARE=1
export GDK_BACKEND=x11

# Start Xvfb if not already up.
if ! xdpyinfo -display "$DISP" >/dev/null 2>&1; then
  Xvfb "$DISP" -screen 0 1400x900x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
  XVFB_PID=$!
  sleep 1
fi

# Launch the app in the background.
"$BIN" >/tmp/artemis-app.log 2>&1 &
APP_PID=$!

sleep "$WAIT"

# Screenshot the whole virtual screen.
scrot -o "$OUT" 2>/tmp/scrot.log && echo "screenshot: $OUT" || echo "scrot failed: $(cat /tmp/scrot.log)"

echo "=== app log (tail) ==="
tail -15 /tmp/artemis-app.log

# Leave the app running for a follow-up interaction if a caller wants it;
# otherwise clean up.
if [ "${KEEP:-0}" != "1" ]; then
  kill "$APP_PID" 2>/dev/null
fi
echo "APP_PID=$APP_PID"
