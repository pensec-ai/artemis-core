#!/usr/bin/env bash
# Top-level test runner for Artemis. Exists so contributors don't have to
# remember which crates have which subset of tests, and so CI can call one
# script.
#
#   ./scripts/run-tests.sh             # everything that runs without GTK
#   ./scripts/run-tests.sh quick       # just the unit tests (~10s)
#   ./scripts/run-tests.sh rust        # cargo test for non-Tauri crates
#   ./scripts/run-tests.sh frontend    # tsc -b on the desktop frontend
#   ./scripts/run-tests.sh smoke       # spin up the test target + run smoke.js
#   ./scripts/run-tests.sh full        # all of the above
#
# Every section prints a header, runs, and exits non-zero on failure.

set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

MODE="${1:-default}"
FAILED=0

# The whole workspace EXCEPT the two Tauri crates (which need GTK/pkg-config and
# can't build headless). Using --workspace rather than a hand-maintained -p list
# so security-critical suites can't silently fall out of the gate: this now
# covers artemis-agent (egress/airgap) and artemis-plugins-host (sandbox bounds),
# which the old 11-crate list omitted, plus tools/scanner/crawler/sessions/etc.
RUST_CRATES=(
  --workspace
  --exclude artemis-ipc
  --exclude artemis-desktop
)

run() {
  local label="$1"
  shift
  echo
  echo "::: $label :::"
  if "$@"; then
    echo "ok  $label"
  else
    echo "FAIL $label"
    FAILED=$((FAILED + 1))
  fi
}

rust_unit() {
  cargo test --lib "${RUST_CRATES[@]}"
}

rust_integration() {
  # Integration tests live in `tests/` — they pull up real proxies, real
  # sockets, real h2/ws clients. Slower but catch bugs the unit tests miss.
  cargo test --tests "${RUST_CRATES[@]}"
}

rust_doc_examples() {
  cargo test --doc "${RUST_CRATES[@]}"
}

frontend_typecheck() {
  if ! command -v pnpm >/dev/null 2>&1; then
    echo "pnpm not installed; skipping frontend typecheck"
    return 0
  fi
  (
    cd frontend/apps/desktop
    pnpm exec tsc -b --force
  )
}

# Spin up the test target, run its self-test, then tear it down. The smoke
# script hits http/h2/ws — anything broken there means our Rust e2e tests
# are running against a misconfigured fixture, not the proxy.
#
# We `exec node server.js` (not `pnpm start`) so `$!` is the actual server
# PID we can kill cleanly. Going through `pnpm start` orphans the Node
# process when the script exits and the next CI run hits EADDRINUSE.
test_target_smoke() {
  if ! command -v pnpm >/dev/null 2>&1; then
    echo "pnpm not installed; skipping test-target smoke"
    return 0
  fi
  (
    cd test-target
    pnpm install --ignore-workspace --silent
    node server.js >/tmp/artemis-test-target.log 2>&1 &
    local pid=$!
    trap "kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true" EXIT
    for _ in {1..40}; do
      if curl -sf http://127.0.0.1:4000/api/items >/dev/null 2>&1 \
         && curl -skf https://127.0.0.1:4444/api/items >/dev/null 2>&1; then
        break
      fi
      sleep 0.25
    done
    node smoke.js
    local rc=$?
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    return $rc
  )
}

case "$MODE" in
  quick)
    run "rust unit"               rust_unit
    ;;
  rust)
    run "rust unit"               rust_unit
    run "rust integration"        rust_integration
    run "rust doc"                rust_doc_examples
    ;;
  frontend)
    run "frontend tsc"            frontend_typecheck
    ;;
  smoke)
    run "test-target smoke"       test_target_smoke
    ;;
  full)
    run "rust unit"               rust_unit
    run "rust integration"        rust_integration
    run "rust doc"                rust_doc_examples
    run "frontend tsc"            frontend_typecheck
    run "test-target smoke"       test_target_smoke
    ;;
  default)
    run "rust unit"               rust_unit
    run "rust integration"        rust_integration
    run "frontend tsc"            frontend_typecheck
    ;;
  *)
    echo "unknown mode '$MODE'. usage: $0 [quick|rust|frontend|smoke|full]" >&2
    exit 2
    ;;
esac

if [[ $FAILED -gt 0 ]]; then
  echo
  echo "$FAILED section(s) failed"
  exit 1
fi
echo
echo "all sections passed"
