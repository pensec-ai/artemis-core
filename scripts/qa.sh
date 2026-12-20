#!/usr/bin/env bash
#
# Artemis local QA gate — the same checks CI runs. Run before opening a PR.
# Usage: ./scripts/qa.sh [--fast]
#   --fast   skip the frontend production build (keeps typecheck)
#
# Exit code is non-zero if any stage fails; a summary is printed at the end.

set -uo pipefail
cd "$(dirname "$0")/.."

FAST=0
[[ "${1:-}" == "--fast" ]] && FAST=1

PASS=(); FAIL=()
stage() {
  local name="$1"; shift
  echo ""
  echo "=== $name ==="
  if "$@"; then PASS+=("$name"); else FAIL+=("$name"); fi
}

stage "rustfmt"        cargo fmt --all -- --check
stage "clippy"         cargo clippy --workspace --all-targets -- -D warnings
stage "cargo test"     cargo test --workspace --no-fail-fast

if command -v pnpm >/dev/null 2>&1; then
  stage "frontend deps" bash -c 'cd frontend && pnpm install --frozen-lockfile'
  stage "frontend tsc"  bash -c 'cd frontend && pnpm -C apps/desktop exec tsc --noEmit'
  if [[ "$FAST" -eq 0 ]]; then
    stage "frontend build" bash -c 'cd frontend && pnpm -C apps/desktop build'
  fi
else
  echo "WARN: pnpm not found — skipping frontend checks"
fi

echo ""
echo "================ QA SUMMARY ================"
for s in "${PASS[@]:-}"; do [[ -n "$s" ]] && echo "  PASS  $s"; done
for s in "${FAIL[@]:-}"; do [[ -n "$s" ]] && echo "  FAIL  $s"; done
echo "==========================================="

[[ "${#FAIL[@]}" -eq 0 ]] && { echo "All QA stages passed."; exit 0; } || { echo "${#FAIL[@]} stage(s) failed."; exit 1; }
