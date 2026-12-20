# Contributing to Artemis

Thanks for your interest in improving Artemis, an AI-assisted web-security
testing tool. This guide covers the essentials; the architecture is documented
in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Ground rules

- **Only test systems you are authorized to test.** Artemis generates attack
  traffic. Do not use it, or build features primarily designed, to attack
  systems without permission.
- Be respectful and constructive in issues and pull requests.
- Security issues: do **not** open a public issue, see
  [`SECURITY.md`](SECURITY.md).

## Development setup

Prerequisites: a recent stable Rust toolchain (see `rust-version` in
`Cargo.toml`), `pnpm` for the frontend, and the platform's Tauri build
dependencies (see the Tauri docs).

```bash
# Rust workspace
cargo build --workspace
cargo test  --workspace

# Frontend (from frontend/)
pnpm install
pnpm -C apps/desktop exec tsc --noEmit
pnpm -C apps/desktop build

# Run the full local QA suite (Rust + frontend + lint):
./scripts/qa.sh
```

A deliberately-vulnerable local target for end-to-end testing lives under
`test-target/`; start it with `pnpm start` from that directory.

## Before you open a PR

Run and pass, locally:

1. `cargo fmt --all` (formatting is CI-enforced).
2. `cargo clippy --workspace --all-targets -- -D warnings`.
3. `cargo test --workspace`.
4. For frontend changes: `pnpm -C apps/desktop exec tsc --noEmit` and
   `pnpm -C apps/desktop build`.

`./scripts/qa.sh` runs all of the above.

## Conventions

- **Error handling:** domain crates expose typed errors (`thiserror`);
  orchestration/store crates use `anyhow`; the Tauri/IPC boundary returns
  `Result<_, String>`.
- **New capability-bus tools:** implement `ToolHandler`, register in
  `crates/tools/src/lib.rs::register_all`, add the tool to the catalogue test
  (`crates/tools/tests/catalogue.rs`) and bump `TOOL_COUNT`. Pick the right
  tier (Low = read-only, Medium = state-changing, High = generates traffic).
  See [`docs/API.md`](docs/API.md).
- **Egress:** all outbound target traffic must go through `SendEngine` so the
  scope + SSRF gate applies. Never open sockets to targets directly.
- **DB schema:** append a new migration to `MIGRATIONS` in
  `crates/history/src/schema.rs` (never edit an existing one); they apply in
  order and each runs in its own transaction.
- **Tests:** add regression tests with fixes. Prefer hermetic tests (in-process
  servers) over network access. Tests that must reach localhost call
  `SendEngine::allow_private_targets(true)`.
- Keep comments purposeful, let the code speak; document the *why*, not the
  *what*.

## Commit / PR

- Keep PRs focused; describe what changed and why. Reference issues.
- CI must be green. Maintainers review for correctness, security posture, and
  consistency with the conventions above.
