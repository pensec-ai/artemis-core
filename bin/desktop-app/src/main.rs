//! Thin launcher for the Tauri desktop app.
//!
//! All the real work lives in `lib.rs` — this file exists because Tauri's
//! mobile entry-point macro wants a library target. Opening the exe on
//! Windows runs `fn main` here, which just forwards to
//! `artemis_desktop_lib::run` (the `tauri::Builder` that sets up commands,
//! spawns the proxy runtime, etc.).

// Prevents an extra console window on Windows in release; keep stdout in dev
// so `cargo run` users still see tracing output.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    artemis_desktop_lib::run();
}
