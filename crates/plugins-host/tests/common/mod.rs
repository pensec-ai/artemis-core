//! Shared test helpers: an RAII temp dir and fixture staging.
//!
//! Loading a Tier B plugin now requires an opt-in that persists a marker file
//! into the plugin directory, and the host confines a plugin's `entry` to its
//! own directory. Tests therefore stage fixtures into a throwaway temp plugin
//! directory rather than loading straight out of the repo `fixtures/` tree, so
//! nothing is written back into the source checkout.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static CTR: AtomicU64 = AtomicU64::new(0);

/// A uniquely-named temp directory, removed on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new() -> Self {
        let n = CTR.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "artemis-plugins-test-{}-{}-{}",
            std::process::id(),
            n,
            nanos
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        TempDir { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// Recursively copy `src` into `dst`, preserving Unix permissions (so an
/// executable plugin entry stays executable).
pub fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create dst dir");
    for entry in std::fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let ft = entry.file_type().expect("file type");
        let to = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).expect("copy file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(entry.path()) {
                    let _ = std::fs::set_permissions(
                        &to,
                        std::fs::Permissions::from_mode(meta.permissions().mode()),
                    );
                }
            }
        }
    }
}

/// Stage one fixture plugin (`fixtures/<name>`) into a fresh temp plugin
/// directory. Returns the temp-dir guard (keep it alive) and the plugin-dir
/// path to pass to `PluginHost::new`.
pub fn stage_fixture(name: &str) -> (TempDir, PathBuf) {
    let tmp = TempDir::new();
    let plugin_dir = tmp.path().to_path_buf();
    copy_dir(&fixtures_dir().join(name), &plugin_dir.join(name));
    (tmp, plugin_dir)
}

/// Write a bare plugin directory (`<plugin_dir>/<name>/manifest.toml`) with the
/// given manifest text and no entry file. Returns the plugin-dir path. Used by
/// the entry-confinement tests, which supply their own (malicious) `entry`.
pub fn write_manifest(plugin_dir: &Path, name: &str, manifest_toml: &str) {
    let dir = plugin_dir.join(name);
    std::fs::create_dir_all(&dir).expect("create plugin subdir");
    std::fs::write(dir.join("manifest.toml"), manifest_toml).expect("write manifest");
}
