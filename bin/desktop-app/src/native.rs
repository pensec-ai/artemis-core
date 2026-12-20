//! Commands for things the webview cannot do itself: open a link in the
//! default browser, and choose or write files through the system dialogs.
//! The plugins are only called from Rust, so the webview needs no permissions
//! for them.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use tauri::{AppHandle, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, FilePath};
use tokio::sync::oneshot;
use url::Url;

/// Links can come from chat text, so only web addresses reach the system opener.
fn web_url(url: &str) -> Result<Url, String> {
    match Url::parse(url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => Ok(u),
        _ => Err("Only http and https links can be opened.".into()),
    }
}

#[tauri::command]
pub async fn open_external(url: String) -> Result<(), String> {
    let url = web_url(&url)?;
    tauri_plugin_opener::open_url(url.as_str(), None::<&str>)
        .map_err(|e| format!("Could not open the link: {e}"))
}

/// Show a dialog and wait for the choice. `None` means it was cancelled.
async fn choose(
    show: impl FnOnce(Box<dyn FnOnce(Option<FilePath>) + Send>),
) -> Result<Option<PathBuf>, String> {
    let (tx, rx) = oneshot::channel();
    show(Box::new(move |path| {
        let _ = tx.send(path);
    }));
    rx.await
        .map_err(|_| "The file dialog could not be opened.".to_string())?
        .map(|p| p.into_path().map_err(|e| e.to_string()))
        .transpose()
}

/// Ask where to save, write the text there and return the path.
#[tauri::command]
pub async fn save_text_file(
    app: AppHandle,
    window: WebviewWindow,
    file_name: String,
    contents: String,
) -> Result<Option<String>, String> {
    let dialog = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_file_name(file_name);
    let Some(path) = choose(|done| dialog.save_file(done)).await? else {
        return Ok(None);
    };
    tokio::fs::write(&path, contents)
        .await
        .map_err(|e| format!("Could not save {}: {e}", path.display()))?;
    Ok(Some(path.display().to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PickKind {
    SaveBundle,
    OpenBundle,
    Folder,
}

/// Choose a path for a workspace export or import. Nothing is read or written.
#[tauri::command]
pub async fn pick_path(
    app: AppHandle,
    window: WebviewWindow,
    kind: PickKind,
) -> Result<Option<String>, String> {
    let dialog = app.dialog().file().set_parent(&window);
    let path = choose(|done| match kind {
        PickKind::SaveBundle => dialog
            .add_filter("Artemis workspace", &["artemis"])
            .set_file_name("workspace.artemis")
            .save_file(done),
        PickKind::OpenBundle => dialog
            .add_filter("Artemis workspace", &["artemis"])
            .pick_file(done),
        PickKind::Folder => dialog.pick_folder(done),
    })
    .await?;
    Ok(path.map(|p| p.display().to_string()))
}

/// The terminal command that starts this copy of Artemis on another workspace.
#[tauri::command]
pub fn workspace_open_command(dir: String) -> Result<String, String> {
    let dir = std::path::absolute(dir).map_err(|e| e.to_string())?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(open_command(&dir, &exe))
}

#[cfg(not(windows))]
fn open_command(dir: &Path, exe: &Path) -> String {
    let quote = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', r"'\''"));
    format!("ARTEMIS_DATA_DIR={} {}", quote(dir), quote(exe))
}

/// PowerShell syntax.
#[cfg(windows)]
fn open_command(dir: &Path, exe: &Path) -> String {
    let quote = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "''"));
    format!("$env:ARTEMIS_DATA_DIR={}; & {}", quote(dir), quote(exe))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_web_links_are_opened() {
        assert!(web_url("https://arti.ms/docs").is_ok());
        assert!(web_url("HTTP://example.com/a b").is_ok());
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ssh://host",
            "/Applications/Calculator.app",
            "-a Calculator",
            "https://",
            "",
        ] {
            assert!(web_url(bad).is_err(), "{bad}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn open_command_quotes_paths() {
        assert_eq!(
            open_command(
                Path::new("/tmp/it's $HOME"),
                Path::new("/opt/my app/artemis")
            ),
            r"ARTEMIS_DATA_DIR='/tmp/it'\''s $HOME' '/opt/my app/artemis'"
        );
    }
}
