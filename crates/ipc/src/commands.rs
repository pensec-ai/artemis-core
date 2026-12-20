//! Tauri command handlers: the RPC boundary between the React UI and the Rust
//! runtime. Each `#[tauri::command]` that takes more than one value takes a
//! single `args` struct (Tauri passes the JS object through serde).
//!
//! These live in a sub-module because `#[tauri::command]` emits a
//! `#[macro_export] macro_rules! __cmd__name` alongside the function, which
//! would collide with a `pub fn name` re-export at the crate root.

use crate::mcp::{GuiApprovalGateway, PendingApproval};
use crate::mcp_http::HttpGatewayHandle;
use crate::{
    default_action_str, intercept_rule_to_row, parse_default_action, rule_to_row, Artemis,
};
use artemis_audit::AuditWriter;
use artemis_capability_bus::ToolRegistry;
use artemis_core::SessionId;
use artemis_history::{ExchangeSummary, HistoryQuery, SiteMapNode};
use artemis_intruder::{
    test_processor as run_test_processor, AttackConfig, AttackStatus, AttackType, GrepConfig,
    IntruderRow, IntruderRowDetail, PayloadSet, ProcessorConfig, ProcessorTestResult,
};
use artemis_proxy::InterceptRule;
use artemis_repeater::{RepeaterSendResult, RepeaterTabDetail, RepeaterTabSummary};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeRule};
use artemis_tools::AppDeps;
use base64::Engine as _;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tauri::{Emitter, State};

#[derive(Debug, Clone, Serialize)]
pub struct StatusResponse {
    pub data_dir: String,
    pub proxy_listen: Option<String>,
    pub ca_cert_pem_first_line: String,
}

#[tauri::command]
pub fn status(state: State<'_, Arc<Artemis>>) -> StatusResponse {
    let listen = state.proxy.lock().as_ref().map(|h| h.listen.to_string());
    let pem = state.root_ca.cert_pem();
    let first = pem.lines().next().unwrap_or("").to_string();
    StatusResponse {
        data_dir: state.data_dir.display().to_string(),
        proxy_listen: listen,
        ca_cert_pem_first_line: first,
    }
}

#[tauri::command]
pub fn ca_pem(state: State<'_, Arc<Artemis>>) -> String {
    state.root_ca.cert_pem().to_string()
}

/// Try to install the root CA into the OS trust store. Returns a short
/// status string describing what we did.
///
/// - **Windows**: shells out to `certutil -addstore -user Root <pem>`.
///   The `-user` scope avoids the admin prompt and persists per-user.
///   Chromium + Edge + curl (Schannel) honour the per-user store; Firefox
///   does NOT (uses its own NSS store) so we tell the user to import
///   manually.
/// - **macOS**: `security add-trusted-cert -d -r trustRoot -k login.keychain
///   <pem>`. Does prompt for the user's keychain password but doesn't need
///   admin. Chromium + Safari honour the login keychain.
/// - **Linux**: too many distro-specific paths
///   (`/usr/local/share/ca-certificates/`, `update-ca-trust`, `trust anchor`,
///   …). We dump the path of the cert + a copy-pasteable command and ask
///   the user to run it.
///
/// In all cases, **no admin privileges are required**.
#[tauri::command]
pub fn install_ca_to_system(state: State<'_, Arc<Artemis>>) -> Result<String, String> {
    let cert_pem = state.root_ca.cert_pem().to_string();
    let cert_path = state.data_dir.join("artemis-ca.pem");
    std::fs::write(&cert_path, &cert_pem).map_err(|e| format!("write cert: {e}"))?;

    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        // Windows accepts both PEM and DER; certutil handles either with
        // -addstore. `-user Root` puts it in HKCU so no UAC prompt.
        let out = Command::new("certutil")
            .args(["-addstore", "-user", "Root"])
            .arg(&cert_path)
            .output()
            .map_err(|e| format!("spawn certutil: {e}"))?;
        if out.status.success() {
            Ok("installed into per-user Trusted Root store (Chromium + Edge + curl trust it; Firefox needs manual import via about:preferences#privacy → View Certificates → Import)".into())
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            Err(format!("certutil failed: {stderr}{stdout}"))
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        // No -p ssl,basic so the user can decline trust per-protocol later.
        // Login keychain is per-user, no admin required (but it does prompt
        // for the keychain password).
        let out = Command::new("security")
            .args(["add-trusted-cert", "-r", "trustRoot", "-k"])
            .arg(format!(
                "{}/Library/Keychains/login.keychain-db",
                std::env::var("HOME").unwrap_or_default()
            ))
            .arg(&cert_path)
            .output()
            .map_err(|e| format!("spawn security: {e}"))?;
        if out.status.success() {
            Ok("installed into the login keychain (Safari + Chromium trust it; Firefox needs manual import)".into())
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            Err(format!("security add-trusted-cert failed: {stderr}"))
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Linux distros disagree on the trust-store path. We don't try to
        // sudo — instead return a copy-pasteable command. Most Debian/Ubuntu
        // users want `update-ca-certificates`; Fedora/RHEL want
        // `update-ca-trust`.
        Ok(format!(
            "Linux: no automatic install (varies per distro). \
             Cert is at {p}. \
             Debian/Ubuntu: `sudo cp {p} /usr/local/share/ca-certificates/artemis.crt && sudo update-ca-certificates`. \
             Fedora/RHEL: `sudo cp {p} /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust`. \
             Browsers may also accept it via Settings → Privacy → Certificates → Import.",
            p = cert_path.display()
        ))
    }
}

#[derive(Debug, Deserialize)]
pub struct StartProxyArgs {
    pub listen: String,
}

#[tauri::command]
pub async fn proxy_start(
    app: tauri::AppHandle,
    deps: State<'_, Arc<AppDeps>>,
    args: StartProxyArgs,
) -> Result<String, String> {
    let addr = SocketAddr::from_str(&args.listen).map_err(|e| e.to_string())?;
    let listen = artemis_tools::proxy::start_proxy(&deps, addr)
        .await
        .map_err(|e| e.to_string())?
        .to_string();

    // A quick restart can deliver the previous listener's `ProxyStopped` after
    // this one's `ProxyStarted`, so say it again now that `status` agrees.
    let _ = app.emit(
        "proxy-event",
        &artemis_core::ProxyEvent::ProxyStarted {
            listen: listen.clone(),
        },
    );
    Ok(listen)
}

/// Send every event on the shared bus to the UI for as long as the app runs.
/// It does not depend on who starts or stops the proxy, and it outlives the
/// proxy, so `ProxyStopped` and requests still finishing are delivered too.
pub fn spawn_event_forwarder(app: tauri::AppHandle, artemis: &Artemis) {
    let mut events = artemis.event_bus.subscribe();
    tauri::async_runtime::spawn(async move {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            match events.recv().await {
                Ok(ev) => {
                    let _ = app.emit("proxy-event", &ev);
                }
                // A burst overflowed the buffer. Keep going: leaving the loop
                // here would cut the UI off from all later events.
                Err(RecvError::Lagged(n)) => {
                    tracing::warn!(skipped = n, "event forwarder lagged; re-syncing UI");
                    let _ = app.emit("proxy-event-lagged", n);
                }
                Err(RecvError::Closed) => break,
            }
        }
    });
}

#[tauri::command]
pub async fn proxy_stop(deps: State<'_, Arc<AppDeps>>) -> Result<(), String> {
    artemis_tools::proxy::stop_proxy(&deps).await;
    Ok(())
}

/// `user.js` for the throwaway Firefox profile: everything, loopback included,
/// goes through the proxy, and CAs from the OS trust store are honoured.
fn firefox_prefs(listen: &str) -> String {
    let (host, port) = listen.rsplit_once(':').unwrap_or((listen, "8080"));
    let host = host.trim_matches(['[', ']']);
    format!(
        "user_pref(\"network.proxy.type\", 1);\n\
         user_pref(\"network.proxy.http\", \"{host}\");\n\
         user_pref(\"network.proxy.http_port\", {port});\n\
         user_pref(\"network.proxy.ssl\", \"{host}\");\n\
         user_pref(\"network.proxy.ssl_port\", {port});\n\
         user_pref(\"network.proxy.no_proxies_on\", \"\");\n\
         user_pref(\"network.proxy.allow_hijacking_localhost\", true);\n\
         user_pref(\"security.enterprise_roots.enabled\", true);\n\
         user_pref(\"network.captive-portal-service.enabled\", false);\n\
         user_pref(\"network.connectivity-service.enabled\", false);\n\
         user_pref(\"browser.shell.checkDefaultBrowser\", false);\n\
         user_pref(\"browser.aboutwelcome.enabled\", false);\n\
         user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);\n"
    )
}

#[derive(Debug, Deserialize)]
pub struct LaunchBrowserArgs {
    pub listen: String,
    #[serde(default)]
    pub url: Option<String>,
}

/// Launch a locally-installed browser pointed at the proxy. Searches a short
/// priority list of Chromium / Firefox binaries per-OS and returns the name
/// of the one that was spawned. The process is detached; we don't wait on it.
///
/// CA trust: we pass the root CA's SPKI hash via Chromium's
/// `--ignore-certificate-errors-spki-list` flag. That tells the browser to
/// skip cert validation **only** for certs chained to our CA (which is every
/// MITM leaf), without pollution of the OS trust store and without an admin
/// prompt. Persists across launches because we always pass the flag. Firefox
/// uses NSS so this trick doesn't apply there — Firefox launches need a
/// the CA in the OS trust store or a manual import.
#[tauri::command]
pub fn launch_browser(
    state: State<'_, Arc<Artemis>>,
    args: LaunchBrowserArgs,
) -> Result<String, String> {
    use std::process::{Command, Stdio};

    let listen = args.listen;
    let start_url = args.url.unwrap_or_else(|| "about:blank".into());
    let spki = state.root_ca.spki_sha256_b64();

    type Builder = fn(&str, &str, &str) -> Vec<String>;
    fn chromium(listen: &str, url: &str, spki: &str) -> Vec<String> {
        let profile = std::env::temp_dir().join(format!(
            "artemis-browser-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0),
        ));
        vec![
            format!("--user-data-dir={}", profile.display()),
            format!("--proxy-server=http://{listen}"),
            "--proxy-bypass-list=<-loopback>".to_string(),
            // Tell Chromium to bypass cert validation for certs whose root
            // CA SPKI matches ours. Without this flag, every HTTPS site
            // through the proxy throws an interstitial because the leaf
            // chains to our local-only CA.
            format!("--ignore-certificate-errors-spki-list={spki}"),
            // Suppress Chromium's "you are using an unsupported command-line
            // flag" infobar that's shown for any flag in its "bad flags"
            // allowlist (which `ignore-certificate-errors-spki-list` is on).
            // The flag is still respected; the bar is just an awareness UI
            // for users who didn't launch Chromium themselves. We did, on
            // purpose, in an isolated profile, so the warning is noise.
            "--test-type".to_string(),
            "--disable-http-cache".to_string(),
            "--disk-cache-size=1".to_string(),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--disable-features=HttpsFirstBalancedMode".to_string(),
            url.to_string(),
        ]
    }
    fn firefox(listen: &str, url: &str, _spki: &str) -> Vec<String> {
        let profile =
            std::env::temp_dir().join(format!("artemis-firefox-{}", uuid::Uuid::now_v7()));
        if let Err(e) = std::fs::create_dir_all(&profile)
            .and_then(|()| std::fs::write(profile.join("user.js"), firefox_prefs(listen)))
        {
            tracing::warn!(error = %e, "could not prepare the Firefox profile");
        }
        vec![
            "--no-remote".to_string(),
            "--profile".to_string(),
            profile.display().to_string(),
            url.to_string(),
        ]
    }

    #[cfg(target_os = "windows")]
    let candidates: &[(&str, Builder)] = &[
        (
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            chromium,
        ),
        (
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            chromium,
        ),
        (
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            chromium,
        ),
        (r"C:\Program Files\Mozilla Firefox\firefox.exe", firefox),
    ];
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, Builder)] = &[
        (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            chromium,
        ),
        (
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            chromium,
        ),
        (
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            chromium,
        ),
        ("/Applications/Firefox.app/Contents/MacOS/firefox", firefox),
    ];
    #[cfg(all(unix, not(target_os = "macos")))]
    let candidates: &[(&str, Builder)] = &[
        ("google-chrome", chromium),
        ("google-chrome-stable", chromium),
        ("chromium", chromium),
        ("chromium-browser", chromium),
        ("microsoft-edge", chromium),
        ("brave-browser", chromium),
        ("firefox", firefox),
    ];

    let mut last_err: Option<String> = None;
    for (bin, build) in candidates {
        let args = build(&listen, &start_url, &spki);
        let spawn = Command::new(bin)
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .spawn();
        match spawn {
            Ok(_) => return Ok((*bin).to_string()),
            Err(e) => {
                last_err = Some(format!("{bin}: {e}"));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "no supported browser found".into()))
}

// `(async)` keeps database reads off the UI thread.
#[tauri::command(async)]
pub fn list_history(
    state: State<'_, Arc<Artemis>>,
    filter: Option<HistoryQuery>,
) -> Result<Vec<ExchangeSummary>, String> {
    state
        .history
        .query(&filter.unwrap_or_default())
        .map_err(|e| e.to_string())
}

#[derive(Debug, Serialize)]
pub struct ExchangeBodies {
    pub request: String,
    pub response: String,
    pub request_size: usize,
    pub response_size: usize,
    pub request_truncated: bool,
    pub response_truncated: bool,
}

const BODY_LIMIT: usize = 256 * 1024;

#[tauri::command(async)]
pub fn get_exchange(state: State<'_, Arc<Artemis>>, id: String) -> Result<ExchangeBodies, String> {
    let req = state
        .history
        .get_request(&id)
        .map_err(|e| e.to_string())?
        .ok_or("This request is not in the history.")?;
    let resp = state
        .history
        .get_response(&id)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let req_raw_size = req.len();
    let resp_raw_size = resp.len();
    // Transparent content-encoding decode for display. Raw bytes are preserved
    // in the DB; this only affects what the UI sees.
    let (req_decoded, _) = artemis_history::decode_http_blob(&req);
    let (resp_decoded, _) = artemis_history::decode_http_blob(&resp);
    let req_t = req_decoded.len() > BODY_LIMIT;
    let resp_t = resp_decoded.len() > BODY_LIMIT;
    let req_str =
        bytes_to_lossy_string(req_decoded.slice(..std::cmp::min(req_decoded.len(), BODY_LIMIT)));
    let resp_str =
        bytes_to_lossy_string(resp_decoded.slice(..std::cmp::min(resp_decoded.len(), BODY_LIMIT)));
    Ok(ExchangeBodies {
        request: req_str,
        response: resp_str,
        request_size: req_raw_size,
        response_size: resp_raw_size,
        request_truncated: req_t,
        response_truncated: resp_t,
    })
}

#[derive(Debug, Serialize)]
pub struct RawRequestDto {
    /// Request line, headers and undecoded body exactly as stored.
    pub b64: String,
    /// The stored request is missing part of its body.
    pub truncated: bool,
}

#[tauri::command(async)]
pub fn exchange_raw_request(
    state: State<'_, Arc<Artemis>>,
    exchange_id: String,
) -> Result<RawRequestDto, String> {
    let raw = state
        .history
        .raw_request(&exchange_id)
        .map_err(|e| e.to_string())?
        .ok_or("This request is not in the history.")?;
    Ok(RawRequestDto {
        b64: base64::engine::general_purpose::STANDARD.encode(&raw.bytes),
        truncated: raw.truncated,
    })
}

#[tauri::command(async)]
pub fn clear_history(
    app: tauri::AppHandle,
    state: State<'_, Arc<Artemis>>,
) -> Result<usize, String> {
    let cleared = state.history.clear_all();
    // Tell every listener (App.tsx count, Proxy list, etc.) to re-read, also on
    // an error: the rows can be gone while a body file could not be deleted.
    let _ = app.emit("history-cleared", *cleared.as_ref().unwrap_or(&0));
    cleared.map_err(|e| e.to_string())
}

/// Rows matching `filter`, or every stored row without one.
#[tauri::command(async)]
pub fn history_count(
    state: State<'_, Arc<Artemis>>,
    filter: Option<HistoryQuery>,
) -> Result<u64, String> {
    state
        .history
        .count_matching(&filter.unwrap_or_default())
        .map_err(|e| e.to_string())
}

fn bytes_to_lossy_string(b: Bytes) -> String {
    String::from_utf8_lossy(&b).to_string()
}

#[tauri::command]
pub fn scope_get(state: State<'_, Arc<Artemis>>) -> Vec<ScopeRule> {
    state.scope_rules.lock().clone()
}

/// Edit the scope rules under their lock, so an edit made here cannot undo one
/// made by Arti or an MCP client. Nothing changes unless the rules are saved.
pub(crate) fn edit_scope(
    state: &Artemis,
    edit: impl FnOnce(&mut Vec<ScopeRule>) -> Result<(), String>,
) -> Result<Vec<ScopeRule>, String> {
    let mut current = state.scope_rules.lock();
    let mut rules = current.clone();
    edit(&mut rules)?;
    let compiled = CompiledScope::compile(&ScopeConfig {
        rules: rules.clone(),
    })
    .map_err(|e| e.to_string())?;
    let rows: Vec<_> = rules.iter().map(rule_to_row).collect();
    state
        .history
        .save_scope_rules(&rows)
        .map_err(|e| e.to_string())?;
    state.scope.replace(compiled);
    *current = rules.clone();
    Ok(rules)
}

pub(crate) fn remove_scope_rule(
    rules: &mut Vec<ScopeRule>,
    rule: &ScopeRule,
) -> Result<(), String> {
    let i = rules
        .iter()
        .position(|r| r == rule)
        .ok_or("This rule was already removed.")?;
    rules.remove(i);
    Ok(())
}

#[tauri::command]
pub fn scope_set(state: State<'_, Arc<Artemis>>, rules: Vec<ScopeRule>) -> Result<(), String> {
    edit_scope(&state, |current| {
        *current = rules;
        Ok(())
    })
    .map(|_| ())
}

/// Append one rule and return the resulting list.
#[tauri::command]
pub fn scope_add(
    state: State<'_, Arc<Artemis>>,
    rule: ScopeRule,
) -> Result<Vec<ScopeRule>, String> {
    edit_scope(&state, |rules| {
        rules.push(rule);
        Ok(())
    })
}

/// Remove one rule, matched by value, and return the resulting list.
#[tauri::command]
pub fn scope_remove(
    state: State<'_, Arc<Artemis>>,
    rule: ScopeRule,
) -> Result<Vec<ScopeRule>, String> {
    edit_scope(&state, |rules| remove_scope_rule(rules, &rule))
}

#[derive(Debug, Deserialize)]
pub struct RepeaterCreateArgs {
    pub label: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub raw: String,
    /// Exact request bytes; used instead of `raw` when set.
    #[serde(default)]
    pub raw_b64: Option<String>,
}

/// Message bytes from the UI: base64 when they are not plain text.
fn wire_bytes(raw: Option<String>, raw_b64: Option<String>) -> Result<Option<Bytes>, String> {
    match raw_b64 {
        Some(s) => base64::engine::general_purpose::STANDARD
            .decode(s)
            .map(|b| Some(b.into()))
            .map_err(|e| e.to_string()),
        None => Ok(raw.map(|s| s.into_bytes().into())),
    }
}

#[tauri::command]
pub fn repeater_create(
    state: State<'_, Arc<Artemis>>,
    args: RepeaterCreateArgs,
) -> Result<String, String> {
    let raw = wire_bytes(Some(args.raw), args.raw_b64)?.unwrap_or_default();
    let id = state
        .repeater
        .create_tab(args.label, args.scheme, args.host, args.port, raw);
    Ok(id.to_string())
}

#[tauri::command]
pub fn repeater_list(state: State<'_, Arc<Artemis>>) -> Vec<RepeaterTabSummary> {
    state.repeater.list_tabs()
}

#[tauri::command]
pub fn repeater_get(
    state: State<'_, Arc<Artemis>>,
    id: String,
) -> Result<RepeaterTabDetail, String> {
    let sid = SessionId(uuid::Uuid::parse_str(&id).map_err(|e| e.to_string())?);
    state
        .repeater
        .get_detail(sid)
        .ok_or_else(|| "no such repeater tab".into())
}

#[derive(Debug, Deserialize)]
pub struct RepeaterUpdateTargetArgs {
    pub id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

#[tauri::command]
pub fn repeater_update_target(
    state: State<'_, Arc<Artemis>>,
    args: RepeaterUpdateTargetArgs,
) -> Result<(), String> {
    let sid = SessionId(uuid::Uuid::parse_str(&args.id).map_err(|e| e.to_string())?);
    state
        .repeater
        .update_target(sid, args.scheme, args.host, args.port)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn repeater_close(state: State<'_, Arc<Artemis>>, id: String) -> Result<bool, String> {
    let sid = SessionId(uuid::Uuid::parse_str(&id).map_err(|e| e.to_string())?);
    Ok(state.repeater.close_tab(sid))
}

#[derive(Debug, Deserialize)]
pub struct RepeaterRenameArgs {
    pub id: String,
    pub label: String,
}

#[tauri::command]
pub fn repeater_rename(
    state: State<'_, Arc<Artemis>>,
    args: RepeaterRenameArgs,
) -> Result<(), String> {
    let sid = SessionId(uuid::Uuid::parse_str(&args.id).map_err(|e| e.to_string())?);
    state
        .repeater
        .rename(sid, args.label)
        .map_err(|e| e.to_string())
}

#[derive(Debug, Deserialize)]
pub struct RepeaterSendArgs {
    pub id: String,
    pub raw: Option<String>,
    #[serde(default)]
    pub raw_b64: Option<String>,
    pub timeout_ms: Option<u64>,
}

#[tauri::command]
pub async fn repeater_send(
    state: State<'_, Arc<Artemis>>,
    args: RepeaterSendArgs,
) -> Result<RepeaterSendResult, String> {
    let id = SessionId(uuid::Uuid::parse_str(&args.id).map_err(|e| e.to_string())?);
    let raw = wire_bytes(args.raw, args.raw_b64)?;
    let timeout = Duration::from_millis(args.timeout_ms.unwrap_or(30_000));
    state
        .repeater
        .send(id, raw, timeout)
        .await
        .map_err(|e| e.to_string())
}

#[derive(Debug, Serialize)]
pub struct InterceptorStatus {
    pub enabled: bool,
    pub pending: usize,
}

#[tauri::command]
pub fn interceptor_status(state: State<'_, Arc<Artemis>>) -> InterceptorStatus {
    InterceptorStatus {
        enabled: state.interceptor.is_enabled(),
        pending: state.interceptor.list().len(),
    }
}

#[tauri::command]
pub fn interceptor_enable(
    app: tauri::AppHandle,
    state: State<'_, Arc<Artemis>>,
    on: bool,
) -> InterceptorStatus {
    state.interceptor.set_enabled(on);
    let status = InterceptorStatus {
        enabled: state.interceptor.is_enabled(),
        pending: state.interceptor.list().len(),
    };
    // Fan-out the new state so other views (header pill, Proxy toolbar,
    // Intercept tab list) update even though they didn't issue the toggle.
    let _ = app.emit("interceptor-state", &status);
    status
}

#[tauri::command]
pub fn interceptor_list(
    state: State<'_, Arc<Artemis>>,
) -> Vec<artemis_proxy::InterceptedRequestSummary> {
    state.interceptor.list()
}

#[tauri::command]
pub fn interceptor_get(
    state: State<'_, Arc<Artemis>>,
    id: String,
) -> Result<artemis_proxy::InterceptedRequestBody, String> {
    let eid = parse_exchange_id(&id)?;
    state
        .interceptor
        .body(eid)
        .ok_or_else(|| "no such pending request".into())
}

#[derive(Debug, Deserialize)]
pub struct InterceptorForwardArgs {
    pub id: String,
    /// If `Some`, the edited raw bytes to forward upstream instead of the
    /// original. `None` (or an empty string) forwards the original.
    #[serde(default)]
    pub raw: Option<String>,
    /// Same, for a message that is not plain text.
    #[serde(default)]
    pub raw_b64: Option<String>,
}

/// An edited message with CRLF line endings in its head, which a text editor
/// may have dropped. `None` when there is no edit.
fn edited_message(raw: Option<String>, raw_b64: Option<String>) -> Result<Option<Bytes>, String> {
    Ok(wire_bytes(raw, raw_b64)?
        .filter(|b| !b.is_empty())
        .map(|b| artemis_proxy::prepare_edit(&b, false)))
}

#[tauri::command]
pub fn interceptor_forward(
    state: State<'_, Arc<Artemis>>,
    args: InterceptorForwardArgs,
) -> Result<(), String> {
    let eid = parse_exchange_id(&args.id)?;
    let raw = edited_message(args.raw, args.raw_b64)?;
    state
        .interceptor
        .forward(eid, raw)
        .map_err(|e| e.to_string())
}

#[derive(Debug, Serialize)]
pub struct InterceptorRulesConfig {
    pub default_action: String,
    pub rules: Vec<InterceptRule>,
}

#[tauri::command]
pub fn interceptor_rules_get(state: State<'_, Arc<Artemis>>) -> InterceptorRulesConfig {
    InterceptorRulesConfig {
        default_action: default_action_str(state.interceptor.default_action()).into(),
        rules: state.interceptor.rules(),
    }
}

#[derive(Debug, Deserialize)]
pub struct InterceptorRulesSetArgs {
    #[serde(default)]
    pub default_action: Option<String>,
    pub rules: Vec<InterceptRule>,
}

/// Replace both the rule list and the default action (if provided) in one
/// round trip, mirroring the shape the UI holds in state. Persists to the
/// SQLite `intercept_rules` + `intercept_config` tables so the config
/// survives restarts.
#[tauri::command]
pub fn interceptor_rules_set(
    state: State<'_, Arc<Artemis>>,
    args: InterceptorRulesSetArgs,
) -> Result<(), String> {
    state.interceptor.set_rules(args.rules.clone());
    let rows: Vec<_> = args.rules.iter().map(intercept_rule_to_row).collect();
    state
        .history
        .save_intercept_rules(&rows)
        .map_err(|e| e.to_string())?;
    if let Some(da) = args.default_action.as_deref() {
        let action = parse_default_action(da);
        state.interceptor.set_default_action(action);
        state
            .history
            .save_intercept_default(default_action_str(action))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub fn interceptor_drop(state: State<'_, Arc<Artemis>>, id: String) -> Result<(), String> {
    let eid = parse_exchange_id(&id)?;
    state
        .interceptor
        .drop_pending(eid)
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Response interception
//
// Mirrors `interceptor_forward`/`interceptor_drop` but used for the response
// editor. Implementation is identical because the interceptor's resolution
// methods are direction-agnostic — the pending row already knows its
// direction. We expose distinct command names so the frontend can be
// explicit about which side it is acting on.
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn intercept_response_forward(
    state: State<'_, Arc<Artemis>>,
    args: InterceptorForwardArgs,
) -> Result<(), String> {
    let eid = parse_exchange_id(&args.id)?;
    let raw = edited_message(args.raw, args.raw_b64)?;
    state
        .interceptor
        .forward(eid, raw)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn intercept_response_drop(state: State<'_, Arc<Artemis>>, id: String) -> Result<(), String> {
    let eid = parse_exchange_id(&id)?;
    state
        .interceptor
        .drop_pending(eid)
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Match-and-replace
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn proxy_rules_list(state: State<'_, Arc<Artemis>>) -> Vec<artemis_proxy::RewriteRule> {
    state.interceptor.rewrite_rules()
}

#[derive(Debug, Deserialize)]
pub struct ProxyRulesSetArgs {
    pub rules: Vec<artemis_proxy::RewriteRule>,
}

#[tauri::command]
pub fn proxy_rules_set(
    state: State<'_, Arc<Artemis>>,
    args: ProxyRulesSetArgs,
) -> Result<(), String> {
    state
        .interceptor
        .set_rewrite_rules(args.rules.clone())
        .map_err(|e| e.to_string())?;
    let rows: Vec<_> = args.rules.iter().map(crate::rewrite_rule_to_row).collect();
    state
        .history
        .save_rewrite_rules(&rows)
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct ProxyRulesTestArgs {
    pub rule: artemis_proxy::RewriteRule,
    pub sample: String,
    /// `"request"` or `"response"`.
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
}

#[derive(Debug, Serialize)]
pub struct ProxyRulesTestResponse {
    pub before: String,
    pub after: String,
    pub applications: usize,
}

#[tauri::command]
pub fn proxy_rules_test(args: ProxyRulesTestArgs) -> Result<ProxyRulesTestResponse, String> {
    let set = artemis_proxy::compile(&[args.rule]).map_err(|e| e.to_string())?;
    let mut buf = bytes::BytesMut::from(args.sample.as_bytes());
    let ctx = artemis_proxy::RewriteCtx {
        method: args.method.as_deref().unwrap_or("GET"),
        host: args.host.as_deref().unwrap_or(""),
        path: args.path.as_deref().unwrap_or("/"),
        status: args.status,
    };
    let direction = args.direction.as_deref().unwrap_or("request");
    let apps = if direction == "response" {
        artemis_proxy::rewrite_apply_response(&mut buf, &set, &ctx)
    } else {
        artemis_proxy::rewrite_apply_request(&mut buf, &set, &ctx)
    };
    Ok(ProxyRulesTestResponse {
        before: args.sample,
        after: String::from_utf8_lossy(&buf).to_string(),
        applications: apps.iter().map(|a| a.count).sum(),
    })
}

// ---------------------------------------------------------------------------
// Decoder tab
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct DecoderRunArgs {
    pub input: String,
    pub pipeline: artemis_decoder::Pipeline,
}

#[tauri::command]
pub fn decoder_run(args: DecoderRunArgs) -> Result<artemis_decoder::RunResult, String> {
    Ok(args.pipeline.run(args.input.as_bytes()))
}

#[tauri::command]
pub fn decoder_smart(input: String) -> Result<artemis_decoder::SmartResult, String> {
    Ok(artemis_decoder::smart_decode(input.as_bytes()))
}

#[tauri::command]
pub fn decoder_list_ops() -> Vec<artemis_decoder::OpInfo> {
    artemis_decoder::list_ops()
}

// ---------------------------------------------------------------------------
// WebSocket frames + intercept
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ProxyWebsocketFramesArgs {
    pub exchange_id: String,
    #[serde(default)]
    pub since_seq: Option<i64>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct WsFrameDto {
    pub seq: i64,
    pub ts: i64,
    pub direction: String,
    pub opcode: u8,
    pub fin: bool,
    pub size: usize,
    pub preview: Option<String>,
}

#[tauri::command(async)]
pub fn proxy_websocket_frames(
    state: State<'_, Arc<Artemis>>,
    args: ProxyWebsocketFramesArgs,
) -> Result<Vec<WsFrameDto>, String> {
    let limit = args.limit.unwrap_or(500).min(5_000);
    let frames = state
        .ws_frames
        .list_frames(&args.exchange_id, args.since_seq, limit)
        .map_err(|e| e.to_string())?;
    Ok(frames
        .into_iter()
        .map(|f| WsFrameDto {
            seq: f.seq,
            ts: f.ts,
            direction: f.direction,
            opcode: f.opcode,
            fin: f.fin,
            size: f.size,
            preview: f.preview,
        })
        .collect())
}

/// One frame's complete payload as base64.
#[tauri::command(async)]
pub fn websocket_frame_payload(
    state: State<'_, Arc<Artemis>>,
    exchange_id: String,
    seq: i64,
) -> Result<String, String> {
    let payload = state
        .ws_frames
        .payload(&exchange_id, seq)
        .map_err(|e| e.to_string())?
        .ok_or("This frame is not in the history.")?;
    Ok(base64::engine::general_purpose::STANDARD.encode(&payload))
}

#[tauri::command]
pub fn intercept_ws_enable(state: State<'_, Arc<Artemis>>, on: bool) -> bool {
    state.interceptor.set_ws_intercept_enabled(on);
    state.interceptor.ws_intercept_enabled()
}

/// Read-only view of the WS intercept toggle. Used on `InterceptWebsocket`
/// mount so the UI doesn't silently disagree with the backend after the
/// panel was unmounted (e.g. user switched tabs) — without this, a fresh
/// mount would always render the toggle as OFF even when staging is
/// actively pausing frames.
#[tauri::command]
pub fn intercept_ws_status(state: State<'_, Arc<Artemis>>) -> bool {
    state.interceptor.ws_intercept_enabled()
}

#[tauri::command]
pub fn intercept_ws_pending(
    state: State<'_, Arc<Artemis>>,
) -> Vec<artemis_proxy::PendingWsFrameSummary> {
    state.interceptor.ws_pending_list()
}

/// Full payload of one paused frame, base64-encoded.
#[tauri::command]
pub fn intercept_ws_get(
    state: State<'_, Arc<Artemis>>,
    exchange_id: String,
    seq: u64,
) -> Result<String, String> {
    let id = parse_exchange_id(&exchange_id)?;
    state
        .interceptor
        .ws_payload(id, seq)
        .map(|p| base64::engine::general_purpose::STANDARD.encode(p))
        .ok_or_else(|| "This frame is no longer paused.".into())
}

#[derive(Debug, Deserialize)]
pub struct InterceptWsForwardArgs {
    pub exchange_id: String,
    pub seq: u64,
    #[serde(default)]
    pub edited: Option<String>,
    /// Same, for a payload that is not text.
    #[serde(default)]
    pub edited_b64: Option<String>,
}

#[tauri::command]
pub fn intercept_ws_forward(
    state: State<'_, Arc<Artemis>>,
    args: InterceptWsForwardArgs,
) -> Result<(), String> {
    let id = parse_exchange_id(&args.exchange_id)?;
    let edited = wire_bytes(args.edited, args.edited_b64)?;
    state
        .interceptor
        .ws_forward(id, args.seq, edited)
        .map_err(|e| e.to_string())
}

#[derive(Debug, Deserialize)]
pub struct InterceptWsDropArgs {
    pub exchange_id: String,
    pub seq: u64,
}

#[tauri::command]
pub fn intercept_ws_drop(
    state: State<'_, Arc<Artemis>>,
    args: InterceptWsDropArgs,
) -> Result<(), String> {
    let id = parse_exchange_id(&args.exchange_id)?;
    state
        .interceptor
        .ws_drop(id, args.seq)
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Comparer tab
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ComparerDiffArgs {
    pub left: String,
    pub right: String,
    /// `"word"`, `"line"`, `"byte"`, or `"http_token"`.
    pub granularity: String,
}

#[tauri::command]
pub fn comparer_diff(args: ComparerDiffArgs) -> artemis_comparer::DiffResult {
    let g = match args.granularity.as_str() {
        "line" => artemis_comparer::Granularity::Line,
        "byte" => artemis_comparer::Granularity::Byte,
        "http_token" | "http" => artemis_comparer::Granularity::HttpToken,
        _ => artemis_comparer::Granularity::Word,
    };
    artemis_comparer::diff(args.left.as_bytes(), args.right.as_bytes(), g)
}

fn parse_exchange_id(s: &str) -> Result<artemis_core::ExchangeId, String> {
    uuid::Uuid::parse_str(s)
        .map(artemis_core::ExchangeId)
        .map_err(|e| e.to_string())
}

fn parse_session_id(s: &str) -> Result<SessionId, String> {
    uuid::Uuid::parse_str(s)
        .map(SessionId)
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Intruder
// ---------------------------------------------------------------------------

/// Launch configuration posted from the UI. The raw request template still
/// contains `§…§` markers at this point; the backend parses + validates them.
#[derive(Debug, Deserialize)]
pub struct IntruderLaunchArgs {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub raw: String,
    /// Exact template bytes; used instead of `raw` when set.
    #[serde(default)]
    pub raw_b64: Option<String>,
    /// Binary body sent unchanged after the template.
    #[serde(default)]
    pub body_b64: Option<String>,
    pub attack_type: AttackType,
    pub payload_sets: Vec<PayloadSet>,
    #[serde(default)]
    pub concurrency: Option<usize>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Default-on (`true` if the field is missing). Rewrites the
    /// request's `Content-Length` after substitution so growing /
    /// shrinking payloads don't break framing. Disable only when the
    /// attack itself is fuzzing the header value.
    #[serde(default = "default_auto_content_length")]
    pub auto_content_length: bool,
    /// Payload processor pipeline. Optional + default-empty
    /// so existing UI builds continue to work; new UI sends a non-empty
    /// list when the user has configured a chain.
    #[serde(default)]
    pub processor_configs: Vec<ProcessorConfig>,
    /// Grep match + extract. `None` = no grep work.
    #[serde(default)]
    pub grep_config: Option<GrepConfig>,
}

fn default_auto_content_length() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct IntruderLaunchResponse {
    pub attack_id: SessionId,
    pub estimate: Option<u64>,
}

#[tauri::command]
// MUST be `async`: launching spawns the driver and the event stream (see
// `stream_intruder_events`) via `tokio::spawn`. Tauri routes sync
// commands onto a plain blocking threadpool with no tokio runtime attached,
// so the first `tokio::spawn` in that context panics with "there is no
// reactor running" — which in a webview build manifests as the whole app
// going down. Async Tauri commands run on Tauri's own async_runtime (tokio),
// so the spawn has a reactor handle to latch onto.
pub async fn intruder_launch(
    state: State<'_, Arc<Artemis>>,
    args: IntruderLaunchArgs,
) -> Result<IntruderLaunchResponse, String> {
    let cfg = AttackConfig {
        scheme: args.scheme,
        host: args.host,
        port: args.port,
        raw_template: wire_bytes(Some(args.raw), args.raw_b64)?.unwrap_or_default(),
        opaque_body: wire_bytes(None, args.body_b64)?.unwrap_or_default(),
        attack_type: args.attack_type,
        payload_sets: args.payload_sets,
        concurrency: args.concurrency,
        timeout_ms: args.timeout_ms,
        auto_content_length: args.auto_content_length,
        processor_configs: args.processor_configs,
        grep_config: args.grep_config,
    };
    let (attack_id, estimate) =
        artemis_intruder::launch(state.intruder.clone(), state.send_engine.clone(), cfg)
            .map_err(|e| e.to_string())?;

    Ok(IntruderLaunchResponse {
        attack_id,
        estimate,
    })
}

/// Stream the status and new result rows of every attack to the UI, including
/// attacks started by Arti or an MCP client. Each costs one wakeup per 200 ms
/// while it runs.
pub fn stream_intruder_events(app: tauri::AppHandle, intruder: &artemis_intruder::IntruderStore) {
    intruder.on_launch(move |attack| {
        let app = app.clone();
        tokio::spawn(async move {
            let mut cursor: u64 = 0;
            loop {
                let status = attack.snapshot();
                let (rows, next) = attack.rows_since(cursor);
                cursor = next;
                if !rows.is_empty() {
                    let attack_id = attack.attack_id;
                    let _ = app.emit("intruder-event", IntruderEvent::Rows { attack_id, rows });
                }
                let running = status.state == artemis_intruder::AttackState::Running;
                let event = if running {
                    IntruderEvent::Status { status }
                } else {
                    IntruderEvent::Done { status }
                };
                let _ = app.emit("intruder-event", event);
                if !running {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
    });
}

/// Events emitted on the `intruder-event` Tauri channel. A dedicated
/// channel (rather than folding into `ProxyEvent`) keeps the proxy-tab's
/// event listeners unpolluted by attack-row traffic, which can be thousands
/// of events per second at peak.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum IntruderEvent {
    Rows {
        attack_id: SessionId,
        rows: Vec<IntruderRow>,
    },
    Status {
        status: AttackStatus,
    },
    Done {
        status: AttackStatus,
    },
}

#[tauri::command]
pub fn intruder_status(
    state: State<'_, Arc<Artemis>>,
    attack_id: String,
) -> Result<AttackStatus, String> {
    let id = parse_session_id(&attack_id)?;
    state
        .intruder
        .get(id)
        .map(|a| a.snapshot())
        .ok_or_else(|| "no such attack".into())
}

#[derive(Debug, Deserialize)]
pub struct IntruderResultsArgs {
    pub attack_id: String,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct IntruderResultsResponse {
    pub items: Vec<IntruderRow>,
    pub total: u64,
    pub done: bool,
}

#[tauri::command]
pub fn intruder_results(
    state: State<'_, Arc<Artemis>>,
    args: IntruderResultsArgs,
) -> Result<IntruderResultsResponse, String> {
    let id = parse_session_id(&args.attack_id)?;
    let attack = state
        .intruder
        .get(id)
        .ok_or_else(|| "no such attack".to_string())?;
    let snap = attack.snapshot();
    let offset = args.offset.unwrap_or(0);
    let limit = args.limit.unwrap_or(500).min(5_000);
    let items = attack.results_page(offset, limit);
    Ok(IntruderResultsResponse {
        items,
        total: snap.sent,
        done: snap.state != artemis_intruder::AttackState::Running,
    })
}

#[tauri::command]
pub fn intruder_cancel(state: State<'_, Arc<Artemis>>, attack_id: String) -> Result<bool, String> {
    let id = parse_session_id(&attack_id)?;
    Ok(state.intruder.cancel(id))
}

#[derive(Debug, Deserialize)]
pub struct IntruderGetArgs {
    pub attack_id: String,
    pub seq: u64,
}

#[tauri::command]
pub fn intruder_get(
    state: State<'_, Arc<Artemis>>,
    args: IntruderGetArgs,
) -> Result<IntruderRowDetail, String> {
    let id = parse_session_id(&args.attack_id)?;
    let attack = state
        .intruder
        .get(id)
        .ok_or_else(|| "no such attack".to_string())?;
    attack
        .row_detail(args.seq)
        .ok_or_else(|| "The request and response for this row are no longer kept.".into())
}

// ---------------------------------------------------------------------------
// Intruder — payload-processor preview
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct IntruderTestProcessorArgs {
    pub config: ProcessorConfig,
    /// Sample bytes the user pasted in the UI to "try" against this
    /// processor. We accept a string (textarea) and feed the bytes
    /// straight in; binary samples can be expressed as escape sequences
    /// in the future if anyone asks.
    pub sample: String,
}

#[tauri::command]
pub fn intruder_test_processor(
    args: IntruderTestProcessorArgs,
) -> Result<ProcessorTestResult, String> {
    run_test_processor(&args.config, args.sample.as_bytes()).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Sequencer
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct SequencerAnalyzeArgs {
    /// Tokens supplied by the user. Each entry is a UTF-8 string posted
    /// from the textarea; we run analysis on the raw bytes so non-text
    /// tokens (hex / base64 cookie blobs) work end-to-end.
    pub tokens: Vec<String>,
    /// How to interpret each token before analysis. `"raw"` (default)
    /// passes UTF-8 bytes through unchanged; `"hex"` and `"base64"`
    /// decode the token first so the FIPS battery sees the underlying
    /// bytes, not the encoded ASCII alphabet (which has only 16 / 64
    /// distinct byte values and fails Monobit/Poker on principle).
    #[serde(default = "default_encoding")]
    pub encoding: String,
}

fn default_encoding() -> String {
    "raw".into()
}

#[tauri::command]
pub fn sequencer_analyze(
    args: SequencerAnalyzeArgs,
) -> Result<artemis_sequencer::SequencerSession, String> {
    let toks: Result<Vec<Bytes>, String> = args
        .tokens
        .into_iter()
        .filter(|s| !s.is_empty())
        .map(|s| decode_token(&s, &args.encoding))
        .collect();
    artemis_sequencer::analyze(&toks?).map_err(|e| e.to_string())
}

fn decode_token(token: &str, encoding: &str) -> Result<Bytes, String> {
    match encoding {
        "raw" | "" => Ok(Bytes::from(token.as_bytes().to_vec())),
        "hex" => hex_decode(token).map(Bytes::from),
        "base64" => b64_decode(token).map(Bytes::from),
        other => Err(format!(
            "unknown encoding {other:?}; expected raw/hex/base64"
        )),
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let trimmed: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    // hex crate via the intruder dep tree isn't pulled into ipc; use
    // the std-library-friendly decode path instead.
    if !trimmed.len().is_multiple_of(2) {
        return Err(format!("hex: odd length token ({})", trimmed.len()));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("hex: invalid character {:?}", b as char)),
    }
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    // Try standard then url-safe; users paste tokens both ways.
    let trimmed: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&trimmed))
        .map_err(|e| format!("base64: {e}"))
}

#[derive(Debug, Deserialize)]
pub struct SequencerCollectArgs {
    pub attack_id: String,
    /// One of the names in `AttackStatus.extracted_columns`. Empty cells
    /// are dropped so the Sequencer doesn't choke on `None` rows.
    pub column: String,
}

#[tauri::command]
pub fn sequencer_collect_from_intruder(
    state: State<'_, Arc<Artemis>>,
    args: SequencerCollectArgs,
) -> Result<Vec<String>, String> {
    let id = parse_session_id(&args.attack_id)?;
    let attack = state
        .intruder
        .get(id)
        .ok_or_else(|| "no such attack".to_string())?;
    let idx = attack
        .extracted_columns
        .iter()
        .position(|n| n == &args.column)
        .ok_or_else(|| format!("attack has no extract column named {:?}", args.column))?;
    // Pull every row's value at that column index. The existing
    // `results_page` returns IntruderRow, which already carries the
    // extracted values.
    let rows = attack.results_page(0, 1_000_000);
    let out: Vec<String> = rows
        .into_iter()
        .filter_map(|r| r.extracted.get(idx).cloned().flatten())
        .collect();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Site Map
// ---------------------------------------------------------------------------

/// Read-only snapshot of every host + path observed in proxy history,
/// grouped and aggregated. The frontend builds the visual tree from this
/// flat list and filters it.
#[tauri::command(async)]
pub fn site_map(state: State<'_, Arc<Artemis>>) -> Result<Vec<SiteMapNodeDto>, String> {
    let scope = state.scope.snapshot();
    let nodes = state.history.site_map().map_err(|e| e.to_string())?;
    Ok(nodes
        .into_iter()
        .map(|node| SiteMapNodeDto {
            in_scope: scope.is_in_scope(&node.scheme, &node.host, node.port, &node.path),
            node,
        })
        .collect())
}

#[derive(Debug, Serialize)]
pub struct SiteMapNodeDto {
    #[serde(flatten)]
    pub node: SiteMapNode,
    pub in_scope: bool,
}

// ---------------------------------------------------------------------------
// MCP approval gateway — GUI-mode plumbing.
// ---------------------------------------------------------------------------
//
// Two commands drive the per-call approval modal:
//
//   mcp_list_pending     — on reload, the frontend fetches whatever is
//                          already waiting (so a page refresh doesn't lose
//                          the modal).
//   mcp_resolve_approval — Allow / Deny click; the gateway's oneshot fires
//                          and the dispatching MCP adapter unblocks.
//
// The gateway itself is `State<'_, Arc<GuiApprovalGateway>>`, registered
// at app-setup time once an `AppHandle` exists.

#[tauri::command]
pub fn mcp_list_pending(gateway: State<'_, Arc<GuiApprovalGateway>>) -> Vec<PendingApproval> {
    gateway.snapshot()
}

#[tauri::command]
pub fn mcp_resolve_approval(
    gateway: State<'_, Arc<GuiApprovalGateway>>,
    id: String,
    allow: bool,
) -> Result<(), String> {
    let uuid = uuid::Uuid::parse_str(&id).map_err(|e| format!("bad id: {e}"))?;
    if gateway.resolve(uuid, allow) {
        Ok(())
    } else {
        // Expired, withdrawn by its caller, or already answered. The UI tells
        // the operator that this answer was not used.
        Err("no pending approval with that id".into())
    }
}

/// Dispatch a tool call through the in-process `ToolRegistry` with the
/// GUI approval gateway in the loop.
///
/// For High-tier tools (`intruder.launch`) this emits
/// `mcp-approval-pending`, parks on the oneshot, and only runs the
/// handler after the operator clicks Allow. For Low/Medium tools it
/// auto-grants and dispatches immediately.
///
/// The returned value is whatever the tool handler produced, as JSON.
/// Dispatch failures (unknown tool, invalid args, denial, …) come back
/// as the stringified `ToolError` so the frontend can surface them
/// without needing a sibling error channel.
#[tauri::command]
pub async fn mcp_dispatch(
    registry: State<'_, Arc<ToolRegistry<AppDeps>>>,
    deps: State<'_, Arc<AppDeps>>,
    gateway: State<'_, Arc<GuiApprovalGateway>>,
    tool: String,
    args: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let registry = registry.inner().clone();
    let deps = deps.inner().clone();
    let gateway = gateway.inner().clone();
    registry
        .dispatch(&tool, args, &deps, gateway.as_ref(), "ipc", "ui")
        .await
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Streamable HTTP MCP gateway — on/off toggle + status.
// ---------------------------------------------------------------------------

/// Slot stashed in Tauri state. `Some` while the HTTP gateway is up.
pub type HttpGatewaySlot = Arc<tokio::sync::Mutex<Option<HttpGatewayHandle>>>;

#[derive(Debug, Serialize)]
pub struct HttpGatewayStatus {
    pub running: bool,
    /// `None` when not running; otherwise the harness-facing URL.
    pub url: Option<String>,
    pub port: Option<u16>,
    /// Per-session bearer token the harness must send as
    /// `Authorization: Bearer <token>`. `None` when not running.
    pub token: Option<String>,
}

#[tauri::command]
pub async fn mcp_gateway_status(
    slot: State<'_, HttpGatewaySlot>,
) -> Result<HttpGatewayStatus, String> {
    let g = slot.lock().await;
    Ok(match g.as_ref() {
        Some(h) => HttpGatewayStatus {
            running: true,
            url: Some(h.url()),
            port: Some(h.port),
            token: Some(h.token.clone()),
        },
        None => HttpGatewayStatus {
            running: false,
            url: None,
            port: None,
            token: None,
        },
    })
}

#[tauri::command]
pub async fn mcp_gateway_start(
    slot: State<'_, HttpGatewaySlot>,
    registry: State<'_, Arc<ToolRegistry<AppDeps>>>,
    deps: State<'_, Arc<AppDeps>>,
    gateway: State<'_, Arc<GuiApprovalGateway>>,
    audit: State<'_, AuditWriter>,
    port: Option<u16>,
) -> Result<HttpGatewayStatus, String> {
    let handle = crate::mcp::start_once(slot.inner().as_ref(), || {
        crate::mcp_http::start(
            registry.inner().clone(),
            deps.inner().clone(),
            gateway.inner().clone(),
            audit.inner().clone(),
            port.unwrap_or(0),
        )
    })
    .await?;
    Ok(HttpGatewayStatus {
        running: true,
        url: Some(handle.url()),
        port: Some(handle.port),
        token: Some(handle.token),
    })
}

#[tauri::command]
pub async fn mcp_gateway_stop(
    slot: State<'_, HttpGatewaySlot>,
) -> Result<HttpGatewayStatus, String> {
    let handle = slot.lock().await.take();
    if let Some(h) = handle {
        h.stop();
    }
    Ok(HttpGatewayStatus {
        running: false,
        url: None,
        port: None,
        token: None,
    })
}

// ---------------------------------------------------------------------------
// Findings + Scanner
//
// First-party UI commands for the Issues tab. These read/write the shared
// FindingStore and drive the Scanner directly (not through the capability
// bus), the same way the Proxy/Scope/Intruder commands wrap their engines.
// ---------------------------------------------------------------------------

/// List finding summaries, filtered by severity / host substring / status.
#[tauri::command]
pub fn findings_list(
    state: State<'_, Arc<Artemis>>,
    min_severity: Option<String>,
    host_contains: Option<String>,
    status: Option<String>,
    limit: Option<u32>,
) -> Result<Vec<artemis_history::FindingRow>, String> {
    let filter = artemis_history::FindingFilter {
        min_severity: min_severity
            .as_deref()
            .and_then(artemis_scanner::Severity::parse),
        host_contains,
        status: status
            .as_deref()
            .and_then(artemis_scanner::FindingStatus::parse),
        limit,
    };
    state.findings.list(&filter).map_err(|e| e.to_string())
}

/// Fetch one finding by id, with its evidence decoded for display. `null` when
/// it doesn't exist.
#[tauri::command]
pub fn findings_get(
    state: State<'_, Arc<Artemis>>,
    id: String,
) -> Result<Option<artemis_scanner::Finding>, String> {
    let mut finding = state.findings.get(&id).map_err(|e| e.to_string())?;
    let b64 = base64::engine::general_purpose::STANDARD;
    for evidence in finding.iter_mut().flat_map(|f| &mut f.evidence) {
        for message in [&mut evidence.request_b64, &mut evidence.response_b64] {
            if let Some(raw) = message.as_ref().and_then(|m| b64.decode(m).ok()) {
                *message = Some(b64.encode(artemis_history::decode_http_blob(&raw).0));
            }
        }
    }
    Ok(finding)
}

/// Update a finding's triage status. Returns `false` when no such id.
#[tauri::command]
pub fn findings_set_status(
    state: State<'_, Arc<Artemis>>,
    id: String,
    status: String,
) -> Result<bool, String> {
    let st = artemis_scanner::FindingStatus::parse(&status)
        .ok_or_else(|| format!("invalid status {status:?}"))?;
    state
        .findings
        .set_status(&id, st)
        .map_err(|e| e.to_string())
}

/// One scanner check in the catalogue returned by `scanner_list_checks`.
#[derive(serde::Serialize)]
pub struct CheckDto {
    pub id: String,
    pub severity: String,
    pub description: String,
}

/// The available passive + active checks.
#[derive(serde::Serialize)]
pub struct ScannerChecksDto {
    pub passive: Vec<CheckDto>,
    pub active: Vec<CheckDto>,
}

/// List the registered passive + active scanner checks.
#[tauri::command]
pub fn scanner_list_checks(state: State<'_, Arc<Artemis>>) -> ScannerChecksDto {
    fn conv(v: Vec<(&'static str, artemis_scanner::Severity, &'static str)>) -> Vec<CheckDto> {
        v.into_iter()
            .map(|(id, sev, desc)| CheckDto {
                id: id.to_string(),
                severity: sev.as_str().to_string(),
                description: desc.to_string(),
            })
            .collect()
    }
    ScannerChecksDto {
        passive: conv(state.scanner.passive_checks()),
        active: conv(state.scanner.active_checks()),
    }
}

/// Turn passive scanning on or off. Returns the new state.
#[tauri::command]
pub fn scanner_passive_enable(state: State<'_, Arc<Artemis>>, enabled: bool) -> bool {
    state.scanner.set_passive_enabled(enabled)
}

/// Result of an active scan, serialised camelCase for the frontend.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResultDto {
    pub jobs: usize,
    pub finding_ids: Vec<String>,
    /// Requests that were refused or got no response; when not zero the scan
    /// is incomplete.
    pub failed_requests: usize,
    /// Why the most recent of them failed.
    pub last_error: Option<String>,
    /// Plugin active checks that also ran (they file their own findings).
    pub plugin_checks: Vec<artemis_tools::plugins::PluginCheckRun>,
}

/// Launch an active scan against a captured exchange (its request is the
/// seed). Blocks until the scan completes; findings are consolidated into the
/// store as they are found.
#[tauri::command]
pub async fn scanner_active_scan(
    state: State<'_, Arc<Artemis>>,
    deps: State<'_, Arc<AppDeps>>,
    exchange_id: String,
) -> Result<ScanResultDto, String> {
    // Out-of-scope probes are all refused at egress, which would otherwise look
    // like a clean scan.
    let target = state
        .history
        .get_summary(&exchange_id)
        .map_err(|e| e.to_string())?
        .ok_or("This request is not in the history.")?;
    if !state
        .scope
        .is_in_scope(&target.scheme, &target.host, target.port, &target.path)
    {
        return Err(format!("{} is not in scope.", target.host));
    }
    let scanner = state.scanner.clone();
    let report = scanner
        .scan_exchange_with_oast(
            &exchange_id,
            artemis_scanner::ScanConfig::default(),
            Some(deps.oast()),
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
    let plugin_checks =
        artemis_tools::plugins::run_plugin_active_checks(&deps, &exchange_id, None).await;
    Ok(ScanResultDto {
        jobs: report.jobs,
        finding_ids: report.finding_ids,
        failed_requests: report.failed_requests,
        last_error: report.last_error,
        plugin_checks,
    })
}

// ---------------------------------------------------------------------------
// Crawler + Content Discovery
// ---------------------------------------------------------------------------

/// A discovered node, serialised camelCase for the frontend.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredDto {
    pub url: String,
    pub method: String,
    pub via: String,
    pub params: Vec<String>,
    pub depth: u32,
    pub exchange_id: Option<String>,
}

impl From<artemis_crawler::Discovered> for DiscoveredDto {
    fn from(d: artemis_crawler::Discovered) -> Self {
        DiscoveredDto {
            url: d.url,
            method: d.method,
            via: d.via.as_str().to_string(),
            params: d.params,
            depth: d.depth,
            exchange_id: d.exchange_id,
        }
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrawlResultDto {
    pub crawl_id: String,
    pub requests_sent: u32,
    pub pages_seen: u32,
    pub nodes_found: u32,
    pub state: String,
    pub nodes: Vec<DiscoveredDto>,
}

/// Launch a crawl from seed URLs. Blocks until the crawl finishes.
#[tauri::command]
pub async fn crawler_start(
    state: State<'_, Arc<Artemis>>,
    seeds: Vec<String>,
    max_requests: Option<u32>,
    max_pages: Option<u32>,
    max_depth: Option<u32>,
    follow_forms: Option<bool>,
) -> Result<CrawlResultDto, String> {
    let crawler = state.crawler.clone();
    let mut budget = artemis_crawler::CrawlBudget::default();
    if let Some(v) = max_requests {
        budget.max_requests = v;
    }
    if let Some(v) = max_pages {
        budget.max_pages = v;
    }
    let mut config = artemis_crawler::CrawlConfig {
        seeds,
        budget,
        ..Default::default()
    };
    if let Some(v) = max_depth {
        config.max_depth = v;
    }
    if let Some(v) = follow_forms {
        config.follow_forms = v;
    }
    let result = crawler
        .crawl(config, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(CrawlResultDto {
        crawl_id: result.crawl_id,
        requests_sent: result.progress.requests_sent,
        pages_seen: result.progress.pages_seen,
        nodes_found: result.progress.nodes_found,
        state: result.progress.state.as_str().to_string(),
        nodes: result
            .discovered
            .into_iter()
            .map(DiscoveredDto::from)
            .collect(),
    })
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrawlStatusDto {
    pub crawl_id: String,
    pub mode: String,
    pub status: String,
    pub requests_sent: u32,
    pub pages_seen: u32,
    pub nodes: usize,
}

/// Progress of a crawl by id. `null` when no such crawl.
#[tauri::command]
pub fn crawler_status(
    state: State<'_, Arc<Artemis>>,
    crawl_id: String,
) -> Result<Option<CrawlStatusDto>, String> {
    let row = state
        .crawl_store
        .get_crawl(&crawl_id)
        .map_err(|e| e.to_string())?;
    let Some(row) = row else { return Ok(None) };
    let nodes = state
        .crawl_store
        .list_nodes(&crawl_id)
        .map(|n| n.len())
        .unwrap_or(0);
    Ok(Some(CrawlStatusDto {
        crawl_id: row.id,
        mode: row.mode,
        status: row.status,
        requests_sent: row.requests_sent,
        pages_seen: row.pages_seen,
        nodes,
    }))
}

/// Wordlist content discovery against a base URL.
#[tauri::command]
pub async fn discovery_run(
    state: State<'_, Arc<Artemis>>,
    base: String,
    words: Vec<String>,
    extensions: Option<Vec<String>>,
) -> Result<Vec<DiscoveredDto>, String> {
    let discovery =
        artemis_crawler::Discovery::with_ingest(state.send_engine.clone(), state.ingest.clone());
    let config = artemis_crawler::DiscoveryConfig {
        base,
        words,
        extensions: extensions.unwrap_or_default(),
        ..Default::default()
    };
    let hits = discovery
        .run(config, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(hits.into_iter().map(DiscoveredDto::from).collect())
}

// ---------------------------------------------------------------------------
// OAST Collaborator
// ---------------------------------------------------------------------------

fn collab_health_str(h: &artemis_collaborator::CollabHealth) -> (String, Option<String>) {
    match h {
        artemis_collaborator::CollabHealth::Ok => ("ok".into(), None),
        artemis_collaborator::CollabHealth::Degraded { reason } => {
            ("degraded".into(), Some(reason.clone()))
        }
        artemis_collaborator::CollabHealth::Local => ("local".into(), None),
    }
}

fn collab_mode_str(m: &artemis_collaborator::CollabMode) -> &'static str {
    match m {
        artemis_collaborator::CollabMode::Hosted { .. } => "hosted",
        artemis_collaborator::CollabMode::SelfHosted { .. } => "self_hosted",
        artemis_collaborator::CollabMode::LocalOnly => "local",
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollabStatusDto {
    pub mode: String,
    pub health: String,
    pub health_reason: Option<String>,
    pub payloads_issued: usize,
    pub interactions_seen: usize,
}

/// OAST status: mode, health, and payload/interaction counts.
#[tauri::command]
pub async fn collaborator_status(
    state: State<'_, Arc<Artemis>>,
) -> Result<CollabStatusDto, String> {
    let client = state.collaborator.lock().clone();
    let (health, health_reason) = collab_health_str(&client.health().await);
    let mode = collab_mode_str(client.mode()).to_string();
    let payloads = state
        .collab_store
        .list_payloads()
        .map(|p| p.len())
        .unwrap_or(0);
    let interactions = state
        .collab_store
        .list_interactions_since("")
        .map(|i| i.len())
        .unwrap_or(0);
    Ok(CollabStatusDto {
        mode,
        health,
        health_reason,
        payloads_issued: payloads,
        interactions_seen: interactions,
    })
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadDto {
    pub cid: String,
    pub host: String,
    pub http_url: String,
    pub smtp_addr: String,
}

/// Mint an OAST payload for manual out-of-band testing.
#[tauri::command]
pub fn collaborator_generate(
    state: State<'_, Arc<Artemis>>,
    rule_id: Option<String>,
    host_target: Option<String>,
    port: Option<u16>,
    path: Option<String>,
    insertion_point: Option<String>,
) -> Result<PayloadDto, String> {
    let hint = artemis_collaborator::FindingHint {
        rule_id: rule_id.unwrap_or_else(|| "manual".into()),
        host_target: host_target.unwrap_or_default(),
        port: port.unwrap_or(0),
        path: path.unwrap_or_else(|| "/".into()),
        insertion_point,
    };
    let client = state.collaborator.lock().clone();
    let payload = client.generate(hint.clone());
    let _ = state.collab_store.save_payload(&payload, &hint);
    Ok(PayloadDto {
        cid: payload.cid,
        host: payload.host,
        http_url: payload.http_url,
        smtp_addr: payload.smtp_addr,
    })
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InteractionDto {
    pub id: String,
    pub cid: String,
    pub kind: String,
    pub remote_addr: String,
    pub received_at: String,
    pub query: Option<String>,
}

/// Pull new OAST interactions since the last poll.
#[tauri::command]
pub async fn collaborator_poll(
    state: State<'_, Arc<Artemis>>,
) -> Result<Vec<InteractionDto>, String> {
    let client = state.collaborator.lock().clone();
    let interactions = client.poll().await.map_err(|e| format!("{e:#}"))?;
    for i in &interactions {
        let _ = state.collab_store.save_interaction(i);
    }
    Ok(interactions.into_iter().map(interaction_dto).collect())
}

fn interaction_dto(i: artemis_collaborator::Interaction) -> InteractionDto {
    InteractionDto {
        id: i.id,
        cid: i.cid,
        kind: i.kind.as_str().to_string(),
        remote_addr: i.remote_addr,
        received_at: i.received_at,
        query: i.query,
    }
}

/// Recorded interactions, newest first.
#[tauri::command]
pub fn collaborator_interactions(
    state: State<'_, Arc<Artemis>>,
) -> Result<Vec<InteractionDto>, String> {
    let rows = state
        .collab_store
        .list_recent_interactions(500)
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(interaction_dto).collect())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollabConfigureDto {
    pub mode: String,
    pub health: String,
    pub health_reason: Option<String>,
}

/// Switch OAST mode (hosted / self_hosted / local).
#[tauri::command]
pub async fn collaborator_configure(
    state: State<'_, Arc<Artemis>>,
    mode: String,
    base_url: Option<String>,
    domain: Option<String>,
    poll_url: Option<String>,
    token: Option<String>,
) -> Result<CollabConfigureDto, String> {
    let collab_mode = match mode.as_str() {
        "local" => artemis_collaborator::CollabMode::LocalOnly,
        "hosted" => artemis_collaborator::CollabMode::Hosted {
            base_url: base_url.ok_or("hosted mode requires base_url")?,
            token: token.unwrap_or_default(),
        },
        "self_hosted" => artemis_collaborator::CollabMode::SelfHosted {
            domain: domain.ok_or("self_hosted mode requires domain")?,
            poll_url: poll_url.ok_or("self_hosted mode requires poll_url")?,
            token: token.unwrap_or_default(),
        },
        other => return Err(format!("invalid mode {other:?}")),
    };
    let client = artemis_collaborator::client_for(collab_mode)
        .await
        .map_err(|e| e.to_string())?;
    let (health, health_reason) = collab_health_str(&client.health().await);
    let mode_str = collab_mode_str(client.mode()).to_string();
    *state.collaborator.lock() = client;
    Ok(CollabConfigureDto {
        mode: mode_str,
        health,
        health_reason,
    })
}

// ---------------------------------------------------------------------------
// Manual tools: Organizer, target analysis, PoC generators
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewIdDto {
    pub id: String,
}

/// Shelve an exchange/finding in the Organizer.
#[tauri::command]
pub fn organizer_add(
    state: State<'_, Arc<Artemis>>,
    kind: String,
    ref_id: String,
    title: String,
    note: Option<String>,
    label: Option<String>,
) -> Result<NewIdDto, String> {
    let id = state
        .organizer
        .add(artemis_history::NewOrganizerItem {
            kind,
            ref_id,
            title,
            note,
            label,
        })
        .map_err(|e| e.to_string())?;
    Ok(NewIdDto { id })
}

/// List shelved items, newest first.
#[tauri::command]
pub fn organizer_list(
    state: State<'_, Arc<Artemis>>,
) -> Result<Vec<artemis_history::OrganizerItem>, String> {
    state.organizer.list().map_err(|e| e.to_string())
}

/// Update a shelved item's status (todo / done).
#[tauri::command]
pub fn organizer_set_status(
    state: State<'_, Arc<Artemis>>,
    id: String,
    status: String,
) -> Result<bool, String> {
    state
        .organizer
        .set_status(&id, &status)
        .map_err(|e| e.to_string())
}

/// Remove a shelved item.
#[tauri::command]
pub fn organizer_remove(state: State<'_, Arc<Artemis>>, id: String) -> Result<bool, String> {
    state.organizer.remove(&id).map_err(|e| e.to_string())
}

/// Summarise a host's attack surface from captured history, optionally for one
/// scheme and port.
#[tauri::command(async)]
pub fn target_analyze(
    state: State<'_, Arc<Artemis>>,
    host: String,
    scheme: Option<String>,
    port: Option<u16>,
) -> Result<artemis_history::TargetReport, String> {
    state
        .history
        .analyze_origin(&host, scheme.as_deref(), port)
        .map_err(|e| e.to_string())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CsrfPocDto {
    pub html: String,
    pub strategy: String,
    pub note: String,
}

/// Generate a CSRF PoC from a captured request.
#[tauri::command]
pub fn csrf_generate(
    method: String,
    url: String,
    headers: Option<Vec<(String, String)>>,
    body_b64: Option<String>,
) -> Result<CsrfPocDto, String> {
    use base64::Engine as _;
    let body = match body_b64 {
        Some(b) => base64::engine::general_purpose::STANDARD
            .decode(b.as_bytes())
            .map_err(|e| format!("bad body_b64: {e}"))?,
        None => Vec::new(),
    };
    let poc = artemis_poc_gen::csrf_poc(&artemis_poc_gen::CsrfInput {
        method,
        url,
        headers: headers.unwrap_or_default(),
        body: bytes::Bytes::from(body),
    });
    Ok(CsrfPocDto {
        html: poc.html,
        strategy: poc.strategy.as_str().to_string(),
        note: poc.note,
    })
}

#[derive(serde::Serialize)]
pub struct HtmlDto {
    pub html: String,
}

/// Generate a clickjacking (Clickbandit) PoC for a target URL.
#[tauri::command]
pub fn clickbandit_generate(
    target_url: String,
    bait_text: Option<String>,
    opacity: Option<f32>,
) -> Result<HtmlDto, String> {
    let mut opts = artemis_poc_gen::ClickbanditOpts::default();
    if let Some(t) = bait_text {
        opts.bait_text = t;
    }
    if let Some(o) = opacity {
        opts.opacity = o;
    }
    Ok(HtmlDto {
        html: artemis_poc_gen::clickbandit_poc(&target_url, &opts),
    })
}

// ---------------------------------------------------------------------------
// Plugin host / Extensions
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginInfoDto {
    pub id: String,
    pub name: String,
    pub version: String,
    pub tier: String,
    pub state: String,
    pub capabilities: Vec<String>,
    pub tools: Vec<String>,
    /// Scanner checks the plugin registered (run on traffic / active scans).
    pub checks: Vec<String>,
    /// Declared egress hosts (`in-scope` = any host the scope allows).
    pub egress: Vec<String>,
}

/// A plugin folder in the managed plugin directory, loaded or not.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledPluginDto {
    /// Folder name — what `plugins_load` takes.
    pub folder: String,
    pub id: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub tier: Option<String>,
    /// What loading would grant (same vocabulary as `PluginInfoDto`).
    pub capabilities: Vec<String>,
    pub egress: Vec<String>,
    pub loaded: bool,
    /// Why the manifest is unreadable or invalid (the plugin cannot load).
    pub error: Option<String>,
}

/// Flatten a manifest capability bundle into display strings.
fn plugin_cap_list(c: &artemis_plugins_api::Capabilities) -> Vec<String> {
    let mut caps = Vec::new();
    if c.register_tools {
        caps.push("register_tools".to_string());
    }
    for k in &c.register_checks {
        caps.push(format!("register_checks:{k}"));
    }
    if c.intercept {
        caps.push("intercept".to_string());
    }
    if c.observe {
        caps.push("observe".to_string());
    }
    if c.add_findings {
        caps.push("add_findings".to_string());
    }
    for t in &c.call_tools {
        caps.push(format!("call_tools:{t}"));
    }
    if c.ui_panel {
        caps.push("ui_panel".to_string());
    }
    caps
}

fn plugin_tier_str(t: &artemis_plugins_api::manifest::PluginTier) -> &'static str {
    use artemis_plugins_api::manifest::PluginTier;
    match t {
        PluginTier::TierA => "tier_a",
        PluginTier::Subprocess => "subprocess",
        PluginTier::Wasm => "wasm",
    }
}

fn plugin_state_str(s: &artemis_plugins_host::PluginState) -> &'static str {
    use artemis_plugins_host::PluginState;
    match s {
        PluginState::Loaded => "loaded",
        PluginState::Quarantined => "quarantined",
    }
}

/// List installed plugins (empty when the host isn't initialized).
#[tauri::command]
pub async fn plugins_list(state: State<'_, Arc<Artemis>>) -> Result<Vec<PluginInfoDto>, String> {
    let Some(host) = state.plugin_host.get().cloned() else {
        return Ok(Vec::new());
    };
    let infos = host.list().await;
    Ok(infos
        .iter()
        .map(|p| PluginInfoDto {
            id: p.id.0.clone(),
            name: p.name.clone(),
            version: p.version.clone(),
            tier: plugin_tier_str(&p.tier).to_string(),
            state: plugin_state_str(&p.state).to_string(),
            capabilities: plugin_cap_list(&p.capabilities),
            tools: p.tools.clone(),
            checks: p.checks.clone(),
            egress: p.egress.hosts.clone(),
        })
        .collect())
}

/// The managed plugin directory (plugins load only from here). Empty when the
/// host isn't initialized.
#[tauri::command]
pub async fn plugins_dir(state: State<'_, Arc<Artemis>>) -> Result<String, String> {
    Ok(state
        .plugin_host
        .get()
        .map(|h| h.plugin_dir().display().to_string())
        .unwrap_or_default())
}

/// Every plugin folder in the managed plugin directory, loaded or not, with
/// what its manifest would grant — so the Extensions tab can offer one-click
/// loads and show the operator exactly what they are approving.
#[tauri::command]
pub async fn plugins_installed(
    state: State<'_, Arc<Artemis>>,
) -> Result<Vec<InstalledPluginDto>, String> {
    let Some(host) = state.plugin_host.get().cloned() else {
        return Ok(Vec::new());
    };
    Ok(host
        .installed()
        .await
        .into_iter()
        .map(|p| match p.manifest {
            Ok(m) => InstalledPluginDto {
                folder: p.folder,
                id: Some(m.id.clone()),
                name: Some(m.name.clone()),
                version: Some(m.version.clone()),
                tier: Some(plugin_tier_str(&m.tier).to_string()),
                capabilities: plugin_cap_list(&m.capabilities),
                egress: m.egress.hosts.clone(),
                loaded: p.loaded,
                error: None,
            },
            Err(e) => InstalledPluginDto {
                folder: p.folder,
                id: None,
                name: None,
                version: None,
                tier: None,
                capabilities: Vec::new(),
                egress: Vec::new(),
                loaded: false,
                error: Some(e),
            },
        })
        .collect())
}

/// Whether Tier B (subprocess) plugins are currently allowed to load. Used by
/// the Extensions tab to render the danger toggle's state.
#[tauri::command]
pub async fn plugins_subprocess_allowed(state: State<'_, Arc<Artemis>>) -> Result<bool, String> {
    let Some(host) = state.plugin_host.get().cloned() else {
        return Ok(false);
    };
    Ok(host.subprocess_plugins_allowed())
}

/// The exact acknowledgement text a client must echo back to enable subprocess
/// plugins. Exposed so the UI shows the operator these precise words before
/// they consent.
#[tauri::command]
pub fn plugins_subprocess_ack() -> &'static str {
    artemis_plugins_host::SUBPROCESS_CONSENT_ACK
}

/// Enable or disable Tier B (subprocess) plugin loading, persisted per-install.
///
/// Enabling is a deliberate, unmistakable act: `acknowledgement` must equal the
/// phrase returned by `plugins_subprocess_ack` verbatim, or the call is
/// refused. Subprocess plugins run unsandboxed native code with the operator's
/// full privileges — there is no containment beyond process isolation and a
/// cleared environment.
#[tauri::command]
pub async fn plugins_set_subprocess_allowed(
    state: State<'_, Arc<Artemis>>,
    allowed: bool,
    acknowledgement: Option<String>,
) -> Result<(), String> {
    let host = state
        .plugin_host
        .get()
        .cloned()
        .ok_or_else(|| "plugin host is not initialized".to_string())?;
    if allowed {
        host.enable_subprocess_plugins(acknowledgement.as_deref().unwrap_or_default())
            .map_err(|e| format!("{e:#}"))
    } else {
        host.disable_subprocess_plugins()
            .map_err(|e| format!("{e:#}"))
    }
}

/// Load a plugin from a directory or manifest path.
#[tauri::command]
pub async fn plugins_load(
    state: State<'_, Arc<Artemis>>,
    path: String,
) -> Result<NewIdDto, String> {
    let host = state
        .plugin_host
        .get()
        .cloned()
        .ok_or_else(|| "plugin host is not initialized".to_string())?;
    let id = host.load(&path).await.map_err(|e| format!("{e:#}"))?;
    Ok(NewIdDto { id: id.0 })
}

/// Unload a plugin by id.
#[tauri::command]
pub async fn plugins_unload(state: State<'_, Arc<Artemis>>, id: String) -> Result<bool, String> {
    let host = state
        .plugin_host
        .get()
        .cloned()
        .ok_or_else(|| "plugin host is not initialized".to_string())?;
    host.unload(&artemis_plugins_host::PluginId(id))
        .await
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Sessions / Scheduler / Rate limits
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MacroSummaryDto {
    pub id: String,
    pub name: String,
    pub step_count: u32,
    pub updated_at: String,
}

#[tauri::command]
pub fn macros_list(state: State<'_, Arc<Artemis>>) -> Result<Vec<MacroSummaryDto>, String> {
    let rows = state
        .session_store
        .list_macros()
        .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|m| MacroSummaryDto {
            id: m.id.to_string(),
            name: m.name,
            step_count: m.step_count,
            updated_at: m.updated_at,
        })
        .collect())
}

#[derive(serde::Serialize)]
pub struct MacroRecordedDto {
    pub id: String,
    pub steps: usize,
}

/// Save captured exchanges, in replay order, as a macro.
#[tauri::command]
pub fn macros_record(
    state: State<'_, Arc<Artemis>>,
    name: String,
    exchange_ids: Vec<String>,
) -> Result<MacroRecordedDto, String> {
    let m = artemis_tools::automation::record_macro(
        &state.history,
        &state.session_store,
        name,
        &exchange_ids,
    )
    .map_err(|e| e.to_string())?;
    Ok(MacroRecordedDto {
        id: m.id.to_string(),
        steps: m.steps.len(),
    })
}

#[tauri::command]
pub fn macros_delete(state: State<'_, Arc<Artemis>>, id: String) -> Result<(), String> {
    let id = uuid::Uuid::parse_str(&id).map_err(|_| "bad macro id".to_string())?;
    state
        .session_manager
        .delete_macro(id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn session_rules_delete(state: State<'_, Arc<Artemis>>, id: String) -> Result<(), String> {
    let id = uuid::Uuid::parse_str(&id).map_err(|_| "bad rule id".to_string())?;
    state
        .session_manager
        .delete_rule(id)
        .map_err(|e| e.to_string())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSettingsDto {
    pub allow_private_targets: bool,
    /// The environment forces the setting on, so it cannot be changed here.
    pub locked_by_env: bool,
}

#[tauri::command]
pub fn network_settings_get(state: State<'_, Arc<Artemis>>) -> NetworkSettingsDto {
    NetworkSettingsDto {
        allow_private_targets: state.send_engine.private_targets_allowed(),
        locked_by_env: crate::NetworkSettings::locked_by_env(),
    }
}

/// Persist the internal-target policy and apply it to running tools.
#[tauri::command]
pub fn network_settings_set(
    state: State<'_, Arc<Artemis>>,
    allow_private_targets: bool,
) -> Result<NetworkSettingsDto, String> {
    if crate::NetworkSettings::locked_by_env() {
        return Err("set by ARTEMIS_ALLOW_PRIVATE_TARGETS".into());
    }
    crate::NetworkSettings {
        allow_private_targets,
    }
    .save(&state.data_dir)
    .map_err(|e| e.to_string())?;
    state
        .send_engine
        .set_private_targets_allowed(allow_private_targets);
    Ok(network_settings_get(state))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRuleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub host_suffix: Option<String>,
    pub path_prefix: Option<String>,
    pub tools: Vec<String>,
    pub macro_id: Option<String>,
}

#[tauri::command]
pub fn session_rules_list(state: State<'_, Arc<Artemis>>) -> Result<Vec<SessionRuleDto>, String> {
    Ok(state
        .session_manager
        .list_rules()
        .into_iter()
        .map(|r| SessionRuleDto {
            id: r.id.to_string(),
            name: r.name,
            enabled: r.enabled,
            host_suffix: r.host_suffix,
            path_prefix: r.path_prefix,
            tools: r.tools.into_iter().collect(),
            macro_id: r.macro_id.map(|m| m.to_string()),
        })
        .collect())
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub fn session_rules_set(
    state: State<'_, Arc<Artemis>>,
    id: Option<String>,
    name: String,
    enabled: bool,
    host_suffix: Option<String>,
    path_prefix: Option<String>,
    tools: Vec<String>,
    macro_id: Option<String>,
    logout_status: Option<Vec<u16>>,
    logout_redirect: Option<String>,
    logout_body_regex: Option<String>,
) -> Result<NewIdDto, String> {
    let rid = match id {
        Some(s) => uuid::Uuid::parse_str(&s).map_err(|_| "bad rule id".to_string())?,
        None => uuid::Uuid::now_v7(),
    };
    let mid = match macro_id {
        Some(s) => Some(uuid::Uuid::parse_str(&s).map_err(|_| "bad macro id".to_string())?),
        None => None,
    };
    let existing = state
        .session_manager
        .list_rules()
        .into_iter()
        .find(|r| r.id == rid);
    // An update that names no detector keeps the saved one.
    let keeps_logout =
        logout_status.is_none() && logout_redirect.is_none() && logout_body_regex.is_none();
    let logout = match &existing {
        Some(rule) if keeps_logout => rule.logout.clone(),
        _ => artemis_sessions::LogoutDetector {
            status: logout_status.unwrap_or_default(),
            redirect_to: logout_redirect,
            body_regex: logout_body_regex,
        },
    };
    let rule = artemis_sessions::SessionRule {
        id: rid,
        name,
        enabled,
        position: existing.map_or(0, |r| r.position),
        host_suffix,
        path_prefix,
        tools: tools.into_iter().collect(),
        macro_id: mid,
        logout,
    };
    state
        .session_manager
        .set_rule(rule)
        .map_err(|e| e.to_string())?;
    Ok(NewIdDto {
        id: rid.to_string(),
    })
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieDto {
    pub domain: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub secure: bool,
    pub http_only: bool,
}

#[tauri::command]
pub fn cookie_jar_get(
    state: State<'_, Arc<Artemis>>,
    rule_id: String,
) -> Result<Vec<CookieDto>, String> {
    let rid = uuid::Uuid::parse_str(&rule_id).map_err(|_| "bad rule id".to_string())?;
    let Some(jar) = state.session_manager.jar(rid) else {
        return Ok(Vec::new());
    };
    Ok(jar
        .cookies()
        .iter()
        .map(|c| CookieDto {
            domain: c.domain.clone(),
            path: c.path.clone(),
            name: c.name.clone(),
            value: c.value.clone(),
            secure: c.secure,
            http_only: c.http_only,
        })
        .collect())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostLimitDto {
    pub host: String,
    pub rate_per_sec: Option<f64>,
    pub concurrency: usize,
    pub breaker_state: String,
    pub overridden: bool,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitConfigDto {
    pub default_rate_per_sec: Option<f64>,
    pub default_concurrency: usize,
    pub hosts: Vec<HostLimitDto>,
}

fn breaker_str(s: artemis_sendengine::BreakerState) -> &'static str {
    match s {
        artemis_sendengine::BreakerState::Closed => "closed",
        artemis_sendengine::BreakerState::Open => "open",
        artemis_sendengine::BreakerState::HalfOpen => "half_open",
    }
}

#[tauri::command]
pub fn ratelimit_get(state: State<'_, Arc<Artemis>>) -> Result<RateLimitConfigDto, String> {
    let gov = state.send_engine.governor();
    let def = gov.default_policy();
    let hosts = gov
        .snapshot_hosts()
        .into_iter()
        .map(|h| HostLimitDto {
            host: h.host,
            rate_per_sec: h.policy.rate_per_sec,
            concurrency: h.policy.concurrency,
            breaker_state: breaker_str(h.breaker).to_string(),
            overridden: h.overridden,
        })
        .collect();
    Ok(RateLimitConfigDto {
        default_rate_per_sec: def.rate_per_sec,
        default_concurrency: def.concurrency,
        hosts,
    })
}

/// Set a host's policy, or the global default when `host` is omitted. No rate
/// means unthrottled; an omitted concurrency keeps the current one.
#[tauri::command]
pub fn ratelimit_set(
    state: State<'_, Arc<Artemis>>,
    host: Option<String>,
    rate_per_sec: Option<f64>,
    concurrency: Option<usize>,
) -> Result<bool, String> {
    let gov = state.send_engine.governor();
    let base = match &host {
        Some(h) => gov.policy_for(h),
        None => gov.default_policy(),
    };
    let policy = artemis_sendengine::Policy {
        rate_per_sec,
        concurrency: concurrency.unwrap_or(base.concurrency),
        ..base
    };
    artemis_tools::ratelimit::set(&state.history, gov, host.as_deref(), policy)
        .map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
pub fn ratelimit_clear(state: State<'_, Arc<Artemis>>, host: String) -> Result<bool, String> {
    artemis_tools::ratelimit::clear(&state.history, state.send_engine.governor(), &host)
        .map_err(|e| e.to_string())?;
    Ok(true)
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleDto {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub cron: String,
    pub kind: String,
    pub target: String,
    pub next_run: Option<String>,
    pub last_run: Option<String>,
}

#[tauri::command]
pub fn schedules_list(state: State<'_, Arc<Artemis>>) -> Result<Vec<ScheduleDto>, String> {
    Ok(state
        .scheduler
        .list()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|s| ScheduleDto {
            id: s.id,
            name: s.name,
            enabled: s.enabled,
            cron: s.cron,
            kind: s.action.kind,
            target: s.action.target,
            next_run: s.next_run,
            last_run: s.last_run,
        })
        .collect())
}

#[tauri::command]
pub fn scanner_schedule(
    state: State<'_, Arc<Artemis>>,
    name: String,
    cron: String,
    kind: String,
    target: String,
    profile: Option<String>,
) -> Result<NewIdDto, String> {
    let action = artemis_scheduler::ScheduleAction {
        kind,
        target,
        profile,
        session_rule: None,
    };
    let sched = state
        .scheduler
        .create(name, cron, action)
        .map_err(|e| e.to_string())?;
    Ok(NewIdDto { id: sched.id })
}

#[tauri::command]
pub fn schedule_set_enabled(
    state: State<'_, Arc<Artemis>>,
    id: String,
    enabled: bool,
) -> Result<bool, String> {
    state
        .scheduler
        .set_enabled(&id, enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn schedule_delete(state: State<'_, Arc<Artemis>>, id: String) -> Result<bool, String> {
    state.scheduler.delete(&id).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Workspace export / import (portable .artemis bundles)
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceManifestDto {
    pub format_version: u32,
    pub artemis_version: String,
    pub schema_version: u32,
    pub created_unix: u64,
    pub label: String,
    pub encrypted: bool,
    pub included_audit: bool,
    pub db_bytes: u64,
    pub blob_count: u64,
    pub blob_bytes: u64,
}

impl From<artemis_project::Manifest> for WorkspaceManifestDto {
    fn from(m: artemis_project::Manifest) -> Self {
        WorkspaceManifestDto {
            format_version: m.format_version,
            artemis_version: m.artemis_version,
            schema_version: m.schema_version,
            created_unix: m.created_unix,
            label: m.label,
            encrypted: m.encrypted,
            included_audit: m.included_audit,
            db_bytes: m.db_bytes,
            blob_count: m.blob_count,
            blob_bytes: m.blob_bytes,
        }
    }
}

/// Export the current workspace to a portable `.artemis` bundle at `out_path`.
/// Takes a consistent VACUUM snapshot of the live DB; never includes secrets.
#[tauri::command]
pub fn workspace_export(
    state: State<'_, Arc<Artemis>>,
    out_path: String,
    include_audit: bool,
    passphrase: Option<String>,
    label: Option<String>,
) -> Result<WorkspaceManifestDto, String> {
    let data_dir = &state.data_dir;
    let snapshot = data_dir.join(format!(".export-snapshot-{}.sqlite", uuid::Uuid::now_v7()));
    // Best-effort cleanup guard.
    let _ = std::fs::remove_file(&snapshot);
    artemis_history::vacuum_into(&state.pool, &snapshot).map_err(|e| format!("snapshot: {e}"))?;

    let spec = artemis_project::ExportSpec {
        db_path: snapshot.clone(),
        blobs_dir: data_dir.join("blobs"),
        audit_path: Some(data_dir.join("artemis.audit.jsonl")),
        schema_version: artemis_history::current_schema_version(),
        label: label.unwrap_or_default(),
    };
    let opts = artemis_project::ExportOptions {
        include_audit,
        passphrase: passphrase.filter(|p| !p.is_empty()),
    };
    let result = artemis_project::export(&spec, std::path::Path::new(&out_path), &opts);
    let _ = std::fs::remove_file(&snapshot);
    result.map(Into::into).map_err(|e| format!("export: {e:#}"))
}

/// Read a bundle's manifest without importing (for a confirmation dialog).
#[tauri::command]
pub fn workspace_manifest(bundle_path: String) -> Result<WorkspaceManifestDto, String> {
    artemis_project::read_manifest(std::path::Path::new(&bundle_path))
        .map(Into::into)
        .map_err(|e| format!("{e:#}"))
}

/// Import a bundle into `dest_dir` (must be empty of a workspace). The caller
/// restarts Artemis pointed at `dest_dir` to open it.
#[tauri::command]
pub fn workspace_import(
    bundle_path: String,
    dest_dir: String,
    passphrase: Option<String>,
) -> Result<WorkspaceManifestDto, String> {
    artemis_project::import(
        std::path::Path::new(&bundle_path),
        std::path::Path::new(&dest_dir),
        passphrase.as_deref().filter(|p| !p.is_empty()),
    )
    .map(Into::into)
    .map_err(|e| format!("{e:#}"))
}
