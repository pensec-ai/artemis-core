//! `plugin-run` runs one exported plugin directory in the real plugin host
//! against a live HTTP target, without the desktop app. Handy for iterating on
//! a plugin from a terminal.
//!
//! ```text
//! cargo run -p artemis-plugins-host --example plugin_run -- <plugin-dir> tool <name> [json-args]
//! cargo run -p artemis-plugins-host --example plugin_run -- <plugin-dir> passive <http-url>
//! cargo run -p artemis-plugins-host --example plugin_run -- <plugin-dir> active <http-url>
//! ```
//!
//! * `tool` dispatches a plugin tool through a real `ToolRegistry`.
//! * `passive` fetches `<http-url>` and runs the plugin's passive checks on the
//!   recorded exchange, as the desktop app does for proxied traffic.
//! * `active` runs the plugin's active checks against the URL's origin, as an
//!   active scan does.
//!
//! Prints one JSON object: the tool result or check outcomes, every finding
//! the plugin filed, and every request it sent. Exits non-zero if loading or a
//! check/tool fails.
//!
//! Scope: the plugin may only `send` to the target URL's host (plus its own
//! egress gate), over plain HTTP — this is a local test runner, not a proxy.
//! Bus tools other than the plugin's own are not available (`callTool` fails).
//! Tier B plugins need `--allow-subprocess` (they run unsandboxed).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use artemis_capability_bus::{AutoAllowGateway, ToolRegistry};
use artemis_plugins_api::{ActiveTarget, InspectExchangeParams};
use artemis_plugins_host::{CheckOutcome, HostServices, PluginHost, SUBPROCESS_CONSENT_ACK};
use async_trait::async_trait;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE: usize = 8 * 1024 * 1024;

struct Url {
    host: String,
    port: u16,
    path: String,
}

fn parse_url(s: &str) -> Result<Url> {
    let rest = s
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("only http:// targets are supported (got `{s}`)"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().context("bad port")?),
        None => (authority.to_string(), 80),
    };
    if host.is_empty() {
        bail!("missing host in `{s}`");
    }
    Ok(Url { host, port, path })
}

/// One raw HTTP/1.1 round trip over plain TCP; reads until the server closes.
async fn http_raw(host: &str, port: u16, raw: &[u8]) -> Result<Vec<u8>> {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, tokio::net::TcpStream::connect((host, port)))
        .await
        .context("connect timed out")??;
    stream.write_all(raw).await?;
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut buf))
            .await
            .context("read timed out")??;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > MAX_RESPONSE {
            bail!("response exceeds {MAX_RESPONSE} bytes");
        }
    }
    Ok(out)
}

fn status_of(resp: &[u8]) -> u16 {
    std::str::from_utf8(&resp[..resp.len().min(16)])
        .ok()
        .and_then(|s| s.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// Host services for the runner: `send` is confined to the target host over
/// plain HTTP; findings and sends are recorded for the report.
struct RunnerServices {
    allowed_host: String,
    findings: Mutex<Vec<Value>>,
    sends: Mutex<Vec<Value>>,
}

#[async_trait]
impl HostServices for RunnerServices {
    async fn send(&self, req: Value) -> Result<Value> {
        let host = req["host"]
            .as_str()
            .ok_or_else(|| anyhow!("send: missing host"))?;
        if !host.eq_ignore_ascii_case(&self.allowed_host) {
            bail!(
                "out of scope: plugin-run only sends to `{}` (got `{host}`)",
                self.allowed_host
            );
        }
        if req["scheme"].as_str().unwrap_or("https") != "http" {
            bail!("plugin-run sends plain http only; target `{host}` asked for https");
        }
        let port = req["port"].as_u64().unwrap_or(80) as u16;
        let raw = B64.decode(
            req["raw_b64"]
                .as_str()
                .ok_or_else(|| anyhow!("send: missing raw_b64"))?,
        )?;
        let start = std::time::Instant::now();
        let resp = http_raw(host, port, &raw).await?;
        let status = status_of(&resp);
        self.sends.lock().unwrap().push(json!({
            "host": host, "port": port,
            "request_line": String::from_utf8_lossy(raw.split(|b| *b == b'\r').next().unwrap_or_default()),
            "status": status,
        }));
        Ok(json!({
            "status": status,
            "raw_b64": B64.encode(&resp),
            "latency_ms": start.elapsed().as_millis() as u64,
        }))
    }

    async fn call_tool(&self, name: &str, _args: Value) -> Result<Value> {
        bail!("bus tool `{name}` is not available in plugin-run (load the plugin in Artemis to use it)")
    }

    fn add_finding(&self, f: artemis_findings::Finding) -> Result<()> {
        self.findings
            .lock()
            .unwrap()
            .push(serde_json::to_value(&f)?);
        Ok(())
    }
}

fn outcomes_json(o: &[CheckOutcome]) -> Value {
    Value::Array(
        o.iter()
            .map(|c| match &c.result {
                Ok(v) => json!({ "check": c.check, "ok": true, "value": v }),
                Err(e) => json!({ "check": c.check, "ok": false, "error": e }),
            })
            .collect(),
    )
}

fn usage() -> ! {
    eprintln!(
        "usage: plugin_run [--allow-subprocess] <plugin-dir> (tool <name> [json-args] | passive <http-url> | active <http-url>)"
    );
    std::process::exit(2)
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let allow_subprocess = if let Some(i) = args.iter().position(|a| a == "--allow-subprocess") {
        args.remove(i);
        true
    } else {
        false
    };
    if args.len() < 3 {
        usage();
    }
    let dir = PathBuf::from(&args[0])
        .canonicalize()
        .with_context(|| format!("plugin directory `{}`", args[0]))?;
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        bail!("bad plugin directory `{}`", dir.display());
    };
    let mode = args[1].as_str();

    let target = match mode {
        "passive" | "active" => Some(parse_url(&args[2])?),
        "tool" => None,
        _ => usage(),
    };
    let services = Arc::new(RunnerServices {
        allowed_host: target.as_ref().map(|t| t.host.clone()).unwrap_or_default(),
        findings: Mutex::new(Vec::new()),
        sends: Mutex::new(Vec::new()),
    });

    // The host reads its plugin dir's subprocess opt-in from disk; run against
    // a private copy so plugin-run never writes into the user's folder.
    let scratch = std::env::temp_dir().join(format!("plugin-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    copy_dir(&dir, &scratch.join(name))?;
    let _ = parent;

    let registry: Arc<ToolRegistry<()>> = Arc::new(ToolRegistry::new());
    let host = PluginHost::new(registry.clone(), services.clone(), &scratch);
    if allow_subprocess {
        host.enable_subprocess_plugins(SUBPROCESS_CONSENT_ACK)?;
    }
    let loaded = host.load(name).await;
    let result = async {
        let id = loaded?;
        let mut report = json!({ "plugin": id.0 });
        let mut failed = false;
        match mode {
            "tool" => {
                let tool_args: Value = match args.get(3) {
                    Some(s) => serde_json::from_str(s).context("tool args must be JSON")?,
                    None => json!({}),
                };
                match registry
                    .dispatch(&args[2], tool_args, &(), &AutoAllowGateway, "plugin-run", "plugin-run")
                    .await
                {
                    Ok(v) => report["result"] = v,
                    Err(e) => {
                        report["error"] = json!(e.to_string());
                        failed = true;
                    }
                }
            }
            "passive" => {
                let t = target.as_ref().expect("target");
                let raw = format!(
                    "GET {} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: plugin-run\r\nConnection: close\r\n\r\n",
                    t.path, t.host, t.port
                );
                let resp = http_raw(&t.host, t.port, raw.as_bytes()).await?;
                let ex = InspectExchangeParams {
                    exchange_id: "plugin-run".into(),
                    request_b64: Some(B64.encode(raw.as_bytes())),
                    response_b64: Some(B64.encode(&resp)),
                    scheme: Some("http".into()),
                    host: Some(t.host.clone()),
                    port: Some(t.port),
                };
                let out = host.run_passive_checks(&ex).await;
                failed = out.iter().any(|o| o.result.is_err());
                report["checks"] = outcomes_json(&out);
            }
            _ => {
                let t = target.as_ref().expect("target");
                let out = host
                    .run_active_checks(&ActiveTarget::new("http", &t.host, t.port, &t.path), None)
                    .await;
                failed = out.iter().any(|o| o.result.is_err());
                report["checks"] = outcomes_json(&out);
            }
        }
        report["findings"] = Value::Array(services.findings.lock().unwrap().clone());
        report["sends"] = Value::Array(services.sends.lock().unwrap().clone());
        Ok::<_, anyhow::Error>((report, failed))
    }
    .await;
    for p in host.list().await {
        let _ = host.unload(&p.id).await;
    }
    let _ = std::fs::remove_dir_all(&scratch);

    let (report, failed) = result?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if failed {
        std::process::exit(1);
    }
    Ok(())
}

fn copy_dir(src: &std::path::Path, dst: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &to)?;
        } else {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}
