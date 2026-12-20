//! Tier B — the out-of-process subprocess runtime.
//!
//! Isolation — and its limits: the child runs with a cleared environment (only
//! `PATH` is forwarded so interpreter shebangs resolve), no inherited fds beyond
//! the RPC pipes, and `kill_on_drop` so a dropped runtime is always reaped. This
//! is **process isolation, not a sandbox**: the child is still arbitrary native
//! code running with the operator's full OS privileges, free to touch the
//! filesystem, the network, and other processes. `env_clear` only keeps host
//! secrets out of its environment. For that reason Tier B is gated behind an
//! explicit operator opt-in (see [`crate::PluginHost::enable_subprocess_plugins`]);
//! the real sandbox is Tier A. The host defends *itself* here — bounding the
//! child's line length and its concurrent guest→host requests, and bounding the
//! `activate` handshake with a wall-clock watchdog — but cannot constrain what
//! the child's code does.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{anyhow, Context};
use artemis_plugins_api::{
    ActivateParams, GuestCall, HostCall, Manifest, Request, Response, RunCheckParams, API_VERSION,
    ERR_BAD_REQUEST, ERR_CAPABILITY_DENIED, ERR_HOST_FAILURE,
};
use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{oneshot, Mutex as TokioMutex, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::api::HostServices;
use crate::capability;
use crate::limits::EffectiveLimits;
use crate::registration::{GuestTransport, PluginRegistrations, RegisteredCheck, RegisteredTool};

/// Maximum bytes the host will buffer for a single line from the child's stdout
/// or stderr before giving up. A hostile child that writes a huge line with no
/// newline would otherwise make the line reader grow an unbounded buffer and
/// OOM the host; on overflow the reader errors and the plugin is torn down.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Cap on guest → host requests (`send` / `call_tool`) the host will service
/// concurrently for one plugin. Each is handled on its own task; without a
/// bound a child could fire unbounded concurrent host operations and exhaust
/// host resources. Over the cap, the guest gets an `ERR_HOST_FAILURE` "busy"
/// response rather than the host spawning more work.
pub const MAX_INFLIGHT_GUEST_REQUESTS: usize = 32;

/// Shared mutable state the reader task and the host both touch.
struct Inner {
    /// Writer half of the RPC pipe. A `tokio` mutex because writes await.
    stdin: TokioMutex<ChildStdin>,
    /// Waiters for host → guest requests, keyed by correlation id.
    pending: StdMutex<HashMap<u64, oneshot::Sender<Response>>>,
    next_id: AtomicU64,
}

impl Inner {
    /// Serialise a message and write it as one newline-delimited line.
    async fn write_message<T: Serialize>(&self, msg: &T) -> anyhow::Result<()> {
        let mut line = serde_json::to_string(msg).context("serialise rpc message")?;
        line.push('\n');
        let mut w = self.stdin.lock().await;
        w.write_all(line.as_bytes())
            .await
            .context("write to plugin stdin")?;
        w.flush().await.context("flush plugin stdin")?;
        Ok(())
    }
}

/// A running Tier B plugin.
pub struct Subprocess {
    inner: Arc<Inner>,
    /// Shared with the reader task so it can reap the child on a fatal protocol
    /// violation (e.g. an over-long line), not just on `shutdown`.
    child: Arc<TokioMutex<Child>>,
    reader: StdMutex<Option<JoinHandle<()>>>,
    stderr: StdMutex<Option<JoinHandle<()>>>,
    /// Host-side deadline for one post-activate call (`call_tool`/`run_check`):
    /// the clamped `wall_ms` plus a grace period, so a wedged child can never
    /// make a caller (a scan, an agent turn) await forever.
    call_timeout: Duration,
}

/// Grace added to the clamped wall-clock limit to form the per-call timeout.
const CALL_TIMEOUT_GRACE: Duration = Duration::from_secs(2);

/// Build the command that launches a plugin's `entry`.
///
/// On Unix an executable entry runs directly and the kernel honours its
/// shebang. A script that lost its executable bit (a plugin unpacked from a
/// zip, which carries no Unix modes) runs through the interpreter its `#!` line
/// names, exactly as the kernel would have run it. Windows has no shebang
/// support, so a script entry (anything that is not a native `.exe`/`.com`) is
/// launched through that interpreter too: `#!/usr/bin/env node` and
/// `#!/usr/bin/node` both become `node <entry>`, looked up on `PATH`.
#[cfg(not(windows))]
fn entry_command(entry: &Path) -> anyhow::Result<Command> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(entry)
        .with_context(|| format!("stat plugin entry `{}`", entry.display()))?
        .permissions()
        .mode();
    if mode & 0o111 != 0 {
        return Ok(Command::new(entry));
    }
    let head = read_head(entry)?;
    let head = head.strip_prefix('\u{feff}').unwrap_or(&head);
    let line = head
        .strip_prefix("#!")
        .and_then(|l| l.lines().next())
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "plugin entry `{}` is not executable and has no `#!` interpreter line",
                entry.display()
            )
        })?;
    let mut parts = line.split_whitespace();
    let mut cmd = Command::new(parts.next().unwrap_or_default());
    cmd.args(parts).arg(entry);
    Ok(cmd)
}

/// The first bytes of a script entry, enough to hold its `#!` line.
fn read_head(entry: &Path) -> anyhow::Result<String> {
    use std::io::Read;
    let mut buf = [0u8; 512];
    let n = std::fs::File::open(entry)
        .and_then(|mut f| f.read(&mut buf))
        .with_context(|| format!("read plugin entry `{}`", entry.display()))?;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

#[cfg(windows)]
fn entry_command(entry: &Path) -> anyhow::Result<Command> {
    let ext = entry
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(ext.as_deref(), Some("exe" | "com")) {
        return Ok(Command::new(entry));
    }
    let head = read_head(entry)?;
    let (program, args) = parse_shebang(&head).ok_or_else(|| {
        anyhow!(
            "plugin entry `{}` is not a Windows executable and has no `#!` interpreter line",
            entry.display()
        )
    })?;
    let mut cmd = Command::new(program);
    cmd.args(args).arg(entry);
    Ok(cmd)
}

/// Parse a `#!` line into `(interpreter, leading args)`. The interpreter is
/// reduced to its file name so a Unix path resolves on `PATH`; `env` (with or
/// without `-S`) is unwrapped to the program it would run.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_shebang(head: &str) -> Option<(String, Vec<String>)> {
    let head = head.strip_prefix('\u{feff}').unwrap_or(head);
    let line = head.strip_prefix("#!")?.lines().next()?.trim();
    let file_name = |p: &str| p.rsplit(['/', '\\']).next().unwrap_or(p).to_string();
    let mut parts = line.split_whitespace();
    let mut program = file_name(parts.next()?);
    let mut rest: Vec<String> = parts.map(str::to_string).collect();
    if program == "env" {
        rest.retain(|a| a != "-S");
        if rest.is_empty() {
            return None;
        }
        program = file_name(&rest.remove(0));
    }
    if program.is_empty() {
        return None;
    }
    Some((program, rest))
}

impl Subprocess {
    /// Spawn the plugin and run the `activate` handshake. Returns the running
    /// runtime plus everything the guest registered during activation.
    ///
    /// On any failure (spawn, a crash mid-handshake, or the watchdog) the child
    /// is reaped before the error is returned, so the caller never leaks a
    /// process.
    pub async fn spawn(
        entry: &Path,
        manifest: Arc<Manifest>,
        services: Arc<dyn HostServices>,
    ) -> anyhow::Result<(Arc<Subprocess>, PluginRegistrations)> {
        let mut cmd = entry_command(entry)?;
        if let Some(dir) = entry.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        // Restricted environment: start empty, forward only PATH so an
        // interpreter shebang (`#!/usr/bin/env node`) can resolve.
        cmd.env_clear();
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
        // Windows runtimes (Node, Python, ...) fail to initialise without the
        // system root (crypto providers, sockets). None of these are secrets.
        #[cfg(windows)]
        for key in ["SYSTEMROOT", "WINDIR", "PATHEXT"] {
            if let Ok(v) = std::env::var(key) {
                cmd.env(key, v);
            }
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn plugin entry `{}`", entry.display()))?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");

        let inner = Arc::new(Inner {
            stdin: TokioMutex::new(stdin),
            pending: StdMutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        });
        let regs = Arc::new(StdMutex::new(PluginRegistrations::default()));
        let child = Arc::new(TokioMutex::new(child));
        let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_GUEST_REQUESTS));

        let stderr_handle = tokio::spawn(log_stderr(stderr, manifest.id.clone()));
        let reader_handle = tokio::spawn(reader_loop(
            stdout,
            inner.clone(),
            manifest.clone(),
            services,
            regs.clone(),
            child.clone(),
            sem,
        ));

        // Clamp the manifest's attacker-controlled limits to the host maxima.
        let wall = Duration::from_millis(EffectiveLimits::from_manifest(manifest.limits).wall_ms);
        let sub = Arc::new(Subprocess {
            inner,
            child,
            reader: StdMutex::new(Some(reader_handle)),
            stderr: StdMutex::new(Some(stderr_handle)),
            call_timeout: wall + CALL_TIMEOUT_GRACE,
        });
        let activate = sub.call(HostCall::Activate(ActivateParams {
            plugin_id: manifest.id.clone(),
            api_version: API_VERSION.to_string(),
        }));

        match timeout(wall, activate).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                sub.shutdown().await;
                return Err(e.context("plugin activate failed"));
            }
            Err(_) => {
                sub.shutdown().await;
                return Err(anyhow!("plugin activate timed out after {wall:?}"));
            }
        }

        let registrations = std::mem::take(&mut *regs.lock().expect("registrations lock"));
        Ok((sub, registrations))
    }

    /// Send a host → guest request and await its response.
    async fn call(&self, call: HostCall) -> anyhow::Result<Value> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending
            .lock()
            .expect("pending lock")
            .insert(id, tx);

        let req = call.into_request(id);
        if let Err(e) = self.inner.write_message(&req).await {
            self.inner.pending.lock().expect("pending lock").remove(&id);
            return Err(e);
        }

        // `recv` errors if the sender was dropped — the reader task ended
        // because the child closed stdout or crashed.
        let resp = rx
            .await
            .map_err(|_| anyhow!("plugin closed the connection before replying"))?;
        match (resp.result, resp.error) {
            (Some(v), _) => Ok(v),
            (None, Some(e)) => Err(anyhow!("plugin returned error {}: {}", e.code, e.message)),
            // A `null` result deserialises to `None`: a tool or check that
            // returns nothing is a success with no value, not an error.
            (None, None) => Ok(Value::Null),
        }
    }

    /// [`call`](Self::call) under the per-call deadline. On expiry the waiter
    /// is dropped and the caller gets an error; the child keeps running and a
    /// late reply is discarded.
    async fn call_bounded(&self, what: &str, call: HostCall) -> anyhow::Result<Value> {
        match timeout(self.call_timeout, self.call(call)).await {
            Ok(r) => r,
            Err(_) => Err(anyhow!(
                "plugin {what} timed out after {:?}",
                self.call_timeout
            )),
        }
    }
}

#[async_trait]
impl GuestTransport for Subprocess {
    async fn call_guest_tool(&self, name: &str, args: Value) -> anyhow::Result<Value> {
        self.call_bounded(
            &format!("tool `{name}`"),
            HostCall::CallTool(artemis_plugins_api::CallToolParams {
                name: name.to_string(),
                args,
            }),
        )
        .await
    }

    async fn run_check(&self, params: RunCheckParams) -> anyhow::Result<Value> {
        let what = format!("check `{}`", params.name);
        self.call_bounded(&what, HostCall::RunCheck(params)).await
    }

    async fn shutdown(&self) {
        {
            let mut child = self.child.lock().await;
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        if let Some(h) = self.reader.lock().expect("reader lock").take() {
            h.abort();
        }
        if let Some(h) = self.stderr.lock().expect("stderr lock").take() {
            h.abort();
        }
        // Drop any outstanding waiters so their `call` futures error out.
        self.inner.pending.lock().expect("pending lock").clear();
    }
}

/// Read one newline-terminated line into `buf` (without the newline), failing
/// if it would exceed `max` bytes. Returns `Ok(true)` on a line, `Ok(false)` at
/// EOF, and an `InvalidData` error once the cap is exceeded — so a hostile child
/// writing an unbounded no-newline line cannot grow the buffer without bound.
async fn read_line_capped<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<bool> {
    buf.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(!buf.is_empty()); // EOF: a final unterminated line still counts.
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max {
                return Err(too_long(max));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            return Ok(true);
        }
        if buf.len() + available.len() > max {
            return Err(too_long(max));
        }
        buf.extend_from_slice(available);
        let consumed = available.len();
        reader.consume(consumed);
    }
}

fn too_long(max: usize) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("line exceeds the {max}-byte cap"),
    )
}

/// Drain the child's stderr into the tracing log, line by line (length-capped,
/// so a hostile child cannot OOM the host through stderr either).
async fn log_stderr(stderr: tokio::process::ChildStderr, plugin_id: String) {
    let mut reader = BufReader::new(stderr);
    let mut buf = Vec::new();
    loop {
        match read_line_capped(&mut reader, &mut buf, MAX_LINE_BYTES).await {
            Ok(true) => {
                tracing::debug!(plugin = %plugin_id, "plugin stderr: {}", String::from_utf8_lossy(&buf));
            }
            Ok(false) => break,
            Err(e) => {
                tracing::warn!(plugin = %plugin_id, "stopping stderr drain: {e}");
                break;
            }
        }
    }
}

/// The background demultiplexer over the guest's stdout.
#[allow(clippy::too_many_arguments)]
async fn reader_loop(
    stdout: ChildStdout,
    inner: Arc<Inner>,
    manifest: Arc<Manifest>,
    services: Arc<dyn HostServices>,
    regs: Arc<StdMutex<PluginRegistrations>>,
    child: Arc<TokioMutex<Child>>,
    sem: Arc<Semaphore>,
) {
    let mut reader = BufReader::new(stdout);
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match read_line_capped(&mut reader, &mut buf, MAX_LINE_BYTES).await {
            Ok(true) => {}
            Ok(false) => break, // EOF: child closed stdout.
            Err(e) => {
                // A protocol violation (over-long line, or an I/O error):
                // reap the child so an abusive plugin is dropped, not merely
                // ignored, then stop demultiplexing.
                tracing::warn!(plugin = %manifest.id, "error reading plugin stdout: {e}; tearing down plugin");
                let _ = child.lock().await.start_kill();
                break;
            }
        }
        let line = String::from_utf8_lossy(&buf);
        if line.trim().is_empty() {
            continue;
        }

        let value: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(plugin = %manifest.id, "non-JSON line from plugin: {e}");
                continue;
            }
        };

        if value.get("method").is_some() {
            // A guest → host request.
            match serde_json::from_value::<Request>(value) {
                Ok(req) => {
                    handle_guest_request(req, &inner, &manifest, &services, &regs, &sem).await;
                }
                Err(e) => {
                    tracing::warn!(plugin = %manifest.id, "malformed request from plugin: {e}");
                }
            }
        } else {
            // A response to a host → guest request.
            match serde_json::from_value::<Response>(value) {
                Ok(resp) => {
                    if let Some(id) = resp.id {
                        if let Some(tx) = inner.pending.lock().expect("pending lock").remove(&id) {
                            let _ = tx.send(resp);
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(plugin = %manifest.id, "malformed response from plugin: {e}");
                }
            }
        }
    }

    // Stream ended: fail every outstanding host → guest call.
    inner.pending.lock().expect("pending lock").clear();
}

/// Authorize a guest → host request, then route it. `register_*` are serviced
/// inline (fast, and must land before the `activate` reply); `send` /
/// `call_tool` go to `HostServices` on a spawned task so the reader keeps
/// demultiplexing.
async fn handle_guest_request(
    req: Request,
    inner: &Arc<Inner>,
    manifest: &Arc<Manifest>,
    services: &Arc<dyn HostServices>,
    regs: &Arc<StdMutex<PluginRegistrations>>,
    sem: &Arc<Semaphore>,
) {
    let id = req.id;
    let call = match GuestCall::from_method(&req.method, req.params) {
        Ok(c) => c,
        Err(e) => {
            respond(
                inner,
                Response::err(id, ERR_BAD_REQUEST, format!("bad request: {e}")),
            )
            .await;
            return;
        }
    };

    if let Err(denied) = capability::authorize(manifest, &call) {
        tracing::warn!(plugin = %manifest.id, "{denied}");
        respond(
            inner,
            Response::err(id, ERR_CAPABILITY_DENIED, denied.reason),
        )
        .await;
        return;
    }

    match call {
        GuestCall::RegisterTool(p) => {
            regs.lock()
                .expect("registrations lock")
                .tools
                .push(RegisteredTool {
                    name: p.name.clone(),
                    description: p.description,
                    schema: p.schema,
                    tier: p.tier,
                });
            respond(
                inner,
                Response::ok(id, serde_json::json!({ "registered": p.name })),
            )
            .await;
        }
        GuestCall::RegisterCheck(p) => {
            regs.lock()
                .expect("registrations lock")
                .checks
                .push(RegisteredCheck {
                    name: p.name.clone(),
                    kind: p.kind,
                    description: p.description,
                });
            respond(
                inner,
                Response::ok(id, serde_json::json!({ "registered": p.name })),
            )
            .await;
        }
        GuestCall::AddFinding(p) => {
            match serde_json::from_value::<artemis_findings::Finding>(p.finding) {
                Ok(finding) => {
                    let resp = match services.add_finding(finding) {
                        Ok(()) => Response::ok(id, serde_json::json!({ "ok": true })),
                        Err(e) => Response::err(id, ERR_HOST_FAILURE, e.to_string()),
                    };
                    respond(inner, resp).await;
                }
                Err(e) => {
                    respond(
                        inner,
                        Response::err(id, ERR_BAD_REQUEST, format!("invalid finding: {e}")),
                    )
                    .await;
                }
            }
        }
        GuestCall::Send(p) => {
            let Some(permit) = acquire_inflight(sem, inner, id).await else {
                return;
            };
            let inner = inner.clone();
            let services = services.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let resp = match services.send(p.request).await {
                    Ok(v) => Response::ok(id, v),
                    Err(e) => Response::err(id, ERR_HOST_FAILURE, e.to_string()),
                };
                respond(&inner, resp).await;
            });
        }
        GuestCall::CallTool(p) => {
            let Some(permit) = acquire_inflight(sem, inner, id).await else {
                return;
            };
            let inner = inner.clone();
            let services = services.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let resp = match services.call_tool(&p.name, p.args).await {
                    Ok(v) => Response::ok(id, v),
                    Err(e) => Response::err(id, ERR_HOST_FAILURE, e.to_string()),
                };
                respond(&inner, resp).await;
            });
        }
    }
}

/// Try to reserve an in-flight slot for a spawned guest → host request. On
/// success the permit is returned (and held for the task's lifetime); when the
/// cap is already saturated the guest is told the host is busy and `None` is
/// returned, so the reader never blocks and concurrency stays bounded.
async fn acquire_inflight(
    sem: &Arc<Semaphore>,
    inner: &Arc<Inner>,
    id: Option<u64>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    match sem.clone().try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            respond(
                inner,
                Response::err(
                    id,
                    ERR_HOST_FAILURE,
                    format!(
                        "host busy: more than {MAX_INFLIGHT_GUEST_REQUESTS} concurrent plugin \
                         requests in flight"
                    ),
                ),
            )
            .await;
            None
        }
    }
}

/// Write a response back to the guest, if it expected one (had an id).
async fn respond(inner: &Arc<Inner>, resp: Response) {
    if resp.id.is_none() {
        return;
    }
    if let Err(e) = inner.write_message(&resp).await {
        tracing::warn!("failed to write response to plugin: {e}");
    }
}

#[cfg(test)]
mod shebang_tests {
    use super::parse_shebang;

    fn p(s: &str) -> Option<(String, Vec<String>)> {
        parse_shebang(s)
    }

    #[test]
    fn env_form_unwraps_to_the_program() {
        assert_eq!(p("#!/usr/bin/env node\nx"), Some(("node".into(), vec![])));
        assert_eq!(
            p("#!/usr/bin/env -S node --no-warnings\n"),
            Some(("node".into(), vec!["--no-warnings".into()]))
        );
    }

    #[test]
    fn direct_path_reduces_to_file_name() {
        assert_eq!(
            p("#!/usr/bin/python3 -u\r\n"),
            Some(("python3".into(), vec!["-u".into()]))
        );
        assert_eq!(
            p("\u{feff}#!C:\\tools\\node.exe"),
            Some(("node.exe".into(), vec![]))
        );
    }

    #[test]
    fn missing_or_empty_shebang_is_none() {
        assert_eq!(p("console.log(1)"), None);
        assert_eq!(p("#!/usr/bin/env\n"), None);
        assert_eq!(p("#!"), None);
    }
}
