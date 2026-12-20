//! Tier A — in-process JavaScript via [`rquickjs`] (QuickJS).
//!
//! For small, hot-path plugin logic that doesn't warrant a subprocess: passive
//! checks, request/response transforms, synchronous tool handlers. The guest
//! presents the **same capability model** as Tier B — it registers tools/checks
//! and may call back to the host (`send`, `callTool`, `addFinding`), each
//! re-checked against the manifest.
//!
//! ## Isolation & bounds
//! QuickJS is single-threaded and `!Send`, so the interpreter lives on its own
//! dedicated OS thread; [`TierA`] talks to it over a command channel. Host
//! callbacks block that thread on the tokio runtime (via a [`Handle`]); because
//! it is a plain thread, not a runtime worker, that is safe. Bounds: a QuickJS
//! memory limit and a wall-clock deadline, both taken from the manifest but
//! **clamped host-side** to a hard maximum (see [`crate::limits`]) because the
//! manifest is attacker-controlled; a native stack cap; the wall-clock deadline
//! is enforced by the interrupt handler — a handler that overruns is
//! interrupted and the call fails. Because the interrupt handler cannot fire
//! while the thread is blocked in a native host callback, `call_guest_tool`
//! additionally wraps each call in an **independent** host-side timeout: on
//! expiry the call returns an error and the plugin is torn down, so a wedged
//! interpreter can never make a caller await forever.
//!
//! The guest environment has **no** `require`, filesystem, or network globals;
//! the only host bridge is the injected `artemis` object.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context as _, Result};
use async_trait::async_trait;
use rquickjs::{Context, Function, Object, Runtime};
use serde_json::Value;
use tokio::runtime::Handle;
use tokio::sync::oneshot;

use artemis_plugins_api::{CheckKind, GuestCall, Manifest, RunCheckParams, ToolTier};

use crate::api::HostServices;
use crate::capability;
use crate::limits::EffectiveLimits;
use crate::registration::{GuestTransport, PluginRegistrations, RegisteredCheck, RegisteredTool};

const STACK_BYTES: usize = 512 * 1024;

/// Grace added to the clamped wall-clock deadline to form the **independent**
/// host-side call timeout. The in-interpreter interrupt handler normally fires
/// first (at `wall`); this outer timeout is the backstop for the case the
/// interrupt cannot reach — e.g. the interpreter thread blocked inside a native
/// host callback — so a caller (a scan step, an agent turn) can never await a
/// wedged plugin forever.
const CALL_TIMEOUT_GRACE: Duration = Duration::from_secs(2);

/// JS prelude installed before the plugin source: sets up the registration
/// tables and the `artemis` facade over the native bridges (`__artemis_*`),
/// which take/return JSON strings so no exceptions cross the Rust/JS boundary.
const PRELUDE: &str = r#"
globalThis.__artemisTools = {};
globalThis.__artemisChecks = {};
globalThis.artemis = {
  registerTool(spec) {
    if (!spec || typeof spec.name !== 'string' || typeof spec.handler !== 'function')
      throw new Error('registerTool requires {name, handler}');
    globalThis.__artemisTools[spec.name] = spec;
  },
  registerCheck(spec) {
    if (!spec || typeof spec.name !== 'string')
      throw new Error('registerCheck requires {name, kind}');
    globalThis.__artemisChecks[spec.name] = spec;
  },
  send(req) {
    const r = JSON.parse(globalThis.__artemis_send(JSON.stringify(req)));
    if (r.error) throw new Error('artemis.send: ' + r.error);
    return r.value;
  },
  callTool(name, args) {
    const r = JSON.parse(globalThis.__artemis_call_tool(JSON.stringify({ name: name, args: args === undefined ? null : args })));
    if (r.error) throw new Error('artemis.callTool: ' + r.error);
    return r.value;
  },
  addFinding(finding) {
    const r = JSON.parse(globalThis.__artemis_add_finding(JSON.stringify(finding)));
    if (r.error) throw new Error('artemis.addFinding: ' + r.error);
    return r.value;
  },
};
"#;

enum Cmd {
    CallTool {
        name: String,
        args: Value,
        reply: oneshot::Sender<Result<Value>>,
    },
    RunCheck {
        name: String,
        input: Value,
        reply: oneshot::Sender<Result<Value>>,
    },
    Shutdown,
}

/// A loaded Tier A plugin: a handle to its interpreter thread.
pub struct TierA {
    tx: std::sync::mpsc::Sender<Cmd>,
    thread: StdMutex<Option<std::thread::JoinHandle<()>>>,
    /// Independent host-side deadline for a single `call_guest_tool`.
    call_timeout: Duration,
    /// Set once the plugin has been torn down (a call timed out, or `shutdown`
    /// ran). Every later call fails fast instead of queueing work on a dead or
    /// wedged interpreter thread.
    dead: AtomicBool,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Load a Tier A plugin: read the JS, spin up the interpreter thread, run the
/// prelude + source (which registers tools/checks), and return the transport +
/// collected registrations.
pub async fn load(
    entry: &Path,
    manifest: Arc<Manifest>,
    services: Arc<dyn HostServices>,
) -> Result<(Arc<dyn GuestTransport>, PluginRegistrations)> {
    let source = std::fs::read_to_string(entry)
        .with_context(|| format!("reading plugin JS {}", entry.display()))?;

    // Clamp the manifest's attacker-controlled limits to the host maxima.
    let eff = EffectiveLimits::from_manifest(manifest.limits);
    let wall = Duration::from_millis(eff.wall_ms);
    let mem_bytes = eff.mem_bytes();
    let call_timeout = wall + CALL_TIMEOUT_GRACE;

    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<Cmd>();
    let (ready_tx, ready_rx) = oneshot::channel::<Result<PluginRegistrations>>();
    let handle = Handle::current();
    let m = manifest.clone();

    let thread = std::thread::Builder::new()
        .name(format!("plugin-js-{}", manifest.id))
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            js_thread(
                source, m, services, handle, wall, mem_bytes, ready_tx, cmd_rx,
            );
        })
        .context("spawning plugin JS thread")?;

    let registrations = ready_rx
        .await
        .map_err(|_| anyhow!("plugin JS thread exited during load"))??;

    Ok((
        Arc::new(TierA {
            tx: cmd_tx,
            thread: StdMutex::new(Some(thread)),
            call_timeout,
            dead: AtomicBool::new(false),
        }),
        registrations,
    ))
}

impl TierA {
    /// Queue one command on the interpreter thread and await its reply under
    /// the independent host-side timeout. `what` names the call in errors.
    async fn dispatch(
        &self,
        what: &str,
        make: impl FnOnce(oneshot::Sender<Result<Value>>) -> Cmd,
    ) -> Result<Value> {
        if self.dead.load(Ordering::Relaxed) {
            return Err(anyhow!(
                "plugin {what} unavailable: the plugin was torn down after a prior timeout"
            ));
        }
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(make(reply))
            .map_err(|_| anyhow!("plugin JS thread is gone"))?;

        // Independent backstop: even if the in-interpreter watchdog can't fire
        // (a native host callback has the thread blocked), the caller must not
        // hang. On timeout, mark the plugin dead and signal shutdown so it is
        // torn down rather than left to wedge future calls.
        match tokio::time::timeout(self.call_timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(anyhow!("plugin JS thread dropped the reply")),
            Err(_) => {
                self.dead.store(true, Ordering::Relaxed);
                let _ = self.tx.send(Cmd::Shutdown);
                Err(anyhow!(
                    "plugin {what} timed out after {:?}; the plugin was torn down",
                    self.call_timeout
                ))
            }
        }
    }
}

#[async_trait]
impl GuestTransport for TierA {
    async fn call_guest_tool(&self, name: &str, args: Value) -> Result<Value> {
        let name = name.to_string();
        self.dispatch(&format!("tool `{name}`"), |reply| Cmd::CallTool {
            name,
            args,
            reply,
        })
        .await
    }

    async fn run_check(&self, params: RunCheckParams) -> Result<Value> {
        let RunCheckParams { name, input, .. } = params;
        self.dispatch(&format!("check `{name}`"), |reply| Cmd::RunCheck {
            name,
            input,
            reply,
        })
        .await
    }

    async fn shutdown(&self) {
        self.dead.store(true, Ordering::Relaxed);
        let _ = self.tx.send(Cmd::Shutdown);
        // Take the handle out and drop the guard before awaiting (the guard is
        // not Send).
        let handle = self.thread.lock().expect("thread lock").take();
        if let Some(h) = handle {
            // Join on a blocking thread so we don't stall the async runtime.
            let _ = tokio::task::spawn_blocking(move || h.join()).await;
        }
    }
}

/// The interpreter thread body. Owns the QuickJS runtime for its whole life.
#[allow(clippy::too_many_arguments)]
fn js_thread(
    source: String,
    manifest: Arc<Manifest>,
    services: Arc<dyn HostServices>,
    handle: Handle,
    wall: Duration,
    mem_bytes: usize,
    ready_tx: oneshot::Sender<Result<PluginRegistrations>>,
    cmd_rx: std::sync::mpsc::Receiver<Cmd>,
) {
    let rt = match Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            let _ = ready_tx.send(Err(anyhow!("quickjs runtime init: {e}")));
            return;
        }
    };
    rt.set_memory_limit(mem_bytes);
    rt.set_max_stack_size(STACK_BYTES);

    // Deadline guarding each eval/call. i64::MAX means "not running".
    let deadline = Arc::new(AtomicI64::new(i64::MAX));
    {
        let d = deadline.clone();
        rt.set_interrupt_handler(Some(Box::new(move || now_ms() > d.load(Ordering::Relaxed))));
    }

    let ctx = match Context::full(&rt) {
        Ok(c) => c,
        Err(e) => {
            let _ = ready_tx.send(Err(anyhow!("quickjs context init: {e}")));
            return;
        }
    };

    // Install the native bridges + prelude, then run the plugin source.
    let wall_ms = wall.as_millis() as i64;
    deadline.store(now_ms() + wall_ms, Ordering::Relaxed);
    let load_result: Result<PluginRegistrations> = ctx.with(|ctx| {
        install_bridges(&ctx, &manifest, &services, &handle)
            .map_err(|e| anyhow!("installing host bridges: {e}"))?;
        ctx.eval::<(), _>(PRELUDE.as_bytes())
            .map_err(|e| js_error(&ctx, "prelude", e))?;
        ctx.eval::<(), _>(source.as_bytes())
            .map_err(|e| js_error(&ctx, "plugin source", e))?;
        // Optional activate() hook for parity with Tier B.
        if let Ok(activate) = ctx.globals().get::<_, Function>("activate") {
            activate
                .call::<_, ()>(())
                .map_err(|e| js_error(&ctx, "activate()", e))?;
        }
        collect_registrations(&ctx)
    });
    deadline.store(i64::MAX, Ordering::Relaxed);

    match load_result {
        Ok(regs) => {
            if ready_tx.send(Ok(regs)).is_err() {
                return; // loader gave up
            }
        }
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    }

    // Serve host → guest tool calls until shutdown.
    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            Cmd::Shutdown => break,
            Cmd::CallTool { name, args, reply } => {
                deadline.store(now_ms() + wall_ms, Ordering::Relaxed);
                let out = ctx.with(|ctx| call_js_handler(&ctx, Table::Tools, &name, &args));
                deadline.store(i64::MAX, Ordering::Relaxed);
                let _ = reply.send(out);
            }
            Cmd::RunCheck { name, input, reply } => {
                deadline.store(now_ms() + wall_ms, Ordering::Relaxed);
                let out = ctx.with(|ctx| call_js_handler(&ctx, Table::Checks, &name, &input));
                deadline.store(i64::MAX, Ordering::Relaxed);
                let _ = reply.send(out);
            }
        }
    }
}

/// Install the `__artemis_send` / `_call_tool` / `_add_finding` native globals.
/// Each takes a JSON string and returns a JSON string `{"value":…}` or
/// `{"error":"…"}` — the JS `artemis` facade turns the latter into a throw.
fn install_bridges<'js>(
    ctx: &rquickjs::Ctx<'js>,
    manifest: &Arc<Manifest>,
    services: &Arc<dyn HostServices>,
    handle: &Handle,
) -> rquickjs::Result<()> {
    let globals = ctx.globals();

    // send
    {
        let manifest = manifest.clone();
        let services = services.clone();
        let handle = handle.clone();
        let f = Function::new(ctx.clone(), move |req_json: String| -> String {
            bridge_result(|| {
                let request: Value = serde_json::from_str(&req_json)
                    .map_err(|e| format!("invalid request JSON: {e}"))?;
                authorize(
                    &manifest,
                    &GuestCall::Send(artemis_plugins_api::SendParams {
                        request: request.clone(),
                    }),
                )?;
                handle
                    .block_on(services.send(request))
                    .map_err(|e| e.to_string())
            })
        })?;
        globals.set("__artemis_send", f)?;
    }

    // callTool
    {
        let manifest = manifest.clone();
        let services = services.clone();
        let handle = handle.clone();
        let f = Function::new(ctx.clone(), move |payload_json: String| -> String {
            bridge_result(|| {
                let payload: Value = serde_json::from_str(&payload_json)
                    .map_err(|e| format!("invalid payload JSON: {e}"))?;
                let name = payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "callTool requires a string name".to_string())?
                    .to_string();
                let args = payload.get("args").cloned().unwrap_or(Value::Null);
                authorize(
                    &manifest,
                    &GuestCall::CallTool(artemis_plugins_api::CallToolParams {
                        name: name.clone(),
                        args: args.clone(),
                    }),
                )?;
                handle
                    .block_on(services.call_tool(&name, args))
                    .map_err(|e| e.to_string())
            })
        })?;
        globals.set("__artemis_call_tool", f)?;
    }

    // addFinding
    {
        let manifest = manifest.clone();
        let services = services.clone();
        let f = Function::new(ctx.clone(), move |finding_json: String| -> String {
            bridge_result(|| {
                let finding_val: Value = serde_json::from_str(&finding_json)
                    .map_err(|e| format!("invalid finding JSON: {e}"))?;
                authorize(
                    &manifest,
                    &GuestCall::AddFinding(artemis_plugins_api::AddFindingParams {
                        finding: finding_val.clone(),
                    }),
                )?;
                let finding: artemis_findings::Finding = serde_json::from_value(finding_val)
                    .map_err(|e| format!("invalid finding: {e}"))?;
                services.add_finding(finding).map_err(|e| e.to_string())?;
                Ok(Value::Bool(true))
            })
        })?;
        globals.set("__artemis_add_finding", f)?;
    }

    Ok(())
}

/// Run a host-bridge body and encode its outcome as the `{value}`/`{error}`
/// JSON string the JS facade expects.
fn bridge_result(f: impl FnOnce() -> std::result::Result<Value, String>) -> String {
    let v = match f() {
        Ok(v) => serde_json::json!({ "value": v }),
        Err(e) => serde_json::json!({ "error": e }),
    };
    v.to_string()
}

fn authorize(manifest: &Arc<Manifest>, call: &GuestCall) -> std::result::Result<(), String> {
    capability::authorize(manifest, call).map_err(|d| d.reason)
}

/// Read the `__artemisTools` / `__artemisChecks` tables the guest populated.
fn collect_registrations(ctx: &rquickjs::Ctx<'_>) -> Result<PluginRegistrations> {
    let mut regs = PluginRegistrations::default();

    let tools: Object = ctx
        .globals()
        .get("__artemisTools")
        .map_err(|e| anyhow!("reading __artemisTools: {e}"))?;
    for key in tools.keys::<String>().flatten() {
        let spec: Object = tools.get(&key).map_err(|e| anyhow!("tool {key}: {e}"))?;
        let description: String = spec.get("description").unwrap_or_default();
        let tier = tier_from_str(spec.get::<_, String>("tier").ok().as_deref());
        let schema = spec
            .get::<_, rquickjs::Value>("schema")
            .ok()
            .and_then(|v| ctx.json_stringify(v).ok().flatten())
            .and_then(|s| s.to_string().ok())
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or_else(|| serde_json::json!({ "type": "object" }));
        regs.tools.push(RegisteredTool {
            name: key,
            description,
            schema,
            tier,
        });
    }

    let checks: Object = ctx
        .globals()
        .get("__artemisChecks")
        .map_err(|e| anyhow!("reading __artemisChecks: {e}"))?;
    for key in checks.keys::<String>().flatten() {
        let spec: Object = checks.get(&key).map_err(|e| anyhow!("check {key}: {e}"))?;
        let description: String = spec.get("description").unwrap_or_default();
        let kind = match spec.get::<_, String>("kind").ok().as_deref() {
            Some("active") => CheckKind::Active,
            _ => CheckKind::Passive,
        };
        regs.checks.push(RegisteredCheck {
            name: key,
            kind,
            description,
        });
    }

    Ok(regs)
}

fn tier_from_str(s: Option<&str>) -> ToolTier {
    match s {
        Some("high") => ToolTier::High,
        Some("medium") => ToolTier::Medium,
        _ => ToolTier::Low,
    }
}

/// Which guest registration table a handler lives in.
#[derive(Clone, Copy)]
enum Table {
    Tools,
    Checks,
}

impl Table {
    fn global(self) -> &'static str {
        match self {
            Table::Tools => "__artemisTools",
            Table::Checks => "__artemisChecks",
        }
    }
    fn noun(self) -> &'static str {
        match self {
            Table::Tools => "tool",
            Table::Checks => "check",
        }
    }
}

/// Invoke a registered JS tool or check handler with `args`, returning its
/// JSON result (`null` for a handler that returns nothing).
fn call_js_handler(
    ctx: &rquickjs::Ctx<'_>,
    table: Table,
    name: &str,
    args: &Value,
) -> Result<Value> {
    let noun = table.noun();
    let registered: Object = ctx
        .globals()
        .get(table.global())
        .map_err(|e| anyhow!("reading {}: {e}", table.global()))?;
    let spec: Object = registered
        .get(name)
        .map_err(|_| anyhow!("no such plugin {noun} `{name}`"))?;
    let handler: Function = spec
        .get("handler")
        .map_err(|_| anyhow!("plugin {noun} `{name}` has no handler"))?;

    let args_js = ctx
        .json_parse(args.to_string())
        .map_err(|e| js_error(ctx, "args", e))?;
    let result: rquickjs::Value = handler
        .call((args_js,))
        .map_err(|e| js_error(ctx, &format!("{noun} `{name}`"), e))?;
    let out = match ctx
        .json_stringify(result)
        .map_err(|e| js_error(ctx, "result", e))?
    {
        Some(s) => s.to_string().map_err(|e| js_error(ctx, "result", e))?,
        None => "null".to_string(),
    };
    serde_json::from_str(&out).map_err(|e| anyhow!("{noun} `{name}` returned non-JSON: {e}"))
}

/// Turn an rquickjs error into an anyhow error, pulling the JS exception
/// message out of the context when there is one.
fn js_error(ctx: &rquickjs::Ctx<'_>, what: &str, e: rquickjs::Error) -> anyhow::Error {
    if e.is_exception() {
        let msg = ctx
            .catch()
            .as_exception()
            .and_then(|ex| ex.message())
            .unwrap_or_else(|| "uncaught exception".to_string());
        anyhow!("{what}: {msg}")
    } else {
        anyhow!("{what}: {e}")
    }
}
