//! Tier C runtime — a sandboxed WASM guest on [`wasmi`] (pure-Rust interpreter).
//!
//! ## Why `wasmi`
//! `wasmi` interprets WASM with no JIT/Cranelift, so it adds little compile
//! time or binary size and has a small native attack surface, and its import
//! surface is **deny-by-default**: a guest can call only the host functions we
//! explicitly wire into the [`Linker`]. We wire exactly one (`env.host_call`)
//! and add no WASI, so a guest has no ambient filesystem, network, clock, or
//! environment — if its module imports anything else, instantiation fails.
//!
//! ## The ABI (the JSON-RPC bridge, over linear memory)
//! The guest module must export:
//! * `memory`            — its linear memory;
//! * `alloc(i32) -> i32` — bump-allocate N bytes, return a pointer (the host
//!   writes call inputs and host-callback results here);
//! * `activate(ptr,len) -> i64` — the host hands it [`ActivateParams`] JSON;
//!   during this call the guest emits its `register_*` calls (see below);
//! * `call_tool(ptr,len) -> i64` — the host invokes a registered guest tool;
//!   `ptr,len` is a `{"name","args"}` JSON ([`CallToolParams`]).
//! * `run_check(ptr,len) -> i64` — required only if the guest registers
//!   scanner checks: the host runs one; `ptr,len` is a `{"name","kind","input"}`
//!   JSON ([`RunCheckParams`]).
//!
//! The guest exports return a packed `i64` = `(ptr << 32) | len` locating a
//! JSON **result envelope** in guest memory: `{"value": …}` or `{"error": …}`
//! (`0` means "no/empty value"). The guest imports one host function:
//! * `host_call(ptr,len) -> i64` — the guest passes a [`GuestCall`] envelope
//!   `{"method","params"}` at `ptr,len`; the host authorizes it against the
//!   manifest ([`crate::capability`]) and routes it to
//!   [`HostServices`](crate::api::HostServices) / the registration accumulator,
//!   with the **same semantics as Tiers A/B**, and returns a packed `i64` to a
//!   `{"value"|"error"}` envelope. This is the single bidirectional bridge.
//!
//! ## Isolation & bounds
//! `wasmi` is single-threaded; the interpreter lives on its own OS thread and
//! [`TierC`] talks to it over a command channel (mirroring Tier A). Host
//! callbacks block that thread on the tokio runtime via a [`Handle`]; because
//! it is a plain thread, not a runtime worker, that is safe. Bounds:
//! * **memory** — a [`StoreLimits`] cap (from the manifest, clamped host-side)
//!   so the guest cannot grow linear memory past the ceiling;
//! * **fuel** — `wasmi` fuel metering gives each guest entry a step budget, so
//!   a runaway loop traps with `out of fuel` rather than spinning forever;
//! * **wall-clock** — an independent host-side timeout wraps each
//!   `call_guest_tool` (as in Tier A), the backstop for the case a native host
//!   callback has the interpreter thread blocked; on expiry the call errors and
//!   the plugin is torn down.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{anyhow, Context as _, Result};
use async_trait::async_trait;
use serde_json::Value;
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use wasmi::{
    Caller, Config, Engine, Extern, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
};

use artemis_plugins_api::{
    ActivateParams, CallToolParams, GuestCall, Manifest, RunCheckParams, API_VERSION,
};

use crate::api::HostServices;
use crate::capability;
use crate::limits::EffectiveLimits;
use crate::registration::{GuestTransport, PluginRegistrations, RegisteredCheck, RegisteredTool};

/// Grace added to the clamped wall-clock deadline to form the independent
/// host-side call timeout — the backstop for a guest wedged inside a blocking
/// host callback, where fuel metering cannot fire (fuel only ticks while WASM
/// executes). Mirrors Tier A.
const CALL_TIMEOUT_GRACE: Duration = Duration::from_secs(2);

/// Step budget (fuel units) granted to each guest entry — `activate` and every
/// `call_tool`. A coarse CPU-step bound: enough for ordinary plugin logic, but
/// a tight infinite loop exhausts it quickly and traps (`out of fuel`). The
/// wall-clock timeout above is the real liveness backstop; this stops a runaway
/// *compute* loop from burning the whole wall deadline.
const WASM_CALL_FUEL: u64 = 50_000_000;

/// Per-guest host state carried in the `wasmi` store. The host callback
/// (`host_call`) reaches the manifest, services, and runtime [`Handle`] through
/// `Caller::data()`, and accumulates registrations into `regs`.
struct HostState {
    manifest: Arc<Manifest>,
    services: Arc<dyn HostServices>,
    handle: Handle,
    limits: StoreLimits,
    regs: PluginRegistrations,
}

enum Cmd {
    /// Call guest export `export` with the JSON `params`; `name` labels errors.
    Invoke {
        export: &'static str,
        name: String,
        params: Vec<u8>,
        reply: oneshot::Sender<Result<Value>>,
    },
    Shutdown,
}

/// A loaded Tier C plugin: a handle to its interpreter thread.
pub struct TierC {
    tx: std::sync::mpsc::Sender<Cmd>,
    thread: StdMutex<Option<std::thread::JoinHandle<()>>>,
    call_timeout: Duration,
    /// Set once the plugin has been torn down (a call timed out, or `shutdown`
    /// ran); later calls fail fast instead of queueing on a dead thread.
    dead: AtomicBool,
}

/// Load a Tier C plugin: read the `.wasm`, spin up the interpreter thread, run
/// the `activate` handshake (which registers tools/checks), and return the
/// transport plus the collected registrations.
pub async fn load(
    entry: &Path,
    manifest: Arc<Manifest>,
    services: Arc<dyn HostServices>,
) -> Result<(Arc<dyn GuestTransport>, PluginRegistrations)> {
    let wasm =
        std::fs::read(entry).with_context(|| format!("reading plugin wasm {}", entry.display()))?;

    let eff = EffectiveLimits::from_manifest(manifest.limits);
    let wall = Duration::from_millis(eff.wall_ms);
    let mem_bytes = eff.mem_bytes();
    let call_timeout = wall + CALL_TIMEOUT_GRACE;

    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<Cmd>();
    let (ready_tx, ready_rx) = oneshot::channel::<Result<PluginRegistrations>>();
    let handle = Handle::current();
    let m = manifest.clone();

    let thread = std::thread::Builder::new()
        .name(format!("plugin-wasm-{}", manifest.id))
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            wasm_thread(wasm, m, services, handle, mem_bytes, ready_tx, cmd_rx);
        })
        .context("spawning plugin WASM thread")?;

    let registrations = ready_rx
        .await
        .map_err(|_| anyhow!("plugin WASM thread exited during load"))??;

    Ok((
        Arc::new(TierC {
            tx: cmd_tx,
            thread: StdMutex::new(Some(thread)),
            call_timeout,
            dead: AtomicBool::new(false),
        }),
        registrations,
    ))
}

impl TierC {
    /// Run one guest export on the interpreter thread under the independent
    /// host-side timeout. `what` names the call in errors.
    async fn invoke(
        &self,
        export: &'static str,
        what: String,
        name: String,
        params: Vec<u8>,
    ) -> Result<Value> {
        if self.dead.load(Ordering::Relaxed) {
            return Err(anyhow!(
                "plugin {what} unavailable: the plugin was torn down after a prior timeout"
            ));
        }
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Cmd::Invoke {
                export,
                name,
                params,
                reply,
            })
            .map_err(|_| anyhow!("plugin WASM thread is gone"))?;

        // Independent backstop: if a native host callback has the interpreter
        // thread blocked, fuel can't fire and the caller must not hang. On
        // timeout, mark dead and signal shutdown so the plugin is torn down.
        match tokio::time::timeout(self.call_timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(anyhow!("plugin WASM thread dropped the reply")),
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
impl GuestTransport for TierC {
    async fn call_guest_tool(&self, name: &str, args: Value) -> Result<Value> {
        let params = serde_json::to_vec(&CallToolParams {
            name: name.to_string(),
            args,
        })
        .context("serialise CallToolParams")?;
        self.invoke(
            "call_tool",
            format!("tool `{name}`"),
            name.to_string(),
            params,
        )
        .await
    }

    async fn run_check(&self, params: RunCheckParams) -> Result<Value> {
        let name = params.name.clone();
        let bytes = serde_json::to_vec(&params).context("serialise RunCheckParams")?;
        self.invoke("run_check", format!("check `{name}`"), name, bytes)
            .await
    }

    async fn shutdown(&self) {
        self.dead.store(true, Ordering::Relaxed);
        let _ = self.tx.send(Cmd::Shutdown);
        let handle = self.thread.lock().expect("thread lock").take();
        if let Some(h) = handle {
            let _ = tokio::task::spawn_blocking(move || h.join()).await;
        }
    }
}

/// The interpreter thread body: owns the `wasmi` engine/store/instance for its
/// whole life, serving host → guest tool calls over `cmd_rx`.
fn wasm_thread(
    wasm: Vec<u8>,
    manifest: Arc<Manifest>,
    services: Arc<dyn HostServices>,
    handle: Handle,
    mem_bytes: usize,
    ready_tx: oneshot::Sender<Result<PluginRegistrations>>,
    cmd_rx: std::sync::mpsc::Receiver<Cmd>,
) {
    // `fuel_added` tracks the total fuel ever added so we can top each guest
    // entry back up to a fresh per-call budget (wasmi 0.31 has no `set_fuel`).
    let mut fuel_added: u64 = 0;

    let mut ctx = match WasmCtx::new(&wasm, manifest.clone(), services, handle, mem_bytes) {
        Ok(c) => c,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };

    // activate handshake: the guest emits its register_* calls during this.
    let activate_params = serde_json::to_vec(&ActivateParams {
        plugin_id: manifest.id.clone(),
        api_version: API_VERSION.to_string(),
    })
    .expect("serialise ActivateParams");

    let activate_result = (|| -> Result<()> {
        ctx.refuel(&mut fuel_added)?;
        ctx.call_guest("activate", &activate_params)?;
        Ok(())
    })();

    if let Err(e) = activate_result {
        let _ = ready_tx.send(Err(e.context("plugin WASM activate failed")));
        return;
    }

    let regs = std::mem::take(&mut ctx.store.data_mut().regs);
    if ready_tx.send(Ok(regs)).is_err() {
        return; // loader gave up
    }

    // Serve host → guest tool calls until shutdown.
    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            Cmd::Shutdown => break,
            Cmd::Invoke {
                export,
                name,
                params,
                reply,
            } => {
                let out = (|| -> Result<Value> {
                    ctx.refuel(&mut fuel_added)?;
                    let raw = ctx.call_guest(export, &params)?;
                    decode_envelope(&name, &raw)
                })();
                let _ = reply.send(out);
            }
        }
    }
}

/// Decode a guest result envelope (`{"value":…}` / `{"error":…}`) into the
/// tool's JSON result, turning an `{"error":…}` into an `Err`. An empty (`0`)
/// return decodes to `null`.
fn decode_envelope(name: &str, raw: &[u8]) -> Result<Value> {
    if raw.is_empty() {
        return Ok(Value::Null);
    }
    let v: Value = serde_json::from_slice(raw)
        .map_err(|e| anyhow!("plugin tool `{name}` returned non-JSON: {e}"))?;
    if let Some(err) = v.get("error") {
        let msg = err
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| err.to_string());
        return Err(anyhow!("{msg}"));
    }
    Ok(v.get("value").cloned().unwrap_or(Value::Null))
}

/// The owned `wasmi` state plus the two guest entry points the host drives.
struct WasmCtx {
    store: Store<HostState>,
    memory: Memory,
    alloc: wasmi::TypedFunc<i32, i32>,
    instance: wasmi::Instance,
}

impl WasmCtx {
    fn new(
        wasm: &[u8],
        manifest: Arc<Manifest>,
        services: Arc<dyn HostServices>,
        handle: Handle,
        mem_bytes: usize,
    ) -> Result<Self> {
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm).context("parsing/validating plugin wasm module")?;

        let limits = StoreLimitsBuilder::new()
            .memory_size(mem_bytes)
            // A plugin is a single instance with a single linear memory; cap
            // both so a module cannot multiply them.
            .memories(1)
            .instances(1)
            .build();
        let state = HostState {
            manifest,
            services,
            handle,
            limits,
            regs: PluginRegistrations::default(),
        };
        let mut store = Store::new(&engine, state);
        store.limiter(|s| &mut s.limits);

        // Deny-by-default import surface: wire ONLY `env.host_call`. If the
        // guest imports anything else (e.g. a WASI function), instantiation
        // below fails with an unresolved-import error.
        let mut linker = <Linker<HostState>>::new(&engine);
        linker
            .func_wrap("env", "host_call", host_call)
            .context("defining env.host_call")?;

        let instance = linker
            .instantiate(&mut store, &module)
            .context(
                "instantiating plugin wasm (an unresolved import means the guest asked for a \
                 capability the sandbox does not grant — only env.host_call is provided)",
            )?
            .ensure_no_start(&mut store)
            .context("plugin wasm must not declare a start function")?;

        let memory = instance
            .get_export(&store, "memory")
            .and_then(Extern::into_memory)
            .ok_or_else(|| anyhow!("plugin wasm does not export `memory`"))?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "alloc")
            .context("plugin wasm must export `alloc(i32) -> i32`")?;

        Ok(WasmCtx {
            store,
            memory,
            alloc,
            instance,
        })
    }

    /// Top the store's fuel back up to a fresh [`WASM_CALL_FUEL`] budget.
    fn refuel(&mut self, fuel_added: &mut u64) -> Result<()> {
        let consumed = self.store.fuel_consumed().unwrap_or(0);
        let remaining = fuel_added.saturating_sub(consumed);
        if remaining < WASM_CALL_FUEL {
            let delta = WASM_CALL_FUEL - remaining;
            self.store
                .add_fuel(delta)
                .map_err(|e| anyhow!("adding fuel: {e}"))?;
            *fuel_added += delta;
        }
        Ok(())
    }

    /// Write `input` into fresh guest memory, call the named guest export with
    /// `(ptr, len)`, and read back the packed-`i64` result bytes.
    fn call_guest(&mut self, export: &str, input: &[u8]) -> Result<Vec<u8>> {
        let (ptr, len) = self.write_input(input)?;
        let func = self
            .instance
            .get_typed_func::<(i32, i32), i64>(&self.store, export)
            .with_context(|| format!("plugin wasm must export `{export}(i32,i32) -> i64`"))?;
        let packed = func
            .call(&mut self.store, (ptr, len))
            .map_err(|e| anyhow!("guest `{export}` trapped: {e}"))?;
        self.read_packed(packed)
    }

    /// Allocate `input.len()` bytes in the guest and copy `input` in.
    fn write_input(&mut self, input: &[u8]) -> Result<(i32, i32)> {
        let len = i32::try_from(input.len()).map_err(|_| anyhow!("guest input too large"))?;
        let ptr = self
            .alloc
            .call(&mut self.store, len)
            .map_err(|e| anyhow!("guest alloc trapped: {e}"))?;
        self.memory
            .write(&mut self.store, ptr as usize, input)
            .map_err(|e| anyhow!("writing guest input: {e}"))?;
        Ok((ptr, len))
    }

    /// Read the bytes a packed `(ptr<<32)|len` points at in guest memory.
    fn read_packed(&self, packed: i64) -> Result<Vec<u8>> {
        let (ptr, len) = unpack(packed);
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; len];
        self.memory
            .read(&self.store, ptr, &mut buf)
            .map_err(|e| anyhow!("reading guest result: {e}"))?;
        Ok(buf)
    }
}

/// The single host import. The guest passes a [`GuestCall`] envelope
/// (`{"method","params"}`) at `ptr,len`; this authorizes it against the
/// manifest and routes it exactly as Tiers A/B do, then writes a
/// `{"value"|"error"}` envelope back into guest memory and returns its packed
/// `(ptr<<32)|len`. On an internal failure it returns `0` (empty).
fn host_call(mut caller: Caller<'_, HostState>, ptr: i32, len: i32) -> i64 {
    // Copy the memory/alloc handles out so the `caller` borrow is free for the
    // routing below (both are cheap index handles).
    let memory = match caller.get_export("memory").and_then(Extern::into_memory) {
        Some(m) => m,
        None => return 0,
    };

    // Read the request bytes.
    let mut req = vec![0u8; len.max(0) as usize];
    if memory.read(&caller, ptr as usize, &mut req).is_err() {
        return 0;
    }

    let response = route_guest_call(&mut caller, &req);
    let bytes = response.to_string().into_bytes();

    // Write the response back via the guest's own allocator.
    write_response(&mut caller, memory, &bytes).unwrap_or(0)
}

/// Authorize + route one guest → host call, producing a `{"value"|"error"}`
/// JSON envelope. Mirrors the Tier A/B routing and capability gate.
fn route_guest_call(caller: &mut Caller<'_, HostState>, req: &[u8]) -> Value {
    let value: Value = match serde_json::from_slice(req) {
        Ok(v) => v,
        Err(e) => return err_env(format!("invalid request JSON: {e}")),
    };
    let method = match value.get("method").and_then(|m| m.as_str()) {
        Some(m) => m.to_string(),
        None => return err_env("request missing `method`"),
    };
    let params = value.get("params").cloned().unwrap_or(Value::Null);
    let call = match GuestCall::from_method(&method, params) {
        Ok(c) => c,
        Err(e) => return err_env(format!("bad request: {e}")),
    };

    // Capability gate — identical to Tiers A/B.
    if let Err(denied) = capability::authorize(&caller.data().manifest, &call) {
        return err_env(denied.reason);
    }

    match call {
        GuestCall::RegisterTool(p) => {
            caller.data_mut().regs.tools.push(RegisteredTool {
                name: p.name.clone(),
                description: p.description,
                schema: p.schema,
                tier: p.tier,
            });
            ok_env(serde_json::json!({ "registered": p.name }))
        }
        GuestCall::RegisterCheck(p) => {
            caller.data_mut().regs.checks.push(RegisteredCheck {
                name: p.name.clone(),
                kind: p.kind,
                description: p.description,
            });
            ok_env(serde_json::json!({ "registered": p.name }))
        }
        GuestCall::AddFinding(p) => {
            match serde_json::from_value::<artemis_findings::Finding>(p.finding) {
                Ok(finding) => match caller.data().services.add_finding(finding) {
                    Ok(()) => ok_env(serde_json::json!({ "ok": true })),
                    Err(e) => err_env(e.to_string()),
                },
                Err(e) => err_env(format!("invalid finding: {e}")),
            }
        }
        GuestCall::Send(p) => {
            let services = caller.data().services.clone();
            let handle = caller.data().handle.clone();
            match handle.block_on(services.send(p.request)) {
                Ok(v) => ok_env(v),
                Err(e) => err_env(e.to_string()),
            }
        }
        GuestCall::CallTool(p) => {
            let services = caller.data().services.clone();
            let handle = caller.data().handle.clone();
            match handle.block_on(services.call_tool(&p.name, p.args)) {
                Ok(v) => ok_env(v),
                Err(e) => err_env(e.to_string()),
            }
        }
    }
}

/// Allocate `bytes.len()` in the guest (reentrantly, via its `alloc` export)
/// and copy the response in; return its packed `(ptr<<32)|len`.
fn write_response(caller: &mut Caller<'_, HostState>, memory: Memory, bytes: &[u8]) -> Option<i64> {
    let alloc = caller.get_export("alloc").and_then(Extern::into_func)?;
    let alloc = alloc.typed::<i32, i32>(&*caller).ok()?;
    let len = i32::try_from(bytes.len()).ok()?;
    let ptr = alloc.call(&mut *caller, len).ok()?;
    memory.write(&mut *caller, ptr as usize, bytes).ok()?;
    Some(pack(ptr, len))
}

fn ok_env(value: Value) -> Value {
    serde_json::json!({ "value": value })
}

fn err_env(msg: impl Into<String>) -> Value {
    serde_json::json!({ "error": msg.into() })
}

fn pack(ptr: i32, len: i32) -> i64 {
    (((ptr as u32 as u64) << 32) | (len as u32 as u64)) as i64
}

fn unpack(packed: i64) -> (usize, usize) {
    let p = packed as u64;
    ((p >> 32) as usize, (p & 0xffff_ffff) as usize)
}
