import { useEffect, useState } from "react";
import clsx from "clsx";
import { pluginsApi, type InstalledPlugin, type PluginInfo } from "../api/plugins";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { Markdown } from "../components/Markdown";
import { errorText } from "../lib/errorText";

export function ExtensionsView() {
  const [plugins, setPlugins] = useState<PluginInfo[]>([]);
  const [installed, setInstalled] = useState<InstalledPlugin[]>([]);
  const [pluginDir, setPluginDir] = useState("");
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [refreshBump, setRefreshBump] = useState(0);

  const [path, setPath] = useState("");
  const [confirmPath, setConfirmPath] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Subprocess plugin opt-in.
  const [subprocessAllowed, setSubprocessAllowed] = useState(false);
  const [confirmEnableSubprocess, setConfirmEnableSubprocess] = useState(false);
  const [togglingSubprocess, setTogglingSubprocess] = useState(false);

  useEffect(() => {
    if (!pluginsApi.inTauri) return;
    let cancelled = false;
    setLoading(true);
    setErr(null);
    Promise.all([
      pluginsApi.list(),
      pluginsApi.subprocessAllowed(),
      pluginsApi.installed(),
      pluginsApi.dir(),
    ])
      .then(([list, allowed, inst, dir]) => {
        if (cancelled) return;
        setPlugins(list);
        setSubprocessAllowed(allowed);
        setInstalled(inst ?? []);
        setPluginDir(dir ?? "");
      })
      .catch((e: unknown) => {
        if (!cancelled) setErr(errorText(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [refreshBump]);

  async function enableSubprocess() {
    setConfirmEnableSubprocess(false);
    setTogglingSubprocess(true);
    setErr(null);
    try {
      const ack = await pluginsApi.subprocessAck();
      await pluginsApi.setSubprocessAllowed(true, ack);
      setSubprocessAllowed(true);
    } catch (e: unknown) {
      setErr(errorText(e));
    } finally {
      setTogglingSubprocess(false);
    }
  }

  async function disableSubprocess() {
    setTogglingSubprocess(true);
    setErr(null);
    try {
      await pluginsApi.setSubprocessAllowed(false);
      setSubprocessAllowed(false);
    } catch (e: unknown) {
      setErr(errorText(e));
    } finally {
      setTogglingSubprocess(false);
    }
  }

  async function doLoad(p: string) {
    setConfirmPath(null);
    setBusy(true);
    setErr(null);
    try {
      await pluginsApi.load(p);
      setPath("");
      setRefreshBump((n) => n + 1);
    } catch (e: unknown) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function copyDir() {
    try {
      await navigator.clipboard.writeText(pluginDir);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch (e: unknown) {
      setErr(errorText(e));
    }
  }

  async function unload(plugin: PluginInfo) {
    if (busyId) return;
    const snapshot = plugins;
    setBusyId(plugin.id);
    setErr(null);
    setPlugins((list) => list.filter((p) => p.id !== plugin.id));
    try {
      const ok = await pluginsApi.unload(plugin.id);
      if (!ok) throw new Error(`Could not unload ${plugin.name}: it is no longer loaded.`);
      setRefreshBump((n) => n + 1);
    } catch (e: unknown) {
      setPlugins(snapshot);
      setErr(errorText(e));
    } finally {
      setBusyId(null);
    }
  }

  const trimmed = path.trim();
  const available = installed.filter((p) => !p.loaded);
  const confirmTarget = installed.find((p) => p.folder === confirmPath) ?? null;

  return (
    <div className="h-full flex flex-col">
      {/* Toolbar: title + load-plugin input + refresh + count. */}
      <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="text-fg-0 font-semibold">Extensions</span>
        <input
          value={path}
          onChange={(e) => setPath(e.target.value)}
          onKeyDown={(e) => {
            if (e.key !== "Enter" || !trimmed || busy) return;
            // The dialog takes focus at once; the same key press must not reach its Cancel button.
            e.preventDefault();
            setConfirmPath(trimmed);
          }}
          placeholder="plugin folder name (inside the plugin folder) or its manifest.toml"
          aria-label="Plugin to load"
          className="bg-bg-2 px-2 h-7 rounded text-xs flex-1 min-w-[200px] font-mono"
        />
        <button
          onClick={() => trimmed && setConfirmPath(trimmed)}
          disabled={!trimmed || busy}
          className="px-3 h-7 rounded bg-accent/20 text-accent disabled:opacity-50"
          title="Load a plugin from a local path"
        >
          {busy ? "Loading…" : "Load plugin"}
        </button>
        <button
          onClick={() => setRefreshBump((n) => n + 1)}
          className="px-2 h-7 text-fg-1 hover:text-fg-0"
          title="Reload installed plugins"
        >
          Refresh
        </button>
        <span className="text-fg-2">
          {loading
            ? "loading…"
            : `${plugins.length} plugin${plugins.length === 1 ? "" : "s"}`}
        </span>
      </div>

      {err && (
        <div
          role="alert"
          className="px-3 py-1.5 text-xs text-err border-b border-err/40 bg-err/10 whitespace-pre-wrap break-words"
        >
          {err}
        </div>
      )}

      {/* Where plugins live: loads are confined to this folder. */}
      <div className="flex items-center gap-2 px-3 h-8 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="text-2xs uppercase tracking-wide text-fg-2 shrink-0">Plugin folder</span>
        <span className="font-mono text-fg-1 truncate" title={pluginDir} data-testid="plugin-dir">
          {pluginDir || "—"}
        </span>
        {pluginDir && (
          <button
            onClick={copyDir}
            className="px-2 h-6 rounded bg-bg-2 text-fg-1 hover:text-fg-0 shrink-0"
            title="Copy the plugin folder path"
          >
            {copied ? "Copied" : "Copy path"}
          </button>
        )}
        <span className="text-fg-2 truncate">
          Copy a plugin folder here (e.g. an exported plugin folder), then refresh.
        </span>
      </div>

      {/* Subprocess plugins run unsandboxed native code. */}
      <div
        className={clsx(
          "flex items-start gap-3 px-3 py-2 border-b border-bg-3 text-xs",
          subprocessAllowed ? "bg-err/10" : "bg-bg-1",
        )}
      >
        <span
          className={clsx(
            "px-1.5 h-5 inline-flex items-center rounded text-2xs uppercase tracking-wide shrink-0 mt-0.5",
            subprocessAllowed ? "bg-err/20 text-err" : "bg-bg-2 text-fg-2",
          )}
        >
          subprocess plugins {subprocessAllowed ? "enabled" : "disabled"}
        </span>
        <p className="text-fg-2 flex-1 min-w-0">
          Subprocess plugins are not sandboxed. Each one{" "}
          <span className="text-err font-semibold">runs with full access to your account</span>,
          like any program you start yourself. Only enable them if you trust their authors.
          Sandboxed plugins load either way.
        </p>
        {subprocessAllowed ? (
          <button
            onClick={disableSubprocess}
            disabled={togglingSubprocess}
            className="px-3 h-7 rounded bg-bg-2 text-fg-1 hover:text-fg-0 disabled:opacity-50 shrink-0"
          >
            {togglingSubprocess ? "Disabling…" : "Disable subprocess plugins"}
          </button>
        ) : (
          <button
            onClick={() => setConfirmEnableSubprocess(true)}
            disabled={togglingSubprocess}
            className="px-3 h-7 rounded border border-err/60 text-err hover:bg-err/15 disabled:opacity-50 shrink-0"
          >
            {togglingSubprocess ? "Enabling…" : "Enable subprocess plugins"}
          </button>
        )}
      </div>

      <div className="flex-1 min-h-0 overflow-auto bg-bg-0">
        {plugins.length === 0 && available.length === 0 ? (
          <div className="m-auto h-full flex items-center justify-center text-fg-2 text-sm text-center px-6">
            {loading
              ? "Loading plugins…"
              : "No plugins loaded. Copy a plugin folder (containing a manifest.toml) into the plugin folder above, refresh, and load it."}
          </div>
        ) : (
          <div className="p-2 space-y-2">
            {plugins.map((p) => (
              <PluginCard
                key={p.id}
                plugin={p}
                busy={busyId === p.id}
                onUnload={() => unload(p)}
              />
            ))}
            {available.length > 0 && (
              <div className="pt-2">
                <div className="px-1 pb-1 text-2xs uppercase tracking-wide text-fg-2">
                  In the plugin folder — not loaded
                </div>
                <div className="space-y-1">
                  {available.map((p) => (
                    <InstalledRow
                      key={p.folder}
                      plugin={p}
                      busy={busy}
                      onLoad={() => setConfirmPath(p.folder)}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      <ConfirmDialog
        open={confirmPath != null}
        title="Load plugin?"
        confirmLabel="Load"
        cancelLabel="Cancel"
        message={
          <div className="space-y-2">
            <p>
              The plugin gets every permission listed in its manifest. These can
              include reading and changing traffic, adding tools, scanner checks
              and findings, and sending requests to hosts in scope.
            </p>
            <p>
              A subprocess plugin is not sandboxed: it{" "}
              <span className="text-err font-semibold">runs with full access to your account</span>,
              whatever its manifest lists. It only loads if subprocess plugins are
              enabled.
            </p>
            <p className="font-mono text-2xs text-fg-2 break-all">{confirmPath}</p>
            {confirmTarget && !confirmTarget.error && (
              <div className="space-y-1 text-xs">
                <p>
                  <span className="text-fg-0 font-semibold">{confirmTarget.name}</span>{" "}
                  <span className="font-mono text-fg-2">{confirmTarget.id}</span>{" "}
                  {confirmTarget.tier && <TierBadge tier={confirmTarget.tier} />}
                </p>
                <p>
                  It will be granted:{" "}
                  <span className="font-mono">
                    {confirmTarget.capabilities.length
                      ? confirmTarget.capabilities.join(", ")
                      : "no capabilities"}
                  </span>
                </p>
                <p>
                  It may send to:{" "}
                  <span className="font-mono">
                    {confirmTarget.egress.length ? confirmTarget.egress.join(", ") : "no hosts"}
                  </span>
                </p>
              </div>
            )}
          </div>
        }
        onConfirm={() => confirmPath && doLoad(confirmPath)}
        onCancel={() => setConfirmPath(null)}
      />

      <ConfirmDialog
        open={confirmEnableSubprocess}
        title="Enable subprocess plugins?"
        confirmLabel="Enable full access"
        cancelLabel="Cancel"
        destructive
        message={
          <div className="space-y-2">
            <p className="text-err font-semibold">
              Subprocess plugins are not sandboxed. They run with full access to
              your account.
            </p>
            <p>
              They can read and change your files, connect to any host and run
              other programs. Scope rules do not limit them. Only enable this if
              you trust the author of every subprocess plugin you load.
            </p>
          </div>
        }
        onConfirm={enableSubprocess}
        onCancel={() => setConfirmEnableSubprocess(false)}
      />
    </div>
  );
}

function PluginCard({
  plugin,
  busy,
  onUnload,
}: {
  plugin: PluginInfo;
  busy: boolean;
  onUnload: () => void;
}) {
  return (
    <div className="border border-bg-3 rounded bg-bg-0">
      <div className="flex items-center gap-2 px-3 h-9 bg-bg-1 border-b border-bg-3">
        <span className="text-fg-0 text-sm font-semibold truncate" title={plugin.name}>
          {plugin.name}
        </span>
        <span className="text-fg-2 text-2xs font-mono">v{plugin.version}</span>
        <TierBadge tier={plugin.tier} />
        {plugin.tier === "subprocess" && <UnsandboxedBadge />}
        <StateBadge state={plugin.state} />
        <span className="ml-auto text-2xs text-fg-2 font-mono truncate" title={plugin.id}>
          {plugin.id}
        </span>
        <button
          onClick={onUnload}
          disabled={busy}
          className="px-2 h-6 rounded bg-bg-2 text-fg-2 hover:text-err hover:bg-bg-3 disabled:opacity-50 text-xs"
          aria-label={`Unload ${plugin.name}`}
        >
          Unload
        </button>
      </div>
      <div className="px-3 py-2 space-y-2">
        {plugin.description && (
          <Row label="About">
            <Markdown text={plugin.description} className="text-xs text-fg-1" />
          </Row>
        )}
        <Row label="Capabilities">
          {plugin.capabilities.length === 0 ? (
            <span className="text-fg-2 text-xs">none declared</span>
          ) : (
            <div className="flex flex-wrap gap-1">
              {plugin.capabilities.map((c) => (
                <span
                  key={c}
                  className="px-1.5 h-5 inline-flex items-center rounded border border-accent/40 bg-accent/10 text-accent text-2xs font-mono"
                >
                  {c}
                </span>
              ))}
            </div>
          )}
        </Row>
        <Row label="Checks">
          <Chips items={plugin.checks ?? []} empty="no scanner checks" />
        </Row>
        <Row label="Network">
          <Chips items={plugin.egress ?? []} empty="no network access" />
        </Row>
        <Row label="Tools">
          {plugin.tools.length === 0 ? (
            <span className="text-fg-2 text-xs">no tools contributed</span>
          ) : (
            <div className="flex flex-wrap gap-1">
              {plugin.tools.map((t) => (
                <span
                  key={t}
                  className="px-1.5 h-5 inline-flex items-center rounded border border-bg-3 bg-bg-2 text-fg-1 text-2xs font-mono"
                >
                  {t}
                </span>
              ))}
            </div>
          )}
        </Row>
      </div>
    </div>
  );
}

function Chips({ items, empty }: { items: string[]; empty: string }) {
  if (items.length === 0) return <span className="text-fg-2 text-xs">{empty}</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {items.map((t) => (
        <span
          key={t}
          className="px-1.5 h-5 inline-flex items-center rounded border border-bg-3 bg-bg-2 text-fg-1 text-2xs font-mono"
        >
          {t}
        </span>
      ))}
    </div>
  );
}

function InstalledRow({
  plugin,
  busy,
  onLoad,
}: {
  plugin: InstalledPlugin;
  busy: boolean;
  onLoad: () => void;
}) {
  return (
    <div className="flex items-center gap-2 px-3 h-9 border border-bg-3 rounded bg-bg-1 text-xs">
      <span className="text-fg-0 font-semibold truncate">{plugin.name ?? plugin.folder}</span>
      {plugin.version && <span className="text-fg-2 text-2xs font-mono">v{plugin.version}</span>}
      {plugin.tier && <TierBadge tier={plugin.tier} />}
      {plugin.tier === "subprocess" && <UnsandboxedBadge />}
      <span className="font-mono text-2xs text-fg-2 truncate" title={plugin.folder}>
        {plugin.folder}/
      </span>
      {plugin.error ? (
        <span className="ml-auto text-err truncate" title={plugin.error}>
          {plugin.error}
        </span>
      ) : (
        <button
          onClick={onLoad}
          disabled={busy}
          className="ml-auto px-3 h-6 rounded bg-accent/20 text-accent disabled:opacity-50"
          aria-label={`Load ${plugin.name ?? plugin.folder}`}
        >
          Load
        </button>
      )}
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-2">
      <span className="text-2xs uppercase tracking-wide text-fg-2 w-20 shrink-0 pt-0.5">
        {label}
      </span>
      <div className="flex-1 min-w-0">{children}</div>
    </div>
  );
}

function TierBadge({ tier }: { tier: string }) {
  const label =
    tier === "tier_a" ? "sandboxed" : tier === "subprocess" ? "subprocess" : tier === "wasm" ? "wasm" : tier;
  return (
    <span className="px-1.5 h-5 inline-flex items-center rounded border border-bg-3 bg-bg-2 text-fg-1 text-2xs uppercase tracking-wide">
      {label}
    </span>
  );
}

function UnsandboxedBadge() {
  return (
    <span
      className="px-1.5 h-5 inline-flex items-center rounded bg-err/15 text-err text-2xs uppercase tracking-wide"
    >
      full access to your account
    </span>
  );
}

function StateBadge({ state }: { state: string }) {
  const quarantined = state === "quarantined";
  return (
    <span
      className={clsx(
        "px-1.5 h-5 inline-flex items-center rounded text-2xs uppercase tracking-wide",
        quarantined ? "bg-err/15 text-err" : "bg-ok/15 text-ok",
      )}
    >
      {state}
    </span>
  );
}
