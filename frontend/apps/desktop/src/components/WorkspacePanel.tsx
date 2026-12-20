import { useId, useState } from "react";
import {
  workspaceApi,
  formatBytes,
  formatUnix,
  type WorkspaceManifest,
} from "../api/workspace";
import { errorText } from "../lib/errorText";
import { pickPath } from "../lib/saveFile";

export function WorkspacePanel() {
  return (
    <section>
      <h2 className="text-fg-0 text-sm font-semibold mb-2">Workspace</h2>
      <p className="text-xs text-fg-1 max-w-2xl mb-3">
        Save everything in this workspace, including proxy history, findings
        and settings, to an <code>.artemis</code> bundle, or import a bundle
        from another machine.
      </p>
      <div className="grid gap-4 max-w-3xl lg:grid-cols-2">
        <ExportCard />
        <ImportCard />
      </div>
    </section>
  );
}

// -- Export -----------------------------------------------------------------

function ExportCard() {
  const [label, setLabel] = useState("");
  const [includeAudit, setIncludeAudit] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [outPath, setOutPath] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<{ manifest: WorkspaceManifest; path: string } | null>(null);

  async function doExport() {
    if (busy) return;
    const path = outPath.trim();
    if (!path) {
      setErr("Choose where to save the bundle.");
      return;
    }
    if (!path.endsWith(".artemis")) {
      setErr("The file name must end in .artemis.");
      return;
    }
    setBusy(true);
    setErr(null);
    setResult(null);
    try {
      const manifest = await workspaceApi.export({
        outPath: path,
        includeAudit,
        passphrase: passphrase.trim() === "" ? undefined : passphrase,
        label: label.trim() === "" ? undefined : label.trim(),
      });
      setResult({ manifest, path });
    } catch (e: unknown) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="border border-bg-3 rounded p-3">
      <div className="text-2xs uppercase tracking-wide text-fg-2 mb-2">Export</div>

      <label className="block mb-2">
        <div className="text-2xs text-fg-2 mb-1">Label</div>
        <input
          value={label}
          onChange={(e) => setLabel(e.target.value)}
          placeholder="e.g. acme-corp Q3"
          className="w-full px-2 h-7 text-xs bg-bg-2 border border-bg-3 rounded"
        />
      </label>

      <label className="flex items-center gap-2 mb-2 text-xs text-fg-1 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={includeAudit}
          onChange={(e) => setIncludeAudit(e.target.checked)}
          className="accent-accent"
        />
        Include audit log
      </label>

      <label className="block mb-2">
        <div className="text-2xs text-fg-2 mb-1">Passphrase (optional)</div>
        <input
          type="password"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
          placeholder="leave empty for no encryption"
          className="w-full px-2 h-7 text-xs bg-bg-2 border border-bg-3 rounded font-mono"
        />
        <div className="text-2xs text-fg-2 mt-1">
          Encrypts the bundle. A lost passphrase cannot be recovered.
        </div>
      </label>

      <PathField
        label="Save to"
        kind="save_bundle"
        value={outPath}
        onChange={setOutPath}
        onError={setErr}
        placeholder="/path/to/workspace.artemis"
      />

      <button
        onClick={doExport}
        disabled={busy}
        className="px-3 h-7 bg-accent/20 text-accent rounded text-xs disabled:opacity-50"
      >
        {busy ? "Exporting…" : "Export workspace"}
      </button>

      {err && <p className="mt-2 text-xs text-err">{err}</p>}

      {result && (
        <div className="mt-3">
          <p className="text-2xs text-ok mb-1">Saved to</p>
          <p className="font-mono text-2xs text-fg-0 break-all mb-2">{result.path}</p>
          <ManifestTable m={result.manifest} />
        </div>
      )}
    </div>
  );
}

// -- Import -----------------------------------------------------------------

function ImportCard() {
  const [bundlePath, setBundlePath] = useState("");
  const [manifest, setManifest] = useState<WorkspaceManifest | null>(null);
  const [passphrase, setPassphrase] = useState("");
  const [destDir, setDestDir] = useState("");
  const [peeking, setPeeking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState<{ dir: string; command: string } | null>(null);

  function changeBundle(path: string) {
    setBundlePath(path);
    setManifest(null);
    setDone(null);
  }

  async function peek(path: string) {
    if (peeking) return;
    if (!path) {
      setErr("Choose a bundle.");
      return;
    }
    setPeeking(true);
    setErr(null);
    setManifest(null);
    setDone(null);
    try {
      const m = await workspaceApi.manifest(path);
      setManifest(m);
    } catch (e: unknown) {
      setErr(errorText(e));
    } finally {
      setPeeking(false);
    }
  }

  async function doImport() {
    if (busy || !manifest) return;
    const dir = destDir.trim();
    if (!dir) {
      setErr("Choose a destination folder.");
      return;
    }
    setBusy(true);
    setErr(null);
    setDone(null);
    try {
      await workspaceApi.import({
        bundlePath: bundlePath.trim(),
        destDir: dir,
        passphrase: manifest.encrypted && passphrase.trim() !== "" ? passphrase : undefined,
      });
      setDone({ dir, command: await workspaceApi.openCommand(dir) });
    } catch (e: unknown) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="border border-bg-3 rounded p-3">
      <div className="text-2xs uppercase tracking-wide text-fg-2 mb-2">Import</div>

      <PathField
        label="Bundle"
        kind="open_bundle"
        value={bundlePath}
        onChange={changeBundle}
        onPicked={peek}
        onError={setErr}
        placeholder="/path/to/workspace.artemis"
      >
        <button
          onClick={() => peek(bundlePath.trim())}
          disabled={peeking}
          className="px-3 h-7 bg-bg-2 text-fg-1 rounded text-xs shrink-0 disabled:opacity-50"
        >
          {peeking ? "Reading…" : "Inspect"}
        </button>
      </PathField>

      {manifest && (
        <div className="mb-2">
          <ManifestTable m={manifest} />
        </div>
      )}

      {manifest?.encrypted && (
        <label className="block mb-2">
          <div className="text-2xs text-fg-2 mb-1">Passphrase</div>
          <input
            type="password"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            placeholder="required for this bundle"
            className="w-full px-2 h-7 text-xs bg-bg-2 border border-bg-3 rounded font-mono"
          />
        </label>
      )}

      <PathField
        label="Destination folder (must be empty)"
        kind="folder"
        value={destDir}
        onChange={setDestDir}
        onError={setErr}
        placeholder="/path/to/new/folder"
      />

      <button
        onClick={doImport}
        disabled={busy || !manifest}
        className="px-3 h-7 bg-accent/20 text-accent rounded text-xs disabled:opacity-50"
        title={manifest ? undefined : "Inspect a bundle first"}
      >
        {busy ? "Importing…" : "Import workspace"}
      </button>

      {err && <p className="mt-2 text-xs text-err">{err}</p>}

      {done && (
        <div className="mt-2 text-xs">
          <p className="text-ok">
            Imported to <span className="font-mono break-all">{done.dir}</span>
          </p>
          <p className="mt-2 text-fg-1">To open it, quit Artemis and run this in a terminal:</p>
          <OpenCommand command={done.command} />
        </div>
      )}
    </div>
  );
}

/** A path that can be typed or chosen in a system dialog. */
function PathField({
  label,
  kind,
  value,
  onChange,
  onPicked,
  onError,
  placeholder,
  children,
}: {
  label: string;
  kind: Parameters<typeof pickPath>[0];
  value: string;
  onChange: (path: string) => void;
  onPicked?: (path: string) => void;
  onError: (message: string | null) => void;
  placeholder: string;
  children?: React.ReactNode;
}) {
  const id = useId();

  async function browse() {
    onError(null);
    try {
      const path = await pickPath(kind);
      if (!path) return;
      onChange(path);
      onPicked?.(path);
    } catch (e: unknown) {
      onError(errorText(e));
    }
  }

  return (
    <div className="mb-3">
      <label htmlFor={id} className="block text-2xs text-fg-2 mb-1">
        {label}
      </label>
      <div className="flex gap-2">
        <input
          id={id}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          className="flex-1 min-w-0 px-2 h-7 text-xs bg-bg-2 border border-bg-3 rounded font-mono"
        />
        <button
          onClick={browse}
          aria-label={`Browse: ${label}`}
          className="px-3 h-7 bg-bg-2 text-fg-1 rounded text-xs shrink-0"
        >
          Browse…
        </button>
        {children}
      </div>
    </div>
  );
}

function OpenCommand({ command }: { command: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    await navigator.clipboard.writeText(command);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <div className="mt-1 flex items-start gap-2">
      <code className="flex-1 min-w-0 p-2 bg-bg-2 rounded text-2xs font-mono text-fg-0 break-all">
        {command}
      </code>
      <button
        onClick={copy}
        aria-label="Copy command"
        className="px-3 h-7 bg-bg-2 text-fg-1 rounded text-xs shrink-0"
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

// -- Shared manifest summary -------------------------------------------------

function ManifestTable({ m }: { m: WorkspaceManifest }) {
  return (
    <dl className="text-2xs grid grid-cols-[100px_1fr] gap-x-2 gap-y-0.5 text-fg-1">
      <dt className="text-fg-2">Label</dt>
      <dd className="font-mono text-fg-0 break-all">{m.label || "—"}</dd>
      <dt className="text-fg-2">Created</dt>
      <dd className="font-mono">{formatUnix(m.createdUnix)}</dd>
      <dt className="text-fg-2">Format / schema</dt>
      <dd className="font-mono">
        v{m.formatVersion} · schema {m.schemaVersion}
      </dd>
      <dt className="text-fg-2">Artemis</dt>
      <dd className="font-mono">{m.artemisVersion}</dd>
      <dt className="text-fg-2">Database</dt>
      <dd className="font-mono">{formatBytes(m.dbBytes)}</dd>
      <dt className="text-fg-2">Blobs</dt>
      <dd className="font-mono">
        {m.blobCount} · {formatBytes(m.blobBytes)}
      </dd>
      <dt className="text-fg-2">Audit log</dt>
      <dd className="font-mono">{m.includedAudit ? "included" : "excluded"}</dd>
      <dt className="text-fg-2">Encrypted</dt>
      <dd className="font-mono">{m.encrypted ? "yes" : "no"}</dd>
    </dl>
  );
}
