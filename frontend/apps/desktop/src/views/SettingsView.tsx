import { useEffect, useState } from "react";
import { api, onProxyEvent, type StatusResponse } from "../ipc";
import { useNav } from "../context";
import { McpGatewayPanel } from "../components/McpGatewayPanel";
import { NetworkPanel } from "../components/NetworkPanel";
import { RateLimitPanel } from "../components/RateLimitPanel";
import { WorkspacePanel } from "../components/WorkspacePanel";
import { DocsLink, DOCS_ROOT } from "../components/DocsLink";
import { errorText } from "../lib/errorText";
import { saveTextFile } from "../lib/saveFile";

export function SettingsView() {
  const { tab, setTab } = useNav();
  const visible = tab === "settings";
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [pem, setPem] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [savedPath, setSavedPath] = useState<string | null>(null);
  const [pemErr, setPemErr] = useState<string | null>(null);
  const [installResult, setInstallResult] = useState<string | null>(null);
  const [installing, setInstalling] = useState(false);

  useEffect(() => {
    api.status().then(setStatus).catch(() => {});
  }, [visible]);

  useEffect(() => {
    const off = onProxyEvent((e) => {
      if (e.type !== "proxy_started" && e.type !== "proxy_stopped") return;
      const listen = e.type === "proxy_started" ? e.listen : null;
      setStatus((s) => (s ? { ...s, proxy_listen: listen } : s));
    });
    return () => {
      off.then((u) => u());
    };
  }, []);

  async function installCa() {
    setInstalling(true);
    setInstallResult(null);
    try {
      const msg = await api.installCaToSystem();
      setInstallResult(msg);
    } catch (e) {
      setInstallResult(`Could not install the certificate: ${errorText(e)}`);
    } finally {
      setInstalling(false);
    }
  }

  async function withPem(action: (pem: string) => Promise<void>) {
    setPemErr(null);
    setSavedPath(null);
    try {
      await action(pem ?? (await api.caPem()));
    } catch (e: unknown) {
      setPemErr(errorText(e));
    }
  }

  const showPem = () => withPem(async (p) => setPem(p));
  const downloadPem = () =>
    withPem(async (p) => setSavedPath(await saveTextFile("artemis-ca.pem", p)));
  const copyPem = () =>
    withPem(async (p) => {
      await navigator.clipboard.writeText(p);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });

  return (
    <div className="h-full overflow-auto p-6 space-y-6">
      <section>
        <h2 className="text-fg-0 text-sm font-semibold mb-2">Help &amp; documentation</h2>
        <p className="text-xs text-fg-1 max-w-2xl">
          New to Artemis? The product documentation walks through the proxy,
          scanner, Intruder, Collaborator, and the Arti copilot.{" "}
          <DocsLink label="Browse the docs" />
        </p>
        <p className="text-2xs text-fg-2 mt-1 font-mono break-all">{DOCS_ROOT}</p>
      </section>

      <section>
        <h2 className="text-fg-0 text-sm font-semibold mb-2">Runtime</h2>
        <dl className="text-xs grid grid-cols-[160px_1fr] gap-y-1">
          <dt className="text-fg-2">Data dir</dt>
          <dd className="font-mono break-all">{status?.data_dir ?? "—"}</dd>
          <dt className="text-fg-2">Proxy</dt>
          <dd className="font-mono">{status?.proxy_listen ?? "stopped"}</dd>
          <dt className="text-fg-2">Root CA</dt>
          <dd className="font-mono break-all">{status ? caPath(status.data_dir) : "—"}</dd>
        </dl>
      </section>

      <section>
        <h2 className="text-fg-0 text-sm font-semibold mb-2">Root CA</h2>
        <p className="text-xs text-fg-1 max-w-2xl">
          To read HTTPS traffic, your browser must trust the Artemis
          certificate. Use one of these options:
        </p>
        <ol className="text-xs text-fg-1 max-w-2xl list-decimal pl-5 mt-2 space-y-1">
          <li>
            <b>Launch browser</b> in the Proxy tab (easiest). Opens a separate
            browser profile that already accepts the Artemis certificate.
            Nothing is installed.
          </li>
          <li>
            <b>Install to system trust</b>, for your user account only.
            Chrome, Edge and Safari then accept the certificate. Firefox
            needs a manual import.
          </li>
          <li>
            <b>Import it yourself</b>: download the .pem file and add it to
            the browser's certificate authorities.
          </li>
        </ol>
        <div className="mt-3 flex gap-2 flex-wrap">
          <button
            onClick={installCa}
            disabled={installing}
            className="px-3 h-7 bg-accent/20 text-accent rounded text-xs disabled:opacity-50"
          >
            {installing ? "Installing…" : "Install to system trust"}
          </button>
          <button onClick={downloadPem} className="px-3 h-7 bg-bg-2 rounded text-xs text-fg-1">Download .pem</button>
          <button onClick={copyPem} className="px-3 h-7 bg-bg-2 rounded text-xs text-fg-1">{copied ? "Copied" : "Copy PEM"}</button>
          <button onClick={showPem} className="px-3 h-7 bg-bg-2 rounded text-xs text-fg-1">Show PEM</button>
        </div>
        {savedPath && (
          <p role="status" className="mt-2 text-xs text-ok break-all">
            Saved to <span className="font-mono">{savedPath}</span>
          </p>
        )}
        {pemErr && (
          <p role="alert" className="mt-2 text-xs text-err break-words">
            {pemErr}
          </p>
        )}
        {installResult && (
          <p className="mt-2 text-2xs text-fg-2 max-w-2xl whitespace-pre-wrap">
            {installResult}
          </p>
        )}
        {pem && (
          <pre className="mt-3 bg-bg-1 p-3 rounded text-2xs font-mono overflow-auto max-h-72">{pem}</pre>
        )}
      </section>

      <McpGatewayPanel />

      <NetworkPanel />

      <RateLimitPanel />

      <WorkspacePanel />

      <section>
        <h2 className="text-fg-0 text-sm font-semibold mb-2">Scope</h2>
        <p className="text-xs text-fg-1 max-w-2xl">
          The proxy only records targets that are in scope. Other HTTPS traffic passes through
          unread, and other HTTP requests are blocked with a 403.
        </p>
        <button
          onClick={() => setTab("scope")}
          className="mt-2 px-3 h-7 bg-bg-2 rounded text-xs text-fg-1"
        >
          Edit scope
        </button>
      </section>
    </div>
  );
}

/** The root certificate's location inside the data directory. */
function caPath(dataDir: string): string {
  const sep = dataDir.includes("\\") ? "\\" : "/";
  return `${dataDir}${sep}artemis-ca.pem`;
}
