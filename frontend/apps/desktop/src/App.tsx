import { useEffect, useState, type ComponentType, type ReactNode } from "react";
import clsx from "clsx";
import { ProxyView } from "./views/ProxyView";
import { InterceptView } from "./views/InterceptView";
import { RepeaterView } from "./views/RepeaterView";
import { IntruderView } from "./views/IntruderView";
import { CrawlView } from "./views/CrawlView";
import { IssuesView } from "./views/IssuesView";
import { CollaboratorView } from "./views/CollaboratorView";
import { SiteMapView } from "./views/SiteMapView";
import { ScopeView } from "./views/ScopeView";
import { DecoderView } from "./views/DecoderView";
import { ComparerView } from "./views/ComparerView";
import { SequencerView } from "./views/SequencerView";
import { OrganizerView } from "./views/OrganizerView";
import { SessionsView } from "./views/SessionsView";
import { SchedulerView } from "./views/SchedulerView";
import { ExtensionsView } from "./views/ExtensionsView";
import { SettingsView } from "./views/SettingsView";
import { api, onHistoryCleared, onProxyEvent } from "./ipc";
import { NavProvider, useNav, type Tab } from "./context";
import { McpApprovalHost } from "./components/McpApprovalHost";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { SplitPane } from "./components/SplitPane";
import { AgentView } from "./views/AgentView";
import { ThemeToggle } from "./components/ThemeToggle";
import { DocsLink } from "./components/DocsLink";

const TABS: { key: Tab; label: string; View: ComponentType }[] = [
  { key: "proxy", label: "Proxy", View: ProxyView },
  { key: "intercept", label: "Intercept", View: InterceptView },
  { key: "repeater", label: "Repeater", View: RepeaterView },
  { key: "intruder", label: "Intruder", View: IntruderView },
  { key: "crawl", label: "Crawl", View: CrawlView },
  { key: "issues", label: "Issues", View: IssuesView },
  { key: "collaborator", label: "Collaborator", View: CollaboratorView },
  { key: "sitemap", label: "Site Map", View: SiteMapView },
  { key: "decoder", label: "Decoder", View: DecoderView },
  { key: "comparer", label: "Comparer", View: ComparerView },
  { key: "sequencer", label: "Sequencer", View: SequencerView },
  { key: "scope", label: "Scope", View: ScopeView },
  { key: "organizer", label: "Organizer", View: OrganizerView },
  { key: "sessions", label: "Sessions", View: SessionsView },
  { key: "scheduler", label: "Scheduler", View: SchedulerView },
  { key: "settings", label: "Settings", View: SettingsView },
  { key: "extensions", label: "Extensions", View: ExtensionsView },
];

function Shell() {
  const {
    tab,
    setTab,
    interceptEnabled,
    interceptPending,
    toggleIntercept,
    interceptError,
    clearInterceptError,
    agentOpen,
    setAgentOpen,
  } = useNav();
  const [listen, setListen] = useState<string | null>(null);
  const [count, setCount] = useState(0);

  useEffect(() => {
    if (!api.inTauri) return;

    let timer: number | undefined;
    // Events can arrive before the exchange is stored, so count after a pause.
    function refreshCount() {
      if (timer !== undefined) return;
      timer = window.setTimeout(() => {
        timer = undefined;
        api.historyCount().then(setCount).catch(() => {});
      }, 200);
    }

    function refreshListen() {
      api.status().then((s) => setListen(s.proxy_listen)).catch(() => {});
    }

    refreshListen();
    refreshCount();

    let off: (() => void) | undefined;
    let offCleared: (() => void) | undefined;
    onProxyEvent((e) => {
      if (e.type === "proxy_started") setListen(e.listen);
      // Read it back: after a quick restart the old proxy's event can come last.
      else if (e.type === "proxy_stopped") refreshListen();
      else if (
        e.type === "exchange_complete" ||
        e.type === "exchange_error"
      ) {
        refreshCount();
      }
    }).then((u) => {
      off = u;
    });
    onHistoryCleared(refreshCount).then((u) => {
      offCleared = u;
    });
    return () => {
      window.clearTimeout(timer);
      off?.();
      offCleared?.();
    };
  }, []);

  return (
    <div className="h-full flex flex-col overflow-hidden">
      <header className="border-b border-bg-3 bg-bg-1 select-none">
        <div className="flex flex-wrap items-center gap-x-3 px-3 py-1 min-h-10">
          <div className="flex items-center gap-2">
            <img
              src="/icon-256.png"
              alt=""
              width={20}
              height={20}
              draggable={false}
              className="rounded-[5px]"
            />
            <span className="font-wordmark font-semibold text-fg-0">Artemis</span>
          </div>
          <div className="ml-auto min-w-0 flex flex-wrap items-center justify-end gap-x-3 text-xs text-fg-2">
            <span>
              proxy:{" "}
              <span className={listen ? "text-ok" : "text-fg-2"}>
                {listen ?? "stopped"}
              </span>
            </span>
            <button
              onClick={toggleIntercept}
              className={clsx(
                "px-2 h-6 rounded text-2xs uppercase tracking-wide",
                interceptEnabled
                  ? "bg-warn/25 text-warn hover:bg-warn/35"
                  : "bg-bg-2 text-fg-2 hover:text-fg-0",
              )}
              title="Toggle request interception"
            >
              intercept {interceptEnabled ? "ON" : "off"}
            </button>
            <span>logged: {count}</span>
            <DocsLink label="Docs" className="text-xs text-fg-2 hover:text-fg-0" />
            <ThemeToggle />
            {!agentOpen && (
              <button
                onClick={() => setAgentOpen(true)}
                title="Open Arti (Cmd/Ctrl+J)"
                className="px-3 h-7 text-xs text-fg-0 bg-bg-2 border border-accent rounded hover:bg-accent/15"
              >
                Arti
              </button>
            )}
          </div>
        </div>
        {interceptError && (
          <div role="alert" className="flex items-start gap-2 px-3 pb-1.5 text-xs text-err">
            <span className="min-w-0 break-words">
              Intercept is still {interceptEnabled ? "on" : "off"}: {interceptError}
            </span>
            <button
              onClick={clearInterceptError}
              aria-label="Dismiss"
              className="ml-auto px-1 text-fg-2 hover:text-fg-0"
            >
              ×
            </button>
          </div>
        )}
        {/* Tabs wrap in a narrow window, so every tool stays visible. */}
        <nav aria-label="Tools" className="flex flex-wrap gap-0.5 px-2 pb-1.5">
          {TABS.map((t) => (
            <button
              key={t.key}
              onClick={() => setTab(t.key)}
              aria-current={tab === t.key ? "page" : undefined}
              className={clsx(
                "px-2.5 h-7 rounded text-xs",
                tab === t.key
                  ? "bg-accent/20 text-fg-0"
                  : "text-fg-1 hover:text-fg-0 hover:bg-bg-2",
              )}
            >
              {t.label}
              {t.key === "intercept" && interceptPending > 0 && (
                <span className="ml-1 px-1 rounded bg-warn/30 text-warn text-2xs">{interceptPending}</span>
              )}
            </button>
          ))}
        </nav>
      </header>

      {/* display:none instead of conditional rendering keeps each tab's local
          React state and Tauri subscriptions alive across switches. */}
      <main className="flex-1 min-h-0 overflow-hidden grid">
        {TABS.map(({ key, label, View }) => (
          <TabPane key={key} visible={tab === key}>
            <ErrorBoundary name={label}>
              <View />
            </ErrorBoundary>
          </TabPane>
        ))}
      </main>
    </div>
  );
}

function TabPane({
  visible,
  children,
}: {
  visible: boolean;
  children: ReactNode;
}) {
  return (
    <div
      className="row-start-1 col-start-1 min-h-0 overflow-hidden"
      style={{ display: visible ? "flex" : "none", flexDirection: "column" }}
    >
      {children}
    </div>
  );
}

function AppBody() {
  const { agentOpen, toggleAgent } = useNav();

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "j") {
        e.preventDefault();
        toggleAgent();
      }
    }
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [toggleAgent]);

  return (
    <div className="h-full overflow-hidden">
      <SplitPane
        direction="horizontal"
        storageKey="agent"
        defaultFraction={0.62}
        minFraction={0.3}
        maxFraction={0.85}
        collapsed={agentOpen ? undefined : "second"}
        className="h-full"
      >
        <Shell />
        <ErrorBoundary name="Arti">
          <AgentView />
        </ErrorBoundary>
      </SplitPane>
    </div>
  );
}

export default function App() {
  return (
    <NavProvider>
      <AppBody />
      <McpApprovalHost />
    </NavProvider>
  );
}
