// Keep anything tab-local (e.g. the Proxy list's scroll position) in the
// view itself — this provider is only for state that genuinely spans
// multiple views.

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import {
  api,
  onInterceptorState,
  onProxyEvent,
  onProxyEventLagged,
  type AttackType,
  type Endpoint,
  type ExtractRule,
  type MatchRule,
  type ProcessorConfig,
} from "./ipc";
import type { Severity } from "./api/findings";
import type { BinaryBody } from "./lib/rawHttp";

export type Tab =
  | "proxy"
  | "intercept"
  | "repeater"
  | "intruder"
  | "crawl"
  | "issues"
  | "collaborator"
  | "sitemap"
  | "scope"
  | "decoder"
  | "comparer"
  | "sequencer"
  | "organizer"
  | "sessions"
  | "scheduler"
  | "settings"
  | "extensions";

export type StagedItem = {
  key: string;
  label: string;
  scheme: string;
  host: string;
  port: number;
  raw: string;
  /** The exact request bytes as base64, used instead of `raw`. */
  rawB64?: string;
  /** Part of the body was never captured. */
  truncated?: boolean;
};

export type AgentAttachment =
  | {
      key: string;
      kind: "exchange";
      exchange_id: string;
      method: string;
      scheme: string;
      host: string;
      port: number;
      path: string;
      label: string;
      status_code: number | null;
    }
  | {
      key: string;
      kind: "finding";
      finding_id: string;
      severity: Severity;
      title: string;
      label: string;
    }
  | {
      key: string;
      kind: "url";
      url: string;
      method?: string;
      source?: Tab;
      label: string;
    };

export const AGENT_ATTACHMENT_PREFIX = "[artemis:exchange ";
const FINDING_PREFIX = "[artemis:finding ";
const URL_PREFIX = "[artemis:url ";

/// Neutralise attacker-controlled text before it is interpolated into a
/// single-line marker that gets prepended to an LLM turn. A marker is one
/// line and uses `]` to close the id field, so a crafted finding title or URL
/// must not be able to (a) embed a line break and forge an *extra* marker
/// line, or (b) inject a stray `]` that splits/forges the id delimiter.
/// Collapse every control char / line-and-paragraph separator to a single
/// space and drop `]`.
// Control chars (incl. CR/LF/TAB), DEL, NEL, and the Unicode line/paragraph
// separators. Built from a string (double-escaped) so no raw separator is
// ever embedded in this source file.
const MARKER_CONTROL_RE = new RegExp(
  "[\\u0000-\\u001f\\u007f\\u0085\\u2028\\u2029]+",
  "g",
);

function sanitizeMarkerField(s: string): string {
  return s.replace(MARKER_CONTROL_RE, " ").replace(/]/g, "");
}

export function formatAttachmentLine(a: AgentAttachment): string {
  const s = sanitizeMarkerField;
  switch (a.kind) {
    case "exchange": {
      const status = a.status_code != null ? ` -> ${a.status_code}` : "";
      return `${AGENT_ATTACHMENT_PREFIX}${s(a.exchange_id)}] ${s(a.method)} ${s(a.scheme)}://${s(a.host)}${s(a.path)}${status}`;
    }
    case "finding":
      return `${FINDING_PREFIX}${s(a.finding_id)}] ${s(a.severity)} ${s(a.title)}`;
    case "url":
      return `${URL_PREFIX}${s(a.url)}]`;
  }
}

const EXCHANGE_MARKER_RE =
  /^\[artemis:exchange (\S+)\] (\S+) ([a-z]+):\/\/([^/:\s]+)(?::(\d+))?(\/\S*)?(?: -> (\d+))?$/i;
const FINDING_MARKER_RE = /^\[artemis:finding (\S+)\] (\S+)(?: (.*))?$/;
const URL_MARKER_RE = /^\[artemis:url (\S+)\]$/;

function shortPath(path: string): string {
  return path.length > 24 ? path.slice(0, 24) + "…" : path;
}

function parseAttachmentLine(line: string): AgentAttachment | null {
  const ex = EXCHANGE_MARKER_RE.exec(line);
  if (ex) {
    const scheme = ex[3];
    const port = ex[5] ? Number(ex[5]) : scheme === "https" ? 443 : 80;
    const path = ex[6] ?? "/";
    const method = ex[2];
    return {
      key: ex[1],
      kind: "exchange",
      exchange_id: ex[1],
      method,
      scheme,
      host: ex[4],
      port,
      path,
      label: `${method} ${shortPath(path)}`,
      status_code: ex[7] ? Number(ex[7]) : null,
    };
  }
  const fi = FINDING_MARKER_RE.exec(line);
  if (fi) {
    const title = fi[3] ?? "";
    return {
      key: `finding:${fi[1]}`,
      kind: "finding",
      finding_id: fi[1],
      severity: fi[2].toLowerCase() as Severity,
      title,
      label: title ? shortPath(title) : fi[1],
    };
  }
  const u = URL_MARKER_RE.exec(line);
  if (u) {
    return {
      key: `url:${u[1]}`,
      kind: "url",
      url: u[1],
      label: shortPath(u[1]),
    };
  }
  return null;
}

/// Inverse of `formatAttachmentLine`: pull any leading marker lines off a
/// stored user message and rebuild the chips. The remaining text (after a
/// single blank-line separator) is the user's actual prompt. Lines we
/// can't parse are left in the body so content is never silently dropped.
export function parseAttachmentMarkers(content: string): {
  atts: AgentAttachment[];
  body: string;
} {
  const atts: AgentAttachment[] = [];
  const lines = content.split("\n");
  let i = 0;
  while (i < lines.length) {
    const a = parseAttachmentLine(lines[i]);
    if (!a) break;
    atts.push(a);
    i++;
  }
  if (i < lines.length && lines[i] === "") i++;
  return { atts, body: lines.slice(i).join("\n") };
}

export type PayloadEditor =
  | { kind: "list"; text: string }
  | { kind: "numeric_range"; start: string; end: string; step: string; format: string };

export type IntruderPanelConfig = {
  raw: string;
  binaryBody: BinaryBody | null;
  attackType: AttackType;
  editors: PayloadEditor[];
  concurrency: string;
  timeoutMs: string;
  autoContentLength: boolean;
  processors: ProcessorConfig[];
  matchRule: MatchRule | null;
  extractRules: ExtractRule[];
};

type NavCtx = {
  tab: Tab;
  setTab: (t: Tab) => void;
  sendToRepeater: (item: StagedItem) => Promise<void>;
  sendToIntruder: (item: StagedItem) => void;
  intruderItems: StagedItem[];
  removeIntruderItem: (key: string) => void;
  intruderFocusKey: string | null;
  clearIntruderFocus: () => void;
  repeaterBump: number;
  repeaterFocusId: string | null;
  clearRepeaterFocus: () => void;
  /** Repeater tabs whose request was captured incomplete. */
  truncatedRepeaterIds: string[];
  interceptEnabled: boolean;
  interceptPending: number;
  toggleIntercept: () => Promise<void>;
  /// Why the last intercept toggle failed; null once one succeeds.
  interceptError: string | null;
  clearInterceptError: () => void;
  comparerInputs: [string?, string?];
  sendToComparer: (s: string) => void;
  sequencerSeed: string[] | null;
  sendToSequencer: (tokens: string[]) => void;
  clearSequencerSeed: () => void;
  /// The setter takes the same `fallback` the getter does, on purpose:
  /// the first patch must merge into a *complete* config or downstream
  /// reads will see undefined `editors` / `processors` / etc. and crash
  /// on `.map`. Threading the fallback through both calls guarantees
  /// the stored value is always the full shape.
  getIntruderPanelConfig: (key: string, fallback: IntruderPanelConfig) => IntruderPanelConfig;
  setIntruderPanelConfig: (
    key: string,
    fallback: IntruderPanelConfig,
    patch: Partial<IntruderPanelConfig>,
  ) => void;

  // -- Copilot (AI Agent) drawer ---------------------------------------
  agentOpen: boolean;
  setAgentOpen: (open: boolean) => void;
  toggleAgent: () => void;
  openAgent: () => void;
  agentAttachments: AgentAttachment[];
  /// Push a reference and open the drawer. De-dups on `key`.
  pushAgentAttachment: (a: AgentAttachment) => void;
  removeAgentAttachment: (key: string) => void;
  clearAgentAttachments: () => void;
  selectExchange: (exchangeId: string) => void;
  proxyFocusId: string | null;
  clearProxyFocus: () => void;
  /// Limits the Proxy grid to one Site Map endpoint.
  proxyEndpoint: Endpoint | null;
  openInProxy: (endpoint: Endpoint) => void;
  clearProxyEndpoint: () => void;
  selectFinding: (findingId: string) => void;
  findingsFocusId: string | null;
  clearFindingsFocus: () => void;
};

const Ctx = createContext<NavCtx | null>(null);

export function NavProvider({ children }: { children: ReactNode }) {
  const [tab, setTab] = useState<Tab>("proxy");
  const [intruderItems, setIntruderItems] = useState<StagedItem[]>([]);
  const [repeaterBump, setRepeaterBump] = useState(0);
  const [repeaterFocusId, setRepeaterFocusId] = useState<string | null>(null);
  const [truncatedRepeaterIds, setTruncatedRepeaterIds] = useState<string[]>([]);
  const [interceptEnabled, setInterceptEnabled] = useState(false);
  const [interceptPending, setInterceptPending] = useState(0);
  const [interceptError, setInterceptError] = useState<string | null>(null);
  const [comparerInputs, setComparerInputs] = useState<[string?, string?]>([
    undefined,
    undefined,
  ]);
  const [sequencerSeed, setSequencerSeed] = useState<string[] | null>(null);
  const [intruderConfigs, setIntruderConfigs] = useState<Record<string, IntruderPanelConfig>>({});
  const [intruderFocusKey, setIntruderFocusKey] = useState<string | null>(null);
  const [agentOpen, setAgentOpen] = useState(false);
  const [agentAttachments, setAgentAttachments] = useState<AgentAttachment[]>([]);
  const [proxyFocusId, setProxyFocusId] = useState<string | null>(null);
  const [proxyEndpoint, setProxyEndpoint] = useState<Endpoint | null>(null);
  const [findingsFocusId, setFindingsFocusId] = useState<string | null>(null);

  // Single, top-level subscription so every consumer reads one source of
  // truth and the views can't drift out of sync.
  useEffect(() => {
    if (!api.inTauri) return;
    let offProxy: (() => void) | undefined;
    let offLag: (() => void) | undefined;
    let offState: (() => void) | undefined;

    const refresh = async () => {
      try {
        const s = await api.interceptorStatus();
        setInterceptEnabled(s.enabled);
        setInterceptPending(s.pending);
      } catch {
        /* ignore */
      }
    };

    refresh();
    onProxyEvent((e) => {
      if (
        e.type === "request_intercepted" ||
        e.type === "request_released" ||
        e.type === "response_intercepted" ||
        e.type === "response_released"
      ) {
        refresh();
      }
    }).then((u) => {
      offProxy = u;
    });
    onProxyEventLagged(refresh).then((u) => {
      offLag = u;
    });
    onInterceptorState((s) => {
      setInterceptEnabled(s.enabled);
      setInterceptPending(s.pending);
    }).then((u) => {
      offState = u;
    });
    return () => {
      offProxy?.();
      offLag?.();
      offState?.();
    };
  }, []);

  const toggleIntercept = useCallback(async () => {
    try {
      const s = await api.interceptorEnable(!interceptEnabled);
      setInterceptEnabled(s.enabled);
      setInterceptPending(s.pending);
      setInterceptError(null);
    } catch (e: unknown) {
      setInterceptError(String(e));
    }
  }, [interceptEnabled]);
  const clearInterceptError = useCallback(() => setInterceptError(null), []);

  const sendToRepeater = useCallback(async (item: StagedItem) => {
    if (api.inTauri) {
      const id = await api.repeaterCreate(
        item.label,
        item.scheme,
        item.host,
        item.port,
        item.raw,
        item.rawB64,
      );
      if (item.truncated) setTruncatedRepeaterIds((ids) => [...ids, id]);
      setRepeaterFocusId(id);
    }
    setRepeaterBump((n) => n + 1);
    setTab("repeater");
  }, []);

  const clearRepeaterFocus = useCallback(() => setRepeaterFocusId(null), []);

  const sendToIntruder = useCallback((item: StagedItem) => {
    setIntruderItems((list) => [item, ...list]);
    setIntruderFocusKey(item.key);
    setTab("intruder");
  }, []);

  const removeIntruderItem = useCallback((key: string) => {
    setIntruderItems((list) => list.filter((i) => i.key !== key));
    setIntruderFocusKey((prev) => (prev === key ? null : prev));
  }, []);

  const clearIntruderFocus = useCallback(() => setIntruderFocusKey(null), []);

  const sendToComparer = useCallback((s: string) => {
    setComparerInputs(([l, r]) => {
      if (!l) return [s, r];
      if (!r) return [l, s];
      return [s, l]; // rotate
    });
    setTab("comparer");
  }, []);

  const sendToSequencer = useCallback((tokens: string[]) => {
    setSequencerSeed(tokens);
    setTab("sequencer");
  }, []);
  const clearSequencerSeed = useCallback(() => setSequencerSeed(null), []);

  const getIntruderPanelConfig = useCallback(
    (key: string, fallback: IntruderPanelConfig): IntruderPanelConfig =>
      intruderConfigs[key] ?? fallback,
    [intruderConfigs],
  );
  const setIntruderPanelConfig = useCallback(
    (
      key: string,
      fallback: IntruderPanelConfig,
      patch: Partial<IntruderPanelConfig>,
    ) => {
      setIntruderConfigs((prev) => ({
        ...prev,
        // Merge order matters: fallback fills any field never patched
        // before, prev[key] keeps everything the user has already
        // touched, patch is the latest edit.
        [key]: { ...fallback, ...prev[key], ...patch },
      }));
    },
    [],
  );

  const toggleAgent = useCallback(() => setAgentOpen((o) => !o), []);
  const openAgent = useCallback(() => setAgentOpen(true), []);
  const pushAgentAttachment = useCallback((a: AgentAttachment) => {
    setAgentAttachments((list) =>
      list.some((x) => x.key === a.key) ? list : [...list, a],
    );
    setAgentOpen(true);
  }, []);
  const removeAgentAttachment = useCallback(
    (key: string) => setAgentAttachments((l) => l.filter((a) => a.key !== key)),
    [],
  );
  const clearAgentAttachments = useCallback(() => setAgentAttachments([]), []);
  const clearProxyFocus = useCallback(() => setProxyFocusId(null), []);
  const selectExchange = useCallback((exchangeId: string) => {
    setProxyFocusId(exchangeId);
    setTab("proxy");
  }, []);
  const openInProxy = useCallback((endpoint: Endpoint) => {
    setProxyEndpoint(endpoint);
    setTab("proxy");
  }, []);
  const clearProxyEndpoint = useCallback(() => setProxyEndpoint(null), []);
  const clearFindingsFocus = useCallback(() => setFindingsFocusId(null), []);
  const selectFinding = useCallback((findingId: string) => {
    setFindingsFocusId(findingId);
    setTab("issues");
  }, []);

  const value = useMemo(
    () => ({
      tab,
      setTab,
      sendToRepeater,
      sendToIntruder,
      intruderItems,
      removeIntruderItem,
      intruderFocusKey,
      clearIntruderFocus,
      repeaterBump,
      repeaterFocusId,
      clearRepeaterFocus,
      truncatedRepeaterIds,
      interceptEnabled,
      interceptPending,
      toggleIntercept,
      interceptError,
      clearInterceptError,
      comparerInputs,
      sendToComparer,
      sequencerSeed,
      sendToSequencer,
      clearSequencerSeed,
      getIntruderPanelConfig,
      setIntruderPanelConfig,
      agentOpen,
      setAgentOpen,
      toggleAgent,
      openAgent,
      agentAttachments,
      pushAgentAttachment,
      removeAgentAttachment,
      clearAgentAttachments,
      selectExchange,
      proxyFocusId,
      clearProxyFocus,
      proxyEndpoint,
      openInProxy,
      clearProxyEndpoint,
      selectFinding,
      findingsFocusId,
      clearFindingsFocus,
    }),
    [
      tab,
      sendToRepeater,
      sendToIntruder,
      intruderItems,
      removeIntruderItem,
      intruderFocusKey,
      clearIntruderFocus,
      repeaterBump,
      repeaterFocusId,
      clearRepeaterFocus,
      truncatedRepeaterIds,
      interceptEnabled,
      interceptPending,
      toggleIntercept,
      interceptError,
      clearInterceptError,
      comparerInputs,
      sendToComparer,
      sequencerSeed,
      sendToSequencer,
      clearSequencerSeed,
      getIntruderPanelConfig,
      setIntruderPanelConfig,
      agentOpen,
      toggleAgent,
      openAgent,
      agentAttachments,
      pushAgentAttachment,
      removeAgentAttachment,
      clearAgentAttachments,
      selectExchange,
      proxyFocusId,
      clearProxyFocus,
      proxyEndpoint,
      openInProxy,
      clearProxyEndpoint,
      selectFinding,
      findingsFocusId,
      clearFindingsFocus,
    ],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useNav(): NavCtx {
  const v = useContext(Ctx);
  if (!v) throw new Error("useNav outside NavProvider");
  return v;
}
