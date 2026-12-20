import { useEffect, useRef, useState } from "react";
import clsx from "clsx";
import {
  api,
  type ProviderInfo,
  type AgentSessionRow,
  type CostSnapshot,
  type Engagement,
} from "../ipc";
import { useAgentSession, type TranscriptItem } from "../hooks/useAgentSession";
import { useNav, formatAttachmentLine, type AgentAttachment } from "../context";
import { Markdown } from "../components/Markdown";
import { ToolCallCard } from "../components/ToolCallCard";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { NewEngagementModal } from "../components/NewEngagementModal";
import { NewSessionModal } from "../components/NewSessionModal";
import {
  AgentSettingsModal,
  AGENT_RENDER_MODE_EVENT,
  loadRenderMode,
  loadGlobalPromptOverride,
  loadDefaultMaxTokens,
  loadDefaultMaxUsd,
  type RenderMode,
} from "../components/AgentSettingsModal";
import { DocsLink } from "../components/DocsLink";
import { needsKey } from "../lib/providers";

// All localStorage access is wrapped in try/catch: a private window or
// blocked site data must never break the drawer.
const LS_ACTIVE_PROJECT = "artemis.agent.activeProjectId";

function loadActiveProjectId(): string {
  if (typeof window === "undefined") return "ad-hoc";
  try {
    const v = window.localStorage.getItem(LS_ACTIVE_PROJECT);
    return v && v.length > 0 ? v : "ad-hoc";
  } catch {
    return "ad-hoc";
  }
}

function saveActiveProjectId(id: string) {
  try {
    window.localStorage.setItem(LS_ACTIVE_PROJECT, id);
  } catch {
    /* ignore */
  }
}

export function AgentView() {
  const {
    setAgentOpen,
    setTab,
    agentAttachments,
    removeAgentAttachment,
    clearAgentAttachments,
    selectExchange,
    selectFinding,
  } = useNav();

  function jumpToSource(a: AgentAttachment) {
    if (a.kind === "exchange") selectExchange(a.exchange_id);
    else if (a.kind === "finding") selectFinding(a.finding_id);
    else if (a.kind === "url") setTab(a.source ?? "crawl");
  }
  const {
    sessionId,
    currentRef,
    items,
    streaming,
    usage,
    error,
    send,
    cancel,
    startSession,
    selectSession,
    clearSession,
    removeSession,
    appendSystem,
    setRenderOverride,
  } = useAgentSession();

  const [providers, setProviders] = useState<ProviderInfo[]>([]);
  const [sessions, setSessions] = useState<AgentSessionRow[]>([]);
  const [providerId, setProviderId] = useState("");
  const [model, setModel] = useState("");
  const [modelsByProvider, setModelsByProvider] = useState<
    Record<string, string[] | null>
  >({});
  const [cost, setCost] = useState<CostSnapshot | null>(null);
  const [composer, setComposer] = useState("");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [deleteConfirm, setDeleteConfirm] = useState<AgentSessionRow | null>(null);
  const [renderMode, setRenderMode] = useState<RenderMode>(loadRenderMode());
  const [keyDraft, setKeyDraft] = useState("");
  const [keyBusy, setKeyBusy] = useState(false);
  const [keyErr, setKeyErr] = useState<string | null>(null);
  // Force the key entry open even when the selected provider already holds a
  // key, so a new chat can be given a different key on demand.
  const [keyEditing, setKeyEditing] = useState(false);
  const [newSessionOpen, setNewSessionOpen] = useState(false);
  const [autoSelected, setAutoSelected] = useState(false);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [activeProjectId, setActiveProjectId] = useState(loadActiveProjectId);
  const [newProjectOpen, setNewProjectOpen] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const atBottomRef = useRef(true);
  // The project on screen right now, so a slower load for another one is dropped.
  const projectRef = useRef(activeProjectId);

  const selectedProvider = providers.find((p) => p.id === providerId) ?? null;
  const keyMissing =
    !!selectedProvider &&
    !selectedProvider.has_key &&
    needsKey(selectedProvider.kind, selectedProvider.base_url);

  function showProject(id: string) {
    projectRef.current = id;
    setActiveProjectId(id);
    saveActiveProjectId(id);
  }

  /// Load a project's chats; null when another project was picked meanwhile.
  async function loadSessionsFor(projectId: string): Promise<AgentSessionRow[] | null> {
    const ss = await api.agentListSessions(projectId);
    if (projectRef.current !== projectId) return null;
    // Newest first by created_at (lexicographic on ISO-8601 works).
    ss.sort((a, b) => (a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : 0));
    setSessions(ss);
    return ss;
  }

  async function refresh() {
    if (!api.inTauri) return;
    try {
      const ps = await api.providerList();
      setProviders(ps);
      const currentExists = ps.some((p) => p.id === providerId);
      if ((!providerId || !currentExists) && ps[0]) {
        setProviderId(ps[0].id);
        if (ps[0].default_model && !model) setModel(ps[0].default_model);
      }
      await loadSessionsFor(projectRef.current);
      try {
        const es = await api.engagementList();
        setEngagements(es);
      } catch {
        /* engagements are optional governance; ignore load failures */
      }
    } catch {
      /* pre-provider state is fine */
    }
  }

  async function switchProject(projectId: string) {
    if (projectId === activeProjectId) return;
    showProject(projectId);
    clearSession();
    try {
      const ss = await loadSessionsFor(projectId);
      if (ss?.[0] && !currentRef.current) selectSession(ss[0].id);
    } catch (e) {
      if (projectRef.current === projectId) appendSystem(null, `Could not load chats: ${e}`);
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Auto-select the newest session once, so the drawer isn't empty on open.
  useEffect(() => {
    if (autoSelected || sessionId || sessions.length === 0) return;
    setAutoSelected(true);
    selectSession(sessions[0].id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessions, sessionId, autoSelected]);

  useEffect(() => {
    if (!api.inTauri || !sessionId) {
      setCost(null);
      return;
    }
    let cancelled = false;
    const tick = () =>
      api
        .agentCost(sessionId)
        .then((c) => !cancelled && setCost(c))
        .catch(() => {});
    tick();
    const t = window.setInterval(tick, 1500);
    return () => {
      cancelled = true;
      window.clearInterval(t);
    };
  }, [sessionId]);

  useEffect(() => {
    if (!api.inTauri || providers.length === 0) return;
    let cancelled = false;
    for (const p of providers) {
      if (modelsByProvider[p.id] !== undefined) continue;
      api
        .providerListModels(p.id)
        .then((ms) => !cancelled && setModelsByProvider((cur) => ({ ...cur, [p.id]: ms })))
        .catch(() => !cancelled && setModelsByProvider((cur) => ({ ...cur, [p.id]: null })));
    }
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [providers]);

  useEffect(() => {
    if (!sessionId) return;
    const cur = sessions.find((s) => s.id === sessionId);
    if (!cur) return;
    const sessProvider = cur.provider_id ?? cur.provider;
    if (providers.some((p) => p.id === sessProvider)) {
      if (providerId !== sessProvider) setProviderId(sessProvider);
      if (model !== cur.model) setModel(cur.model);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId, sessions, providers]);

  useEffect(() => {
    const onChange = () => setRenderMode(loadRenderMode());
    window.addEventListener(AGENT_RENDER_MODE_EVENT, onChange);
    return () => window.removeEventListener(AGENT_RENDER_MODE_EVENT, onChange);
  }, []);

  // Follow the conversation unless the user has scrolled up to read.
  useEffect(() => {
    atBottomRef.current = true;
  }, [sessionId]);
  useEffect(() => {
    if (atBottomRef.current || items[items.length - 1]?.kind === "user") {
      scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
    }
  }, [items, error]);

  const activeSessionRow = sessionId
    ? sessions.find((s) => s.id === sessionId) ?? null
    : null;
  const activeSessionTitle = (() => {
    if (!activeSessionRow) return "";
    const lbl = activeSessionRow.label?.trim();
    if (lbl) return lbl;
    const idx = sessions.findIndex((s) => s.id === activeSessionRow.id);
    return idx >= 0 ? `Chat ${sessions.length - idx}` : "Chat";
  })();
  const sessionProviderMissing =
    !!activeSessionRow &&
    providers.length > 0 &&
    !providers.some((p) => p.id === (activeSessionRow.provider_id ?? activeSessionRow.provider));

  // Project = engagement (the governance envelope). Resolve one by id, with
  // a null/unknown id falling back to the seeded ad-hoc default.
  function engagementById(id: string | null | undefined): Engagement | null {
    return (
      (id ? engagements.find((e) => e.id === id) : undefined) ??
      engagements.find((e) => e.id === "ad-hoc") ??
      null
    );
  }
  const activeProject = engagementById(activeProjectId);
  const activeProjectName = activeProject?.name ?? "Ad-hoc";

  function onPickProject(id: string) {
    if (id === "__new__") {
      setNewProjectOpen(true);
      return;
    }
    switchProject(id);
  }

  async function onProjectCreated(id: string) {
    showProject(id);
    clearSession();
    try {
      await api.engagementList().then(setEngagements);
      await loadSessionsFor(id);
    } catch (e) {
      appendSystem(null, `Could not load the new project: ${e}`);
    }
  }

  async function onMoveChatToProject(id: string) {
    if (!sessionId || id === activeProjectId) return;
    const moved = sessionId;
    try {
      await api.agentSessionSetEngagement(moved, id);
    } catch (e) {
      appendSystem(moved, `Could not move the chat: ${e}`);
      return;
    }
    const target = engagementById(id);
    appendSystem(
      moved,
      `Moved to ${target?.name ?? id}.${target?.airgap ? " Airgap applies from your next message." : ""}`,
    );
    // Follow the chat only if it is still the one on screen.
    if (currentRef.current === moved) showProject(id);
    try {
      await loadSessionsFor(projectRef.current);
    } catch (e) {
      appendSystem(currentRef.current, `Could not load chats: ${e}`);
    }
  }

  // The New chat dialog has already persisted the provider config / key and
  // validated any entered key. Throwing propagates the error back into the modal.
  async function createSessionFromModal(args: {
    providerId: string;
    model: string;
    label: string;
  }) {
    const id = await startSession({
      model: args.model,
      providerId: args.providerId,
      label: args.label || undefined,
      engagementId: activeProjectId || undefined,
    });
    const gp = loadGlobalPromptOverride();
    if (gp) await api.agentSessionSetSystemPrompt(id, gp).catch(() => {});
    await api
      .agentSessionUpdateCaps(id, {
        max_output: loadDefaultMaxTokens(),
        max_cost_usd: loadDefaultMaxUsd(),
      })
      .catch(() => {});
    setProviderId(args.providerId);
    setModel(args.model);
    await refresh();
    const prov = providers.find((p) => p.id === args.providerId);
    appendSystem(id, `New chat: ${prov?.name ?? args.providerId}, ${args.model}`);
  }

  function onModelChange(newProviderId: string, next: string) {
    // No chat selected: keep the choice for the next new one.
    if (!sessionId) {
      setProviderId(newProviderId);
      setModel(next);
      return;
    }
    const cur = sessions.find((s) => s.id === sessionId);
    if (!cur) return;
    const curProvider = cur.provider_id ?? cur.provider;
    if (newProviderId === curProvider && cur.model === next) return;
    const providerChanged = newProviderId !== curProvider;
    const newLabel = providers.find((p) => p.id === newProviderId)?.name ?? newProviderId;
    // Optimistic local update so the picker + session label flip at once.
    setSessions((prev) =>
      prev.map((s) =>
        s.id === sessionId ? { ...s, model: next, provider_id: newProviderId } : s,
      ),
    );
    appendSystem(
      sessionId,
      `Model changed to ${providerChanged ? `${newLabel}, ` : ""}${next}. Applies from your next message.`,
    );
    api
      .agentSessionUpdateModel(sessionId, next, providerChanged ? newProviderId : undefined)
      .catch((err) => {
        setSessions((prev) =>
          prev.map((s) =>
            s.id === sessionId
              ? { ...s, model: cur.model, provider_id: cur.provider_id }
              : s,
          ),
        );
        appendSystem(sessionId, `Could not change the model: ${err}`);
      });
  }

  function onSend() {
    if (!sessionId || streaming || sessionProviderMissing) return;
    const text = composer.trim();
    const atts = agentAttachments;
    if (!text && atts.length === 0) return;
    const attLines = atts.map(formatAttachmentLine).join("\n");
    const wire = attLines ? attLines + (text ? `\n\n${text}` : "") : text;
    setComposer("");
    clearAgentAttachments();
    send(wire, { displayText: text, attachments: atts.length > 0 ? atts : undefined });
  }

  async function saveKey() {
    if (!selectedProvider) return;
    setKeyBusy(true);
    setKeyErr(null);
    try {
      // Persist the provider's existing non-secret config while attaching
      // the in-memory key. providerUpsert is the general path; it covers
      // the legacy Anthropic slot that agentSetKey also writes.
      await api.providerUpsert({
        id: selectedProvider.id,
        kind: selectedProvider.kind,
        name: selectedProvider.name,
        base_url: selectedProvider.base_url,
        default_model: selectedProvider.default_model,
        flags: selectedProvider.flags,
        api_key: keyDraft.trim(),
      });
      await api.providerTest(selectedProvider.id);
      setKeyDraft("");
      setKeyEditing(false);
      await refresh();
    } catch (e) {
      setKeyErr(String(e));
    } finally {
      setKeyBusy(false);
    }
  }

  async function onDelete(target: AgentSessionRow) {
    setDeleteConfirm(null);
    try {
      await api.agentSessionDelete(target.id);
    } catch (e) {
      appendSystem(currentRef.current, `Could not delete the chat: ${e}`);
      return;
    }
    removeSession(target.id);
    await refresh();
  }

  const tokenCount = cost
    ? cost.input_tokens + cost.output_tokens
    : usage.inputTokens + usage.outputTokens;

  return (
    <div className="flex flex-col h-full min-h-0 bg-bg-1">
      {/* Toolbar. Each row fits a 330px panel; the selectors share a line
          once there is room for both. */}
      <div className="flex flex-col gap-2 px-3 py-2 border-b border-bg-3 text-xs">
        <div className="flex items-center gap-2">
          <span className="text-fg-0 text-sm font-semibold mr-1">Arti</span>
          <button
            className="inline-flex items-center gap-1 px-2.5 py-1 whitespace-nowrap bg-accent/15 text-accent border border-accent/60 rounded hover:bg-accent/25 disabled:opacity-40"
            onClick={() => setNewSessionOpen(true)}
            disabled={providers.length === 0}
          >
            <PlusIcon />
            New chat
          </button>
          <div className="ml-auto flex items-center gap-2 text-fg-2">
            <DocsLink feature="arti" className="text-2xs" />
            <button
              onClick={() => setSettingsOpen(true)}
              className="p-1 rounded text-fg-2 hover:text-fg-0 hover:bg-bg-2"
              title="Arti settings"
              aria-label="Arti settings"
            >
              <GearIcon />
            </button>
            <button
              onClick={() => setAgentOpen(false)}
              className="p-1 rounded text-fg-2 hover:text-fg-0 hover:bg-bg-2"
              title="Close Arti (Cmd/Ctrl+J)"
              aria-label="Close Arti"
            >
              ✕
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <div
            className="flex flex-1 basis-[260px] min-w-0 items-stretch rounded border border-bg-3 bg-bg-2 overflow-hidden focus-within:border-accent"
            title={
              activeProject?.auth_doc_hash
                ? `Authorization document hash: ${activeProject.auth_doc_hash}`
                : "No authorization document"
            }
          >
            <span className="flex items-center px-2 text-fg-2 text-2xs" aria-hidden="true">
              Project
            </span>
            <select
              className="flex-1 min-w-0 bg-bg-2 text-fg-0 px-1 py-1 text-xs truncate outline-none border-l border-bg-3"
              value={activeProjectId}
              onChange={(e) => onPickProject(e.target.value)}
              aria-label="Project"
            >
              {engagements.length === 0 && <option value="ad-hoc">Ad-hoc</option>}
              {engagements.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.name}
                </option>
              ))}
              <option value="__new__">New project…</option>
            </select>
            {activeProject?.airgap && (
              <span
                className="flex items-center px-1.5 text-warn border-l border-bg-3 bg-warn/10 text-2xs font-medium"
                title="Models that are not on this computer are blocked for this project"
              >
                Airgap
              </span>
            )}
          </div>

          {sessions.length > 0 && (
            <div className="flex flex-1 basis-[260px] min-w-0 items-stretch rounded border border-bg-3 bg-bg-2 overflow-hidden focus-within:border-accent">
              <span className="flex items-center px-2 text-fg-2 text-2xs" aria-hidden="true">
                Chat
              </span>
              <select
                className="flex-1 min-w-0 bg-bg-2 text-fg-0 px-1 py-1 text-xs truncate outline-none border-l border-bg-3"
                value={sessionId ?? ""}
                onChange={(e) => {
                  const id = e.target.value;
                  if (id) selectSession(id);
                  else clearSession();
                }}
                aria-label="Chat"
              >
                <option value="">Select a chat</option>
                {sessions.map((s, idx) => {
                  const cst = s.cost_usd > 0 ? ` · $${s.cost_usd.toFixed(4)}` : "";
                  const name = s.label?.trim() || `Chat ${sessions.length - idx}`;
                  return (
                    <option key={s.id} value={s.id}>
                      {`${name} · ${s.model}${cst}`}
                    </option>
                  );
                })}
              </select>
              <button
                className="px-2 border-l border-bg-3 text-fg-2 hover:text-err hover:bg-err/10 disabled:opacity-30"
                onClick={() => activeSessionRow && setDeleteConfirm(activeSessionRow)}
                disabled={!activeSessionRow}
                title="Delete chat"
                aria-label="Delete chat"
              >
                <TrashIcon />
              </button>
            </div>
          )}
        </div>
      </div>

      {selectedProvider && (keyMissing || keyEditing) && (
        <div className="px-3 py-2 border-b border-bg-3 bg-bg-2/40 space-y-1.5">
          <p className="text-2xs text-fg-2">
            <span className="text-fg-1 font-medium">{selectedProvider.name}</span>
            {selectedProvider.has_key
              ? " has a key. Enter a new one to replace it."
              : " has no key."}{" "}
            Keys are kept in memory until Artemis closes.
          </p>
          <div className="flex gap-2">
            <input
              type="password"
              value={keyDraft}
              onChange={(e) => setKeyDraft(e.target.value)}
              placeholder="API key"
              aria-label="API key"
              className="flex-1 min-w-0 text-xs bg-bg-0 border border-bg-3 rounded px-2 h-7 font-mono text-fg-0 outline-none focus:border-accent"
            />
            <button
              onClick={saveKey}
              disabled={keyBusy || !keyDraft.trim()}
              className="px-3 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15 disabled:opacity-40"
            >
              {keyBusy ? "Checking…" : "Save key"}
            </button>
          </div>
          {keyErr && <p className="text-2xs text-err">{keyErr}</p>}
        </div>
      )}

      {activeSessionRow && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 border-b border-bg-3 bg-bg-1">
          <span
            className="flex-1 basis-[120px] min-w-0 text-fg-0 text-sm font-semibold truncate"
            title={activeSessionTitle}
          >
            {activeSessionTitle}
          </span>
          {(cost || tokenCount > 0) && <CostMeter cost={cost} tokens={tokenCount} />}
          {selectedProvider && (
            <button
              className="text-2xs text-fg-2 whitespace-nowrap hover:text-fg-0 hover:underline"
              onClick={() => setKeyEditing((v) => !v)}
              aria-expanded={keyMissing || keyEditing}
            >
              {selectedProvider.has_key ? "Change key" : "Set key"}
            </button>
          )}
          {engagements.length > 1 && (
            <label className="flex items-center gap-1 min-w-0 text-2xs text-fg-2">
              <span className="whitespace-nowrap">Move to</span>
              <select
                className="min-w-0 bg-bg-2 text-fg-0 px-1 py-0.5 text-2xs border border-bg-3 rounded max-w-[160px] truncate outline-none focus:border-accent"
                value={activeSessionRow.engagement_id ?? "ad-hoc"}
                onChange={(e) => onMoveChatToProject(e.target.value)}
                aria-label="Move chat to project"
              >
                {engagements.map((e) => (
                  <option key={e.id} value={e.id}>
                    {e.name}
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>
      )}

      {/* Transcript */}
      <div
        ref={scrollRef}
        onScroll={(e) => {
          const el = e.currentTarget;
          atBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
        }}
        className="flex-1 min-h-0 overflow-auto p-3 space-y-2 bg-bg-0"
      >
        {items.length === 0 && (
          <p className="text-fg-2 text-xs mt-2">
            {sessionId
              ? "Ask Arti to inspect traffic, replay requests, decode values, or run an attack. Arti asks before sending traffic."
              : "No chat selected."}
          </p>
        )}
        {items.map((it) => (
          <EntryRow
            key={it.id}
            item={it}
            renderMode={renderMode}
            onToggleRender={setRenderOverride}
            onJump={jumpToSource}
          />
        ))}
        {error && (
          <div className="text-2xs text-err border border-err/40 rounded px-2 py-1 break-words" role="alert">
            {error}
          </div>
        )}
      </div>

      {/* Composer */}
      <div className="border-t border-bg-3 p-2 flex flex-col gap-2">
        {sessionProviderMissing && (
          <div className="text-2xs px-2 py-1 rounded border border-warn/60 bg-warn/10 text-warn" role="alert">
            This chat's provider was removed. Choose another model to continue.
          </div>
        )}
        {agentAttachments.length > 0 && (
          <div className="flex flex-wrap gap-1">
            {agentAttachments.map((a) => (
              <AttachmentChip key={a.key} a={a} onRemove={() => removeAgentAttachment(a.key)} />
            ))}
          </div>
        )}
        <textarea
          value={composer}
          onChange={(e) => setComposer(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              onSend();
            }
          }}
          placeholder={sessionId ? "Ask Arti" : "Select or start a chat"}
          aria-label="Message"
          title="Enter to send, Shift+Enter for a new line"
          rows={3}
          disabled={!sessionId}
          className="w-full text-xs bg-bg-2 border border-bg-3 rounded p-2 resize-none font-mono text-fg-0 outline-none focus:border-accent disabled:opacity-50"
        />
        <div className="flex items-center gap-2">
          <ModelPicker
            providers={providers}
            modelsByProvider={modelsByProvider}
            hasActiveSession={!!sessionId}
            currentProviderId={providerId}
            currentModel={model}
            onChange={onModelChange}
          />
          {streaming ? (
            <button
              onClick={cancel}
              className="ml-auto px-4 h-7 text-xs text-err border border-err/60 rounded hover:bg-err/15"
            >
              Stop
            </button>
          ) : (
            <button
              onClick={onSend}
              disabled={
                !sessionId ||
                sessionProviderMissing ||
                (!composer.trim() && agentAttachments.length === 0)
              }
              className="ml-auto px-4 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15 disabled:opacity-40"
            >
              Send
            </button>
          )}
        </div>
      </div>

      <AgentSettingsModal
        open={settingsOpen}
        sessionId={sessionId}
        activeProjectId={activeProjectId}
        activeProjectName={activeProjectName}
        onClose={() => setSettingsOpen(false)}
      />
      <NewEngagementModal
        open={newProjectOpen}
        onClose={() => setNewProjectOpen(false)}
        onCreated={onProjectCreated}
      />
      <NewSessionModal
        open={newSessionOpen}
        providers={providers}
        defaultProviderId={providerId || null}
        projectName={activeProjectName}
        onClose={() => setNewSessionOpen(false)}
        onCreate={createSessionFromModal}
      />
      <ConfirmDialog
        open={deleteConfirm != null}
        title="Delete chat"
        message={
          <>
            Delete this chat and its messages?{" "}
            <span className="text-fg-2">This can't be undone.</span>
          </>
        }
        confirmLabel="Delete"
        destructive
        onConfirm={() => deleteConfirm && onDelete(deleteConfirm)}
        onCancel={() => setDeleteConfirm(null)}
      />
    </div>
  );
}

// --- Transcript entry --------------------------------------------------------

function EntryRow({
  item,
  renderMode,
  onToggleRender,
  onJump,
}: {
  item: TranscriptItem;
  renderMode: RenderMode;
  onToggleRender: (id: string, mode: RenderMode) => void;
  onJump: (a: AgentAttachment) => void;
}) {
  if (item.kind === "user") {
    return (
      <div className="text-xs rounded px-2 py-1.5 bg-bg-2 text-fg-0">
        {item.attachments && item.attachments.length > 0 && (
          <div className="flex flex-wrap gap-1 mb-1.5">
            {item.attachments.map((a) => (
              <AttachmentChip key={a.key} a={a} onJump={() => onJump(a)} />
            ))}
          </div>
        )}
        {item.text && <div className="whitespace-pre-wrap break-words">{item.text}</div>}
      </div>
    );
  }
  if (item.kind === "assistant") {
    const effective: RenderMode = item.renderOverride ?? renderMode;
    return (
      <div className="relative text-xs text-fg-1 pl-1 pr-9 break-words">
        {effective === "markdown" ? (
          <Markdown text={item.text} />
        ) : (
          <pre className="whitespace-pre-wrap break-words font-mono text-2xs">{item.text}</pre>
        )}
        <button
          onClick={() => onToggleRender(item.id, effective === "markdown" ? "plain" : "markdown")}
          className={clsx(
            "absolute top-0 right-0 text-2xs hover:text-fg-0 px-1 rounded",
            effective === "plain" ? "text-accent" : "text-fg-2",
          )}
          title={effective === "markdown" ? "Show raw text" : "Show formatted text"}
          aria-pressed={effective === "plain"}
        >
          Raw
        </button>
      </div>
    );
  }
  if (item.kind === "thinking") {
    return (
      <div className="text-2xs text-fg-2 italic px-2 border-l-2 border-bg-3 whitespace-pre-wrap">
        {item.text}
      </div>
    );
  }
  if (item.kind === "system") {
    return <div className="text-2xs text-fg-2 italic px-2">{item.text}</div>;
  }
  // tool
  return <ToolCallCard tool={item} />;
}

function chipFace(a: AgentAttachment): { text: string; title: string } {
  switch (a.kind) {
    case "exchange": {
      const status = a.status_code != null ? ` ${a.status_code}` : "";
      const path = a.path.length > 24 ? a.path.slice(0, 24) + "…" : a.path;
      return {
        text: `${a.method} ${a.host}${path}${status}`,
        title: `${a.scheme}://${a.host}${a.path}${status}`,
      };
    }
    case "finding":
      return {
        text: `${a.severity} · ${a.title || a.finding_id}`,
        title: `finding ${a.finding_id}${a.title ? ` — ${a.title}` : ""}`,
      };
    case "url":
      return {
        text: a.method ? `${a.method} ${a.url}` : a.url,
        title: a.url,
      };
  }
}

function AttachmentChip({
  a,
  onRemove,
  onJump,
}: {
  a: AgentAttachment;
  onRemove?: () => void;
  onJump?: () => void;
}) {
  const { text, title } = chipFace(a);
  return (
    <span
      className="inline-flex items-center gap-1 px-1.5 py-0.5 bg-bg-1 border border-bg-3 rounded text-2xs font-mono max-w-full"
      title={title}
    >
      <button
        onClick={onJump}
        className={clsx(
          "truncate",
          onJump ? "text-fg-0 hover:underline" : "text-fg-1 cursor-default",
        )}
        disabled={!onJump}
      >
        {text}
      </button>
      {onRemove && (
        <button
          onClick={onRemove}
          className="text-fg-2 hover:text-err shrink-0"
          title="Remove attachment"
          aria-label="Remove attachment"
        >
          ×
        </button>
      )}
    </span>
  );
}

// --- Cost meter --------------------------------------------------------------

function CostMeter({ cost, tokens }: { cost: CostSnapshot | null; tokens: number }) {
  if (!cost) {
    return (
      <span className="text-2xs font-mono" title="Tokens used in this chat">
        {tokens.toLocaleString()} tokens
      </span>
    );
  }
  const used = cost.total_cost_usd;
  if (cost.max_cost_usd != null && cost.max_cost_usd > 0) {
    const pct = Math.min(100, Math.round((used / cost.max_cost_usd) * 100));
    return (
      <span
        className="text-2xs font-mono leading-tight text-right"
        title={`${tokens.toLocaleString()} tokens`}
      >
        ${used.toFixed(4)} / ${cost.max_cost_usd.toFixed(2)} ({pct}%)
      </span>
    );
  }
  return (
    <span className="text-2xs font-mono" title={`${tokens.toLocaleString()} tokens`}>
      ${used.toFixed(4)}
    </span>
  );
}

// --- Model picker ------------------------------------------------------------

function ModelPicker({
  providers,
  modelsByProvider,
  hasActiveSession,
  currentProviderId,
  currentModel,
  onChange,
}: {
  providers: ProviderInfo[];
  modelsByProvider: Record<string, string[] | null>;
  hasActiveSession: boolean;
  currentProviderId: string;
  currentModel: string;
  onChange: (providerId: string, model: string) => void;
}) {
  const title = hasActiveSession
    ? "Model for this chat. Changes apply from your next message."
    : "Model for the next new chat";

  type Opt = { providerId: string; providerLabel: string; model: string };
  const options: Opt[] = [];
  for (const p of providers) {
    const list = modelsByProvider[p.id];
    if (list && list.length > 0) {
      for (const m of list) options.push({ providerId: p.id, providerLabel: p.name, model: m });
      if (p.default_model && !list.includes(p.default_model)) {
        options.push({ providerId: p.id, providerLabel: p.name, model: p.default_model });
      }
    } else if (p.default_model) {
      options.push({ providerId: p.id, providerLabel: p.name, model: p.default_model });
    }
  }
  if (
    currentModel &&
    !options.some((o) => o.providerId === currentProviderId && o.model === currentModel)
  ) {
    const provLabel = providers.find((p) => p.id === currentProviderId)?.name ?? currentProviderId;
    options.push({ providerId: currentProviderId, providerLabel: provLabel, model: currentModel });
  }

  if (options.length === 0) {
    return (
      <input
        className="px-2 h-7 text-2xs font-mono bg-bg-2 text-fg-0 border border-bg-3 rounded flex-1 min-w-0 outline-none placeholder:text-fg-2"
        value={currentModel}
        onChange={(e) => onChange(currentProviderId, e.target.value)}
        placeholder="Model ID"
        aria-label="Model"
        title="No model list available. Enter the model ID."
      />
    );
  }

  const grouped = new Map<string, Opt[]>();
  for (const o of options) {
    if (!grouped.has(o.providerLabel)) grouped.set(o.providerLabel, []);
    grouped.get(o.providerLabel)!.push(o);
  }

  return (
    <select
      className="px-2 h-7 text-2xs font-mono bg-bg-2 text-fg-0 border border-bg-3 rounded flex-1 min-w-0 max-w-[280px] truncate outline-none focus:border-accent"
      value={`${currentProviderId}::${currentModel}`}
      onChange={(e) => {
        const sep = e.target.value.indexOf("::");
        if (sep < 0) return;
        onChange(e.target.value.slice(0, sep), e.target.value.slice(sep + 2));
      }}
      title={title}
      aria-label="Model"
    >
      {Array.from(grouped.entries()).map(([provLabel, opts]) => (
        <optgroup key={provLabel} label={provLabel}>
          {opts.map((o) => (
            <option key={`${o.providerId}::${o.model}`} value={`${o.providerId}::${o.model}`}>
              {o.model}
            </option>
          ))}
        </optgroup>
      ))}
    </select>
  );
}

// --- Inline icons ------------------------------------------------------------

function TrashIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M2.5 4h11" />
      <path d="M5.5 4V2.5h5V4" />
      <path d="M4 4l1 10h6l1-10" />
      <path d="M6.5 7v5M9.5 7v5" />
    </svg>
  );
}

function PlusIcon() {
  return (
    <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
      <path d="M8 3v10M3 8h10" />
    </svg>
  );
}

function GearIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="8" cy="8" r="2.25" />
      <path d="M8 1.5v1.8M8 12.7v1.8M1.5 8h1.8M12.7 8h1.8M3.05 3.05l1.27 1.27M11.68 11.68l1.27 1.27M3.05 12.95l1.27-1.27M11.68 4.32l1.27-1.27" />
    </svg>
  );
}
