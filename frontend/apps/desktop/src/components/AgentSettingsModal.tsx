// All localStorage access is wrapped in try/catch; a private window or
// blocked site data must not break the modal.

import { useEffect, useState } from "react";
import clsx from "clsx";
import { api, type AgentToolInfo, type AuditActionRow, type AuditVerify } from "../ipc";
import { ConfirmDialog } from "./ConfirmDialog";
import { formatDateTime } from "../lib/time";
import { Dialog } from "./Dialog";

const LS_GLOBAL_PROMPT = "artemis.agent.systemPromptDefault";
const LS_RENDER_MODE = "artemis.agent.renderMode";
const LS_DEFAULT_MAX_TOKENS = "artemis.agent.defaultMaxTokens";
const LS_DEFAULT_MAX_USD = "artemis.agent.defaultMaxUsd";

// Fallback budget caps for new sessions.
export const FALLBACK_MAX_TOKENS = 100_000;
export const FALLBACK_MAX_USD = 5.0;

export type RenderMode = "markdown" | "plain";

export const AGENT_RENDER_MODE_EVENT = "artemis:agent-render-mode-changed";

export function loadRenderMode(): RenderMode {
  if (typeof window === "undefined") return "markdown";
  try {
    return window.localStorage.getItem(LS_RENDER_MODE) === "plain"
      ? "plain"
      : "markdown";
  } catch {
    return "markdown";
  }
}

export function loadGlobalPromptOverride(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const v = window.localStorage.getItem(LS_GLOBAL_PROMPT);
    return v && v.length > 0 ? v : null;
  } catch {
    return null;
  }
}

export function loadDefaultMaxTokens(): number {
  if (typeof window === "undefined") return FALLBACK_MAX_TOKENS;
  try {
    const raw = window.localStorage.getItem(LS_DEFAULT_MAX_TOKENS);
    const n = raw == null ? NaN : Number(raw);
    return Number.isFinite(n) && n > 0 ? n : FALLBACK_MAX_TOKENS;
  } catch {
    return FALLBACK_MAX_TOKENS;
  }
}

export function loadDefaultMaxUsd(): number {
  if (typeof window === "undefined") return FALLBACK_MAX_USD;
  try {
    const raw = window.localStorage.getItem(LS_DEFAULT_MAX_USD);
    const n = raw == null ? NaN : Number(raw);
    return Number.isFinite(n) && n > 0 ? n : FALLBACK_MAX_USD;
  } catch {
    return FALLBACK_MAX_USD;
  }
}

function saveLs(key: string, value: string | null) {
  try {
    if (value == null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    /* ignore */
  }
}

type Status = { tone: "ok" | "warn" | "error"; text: string } | null;

export function AgentSettingsModal({
  open,
  sessionId,
  activeProjectId,
  activeProjectName,
  onClose,
}: {
  open: boolean;
  /// Active session id, if any. When null, prompt + caps edits can only
  /// target the global defaults — there's no session to attach to.
  sessionId: string | null;
  /// The active project (engagement id) whose preferences the "project"
  /// preference box edits. Defaults to the seeded "ad-hoc".
  activeProjectId: string;
  activeProjectName: string;
  onClose: () => void;
}) {
  const [defaultPrompt, setDefaultPrompt] = useState("");
  const [globalOverride, setGlobalOverride] = useState<string | null>(null);
  const [sessionOverride, setSessionOverride] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [scope, setScope] = useState<"session" | "global">("session");
  const [renderMode, setRenderMode] = useState<RenderMode>(loadRenderMode());
  const [maxTokens, setMaxTokens] = useState(String(loadDefaultMaxTokens()));
  const [maxUsd, setMaxUsd] = useState(String(loadDefaultMaxUsd()));
  const [budgetScope, setBudgetScope] = useState<"session" | "global">(
    sessionId ? "session" : "global",
  );
  const [airgap, setAirgap] = useState(false);
  const [tools, setTools] = useState<AgentToolInfo[]>([]);
  const [resetConfirm, setResetConfirm] = useState(false);
  const [status, setStatus] = useState<Status>(null);
  const [audit, setAudit] = useState<AuditActionRow[]>([]);
  const [verify, setVerify] = useState<AuditVerify | null>(null);
  const [verifying, setVerifying] = useState(false);

  // Empty string = cleared scope. `null` baseline = not yet loaded.
  const [userPrefBase, setUserPrefBase] = useState<string | null>(null);
  const [userPrefDraft, setUserPrefDraft] = useState("");
  const [projPrefBase, setProjPrefBase] = useState<string | null>(null);
  const [projPrefDraft, setProjPrefDraft] = useState("");
  const [userPrefSaving, setUserPrefSaving] = useState(false);
  const [projPrefSaving, setProjPrefSaving] = useState(false);
  const [workingNotes, setWorkingNotes] = useState<number | null>(null);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setStatus(null);
    setRenderMode(loadRenderMode());
    const g = loadGlobalPromptOverride();
    setGlobalOverride(g);
    setScope(sessionId ? "session" : "global");
    setBudgetScope(sessionId ? "session" : "global");
    setMaxTokens(String(loadDefaultMaxTokens()));
    setMaxUsd(String(loadDefaultMaxUsd()));
    if (!api.inTauri) return;
    api
      .agentDefaultSystemPrompt()
      .then((p) => !cancelled && setDefaultPrompt(p))
      .catch(() => {});
    api
      .agentToolsList()
      .then((t) => !cancelled && setTools([...t].sort((a, b) => a.name.localeCompare(b.name))))
      .catch(() => {});
    setVerify(null);
    setAirgap(false);
    if (sessionId) {
      api
        .agentListSessions()
        .then((rows) => {
          const row = rows.find((r) => r.id === sessionId);
          if (cancelled || !row) return;
          setAirgap(row.airgap);
          if (row.max_output) setMaxTokens(String(row.max_output));
          if (row.max_cost_usd) setMaxUsd(String(row.max_cost_usd));
        })
        .catch(() => {});
      api
        .agentSessionGetSystemPrompt(sessionId)
        .then((p) => !cancelled && setSessionOverride(p))
        .catch(() => {});
      api
        .agentAuditList(sessionId)
        .then((rows) => !cancelled && setAudit(rows))
        .catch(() => !cancelled && setAudit([]));
      api
        .agentMemoryQuery(sessionId)
        .then((rows) => !cancelled && setWorkingNotes(rows.length))
        .catch(() => !cancelled && setWorkingNotes(null));
    } else {
      setSessionOverride(null);
      setAudit([]);
      setWorkingNotes(null);
    }
    api
      .preferencesGet("user")
      .then((p) => {
        if (cancelled) return;
        setUserPrefBase(p ?? "");
        setUserPrefDraft(p ?? "");
      })
      .catch(() => {});
    api
      .preferencesGet(activeProjectId)
      .then((p) => {
        if (cancelled) return;
        setProjPrefBase(p ?? "");
        setProjPrefDraft(p ?? "");
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, sessionId, activeProjectId]);

  // Seed the editor with the most-specific live value for the scope.
  useEffect(() => {
    if (!open) return;
    if (scope === "session") {
      setDraft(sessionOverride ?? defaultPrompt);
    } else {
      setDraft(globalOverride ?? defaultPrompt);
    }
  }, [open, scope, sessionOverride, globalOverride, defaultPrompt]);

  if (!open) return null;

  const hasGlobalOverride = globalOverride != null && globalOverride !== "";
  const hasSessionOverride = sessionOverride != null && sessionOverride !== "";

  async function savePrompt() {
    if (scope === "session") {
      if (!sessionId) {
        setStatus({
          tone: "warn",
          text: "No chat selected. Choose a chat, or save as the default for new chats.",
        });
        return;
      }
      try {
        await api.agentSessionSetSystemPrompt(sessionId, draft);
        setSessionOverride(draft.trim() || null);
        setStatus({ tone: "ok", text: "Saved. Applies from your next message in this chat." });
      } catch (e) {
        setStatus({ tone: "error", text: `Could not save: ${e}` });
      }
    } else {
      saveLs(LS_GLOBAL_PROMPT, draft);
      setGlobalOverride(draft);
      setStatus({
        tone: "ok",
        text: "Saved as the default for new chats. Existing chats are unchanged.",
      });
    }
  }

  async function performReset() {
    setResetConfirm(false);
    saveLs(LS_GLOBAL_PROMPT, null);
    setGlobalOverride(null);
    if (sessionId) {
      try {
        await api.agentSessionSetSystemPrompt(sessionId, null);
        setSessionOverride(null);
      } catch (e) {
        setStatus({ tone: "error", text: `Could not reset the prompt for this chat: ${e}` });
        return;
      }
    }
    setDraft(defaultPrompt);
    setStatus({ tone: "ok", text: "Reset to the built-in default prompt." });
  }

  function changeRenderMode(m: RenderMode) {
    setRenderMode(m);
    saveLs(LS_RENDER_MODE, m);
    // Nudge any mounted drawer to re-render bubbles without a reload.
    try {
      window.dispatchEvent(new CustomEvent(AGENT_RENDER_MODE_EVENT));
    } catch {
      /* ignore */
    }
  }

  async function saveBudget() {
    const t = Number(maxTokens);
    const u = Number(maxUsd);
    if (!Number.isFinite(t) || t <= 0 || !Number.isFinite(u) || u <= 0) {
      setStatus({
        tone: "warn",
        text: "Max output tokens and max cost must be greater than zero.",
      });
      return;
    }
    if (budgetScope === "session" && sessionId) {
      try {
        await api.agentSessionUpdateCaps(sessionId, {
          max_output: Math.round(t),
          max_cost_usd: u,
        });
        setStatus({ tone: "ok", text: "Budget saved for this chat." });
      } catch (e) {
        setStatus({ tone: "error", text: `Could not save the budget: ${e}` });
      }
    } else {
      saveLs(LS_DEFAULT_MAX_TOKENS, String(Math.round(t)));
      saveLs(LS_DEFAULT_MAX_USD, String(u));
      setStatus({ tone: "ok", text: "Default budget saved for new chats." });
    }
  }

  async function runVerify() {
    if (!sessionId) return;
    setVerifying(true);
    try {
      // Re-pull the chain first so the table reflects the latest actions,
      // then verify it.
      const [rows, v] = await Promise.all([
        api.agentAuditList(sessionId),
        api.agentAuditVerify(sessionId),
      ]);
      setAudit(rows);
      setVerify(v);
    } catch (e) {
      setStatus({ tone: "error", text: `Could not check the action log: ${e}` });
    } finally {
      setVerifying(false);
    }
  }

  // Save one preference scope. Empty / whitespace-only content clears it
  // server-side; we normalise the baseline the same way so the "saved"
  // state settles immediately after a clear.
  async function saveUserPref() {
    setUserPrefSaving(true);
    try {
      await api.preferencesSet("user", userPrefDraft);
      setUserPrefBase(userPrefDraft);
      setStatus({
        tone: "ok",
        text: "Saved. Applies from your next message in every chat.",
      });
    } catch (e) {
      setStatus({ tone: "error", text: `Could not save preferences: ${e}` });
    } finally {
      setUserPrefSaving(false);
    }
  }

  async function saveProjPref() {
    setProjPrefSaving(true);
    try {
      await api.preferencesSet(activeProjectId, projPrefDraft);
      setProjPrefBase(projPrefDraft);
      setStatus({
        tone: "ok",
        text: `Saved. Applies from your next message in ${activeProjectName}.`,
      });
    } catch (e) {
      setStatus({ tone: "error", text: `Could not save project preferences: ${e}` });
    } finally {
      setProjPrefSaving(false);
    }
  }

  const userPrefDirty = userPrefBase != null && userPrefDraft !== userPrefBase;
  const projPrefDirty = projPrefBase != null && projPrefDraft !== projPrefBase;

  return (
    <>
      <Dialog labelledBy="arti-settings-title" onClose={onClose} className="w-[min(820px,95vw)]">
        <div className="px-4 py-3 border-b border-bg-3 flex items-center gap-3">
          <h2 id="arti-settings-title" className="text-fg-0 text-sm font-semibold">
            Arti settings
          </h2>
          {/* In place of the subtitle, so a message does not move the page. */}
          {status ? (
            <span
              role="status"
              className={clsx(
                "min-w-0 text-2xs break-words",
                status.tone === "ok"
                  ? "text-ok"
                  : status.tone === "warn"
                    ? "text-warn"
                    : "text-err",
              )}
            >
              {status.text}
            </span>
          ) : (
            <span className="text-2xs text-fg-2">
              {hasGlobalOverride ? "Custom default prompt" : "Built-in prompt"}
              {hasSessionOverride ? " · custom prompt in this chat" : ""}
            </span>
          )}
          <button
            className="ml-auto text-fg-2 hover:text-fg-0 text-sm"
            onClick={onClose}
            aria-label="Close"
          >
            ✕
          </button>
        </div>

        <div className="px-4 py-3 overflow-auto space-y-4">
          {/* System prompt */}
          <section className="space-y-2">
            <div className="flex items-center gap-3 flex-wrap">
              <h3 className="text-xs uppercase tracking-wide text-fg-2">System prompt</h3>
              <div className="flex items-center gap-3 text-xs">
                <label className="flex items-center gap-1">
                  <input
                    type="radio"
                    name="prompt-scope"
                    checked={scope === "session"}
                    onChange={() => setScope("session")}
                    disabled={!sessionId}
                  />
                  This chat
                </label>
                <label className="flex items-center gap-1">
                  <input
                    type="radio"
                    name="prompt-scope"
                    checked={scope === "global"}
                    onChange={() => setScope("global")}
                  />
                  Default for new chats
                </label>
              </div>
            </div>
            <textarea
              value={draft}
              aria-label="System prompt"
              onChange={(e) => setDraft(e.target.value)}
              spellCheck={false}
              className="w-full h-56 bg-bg-0 text-fg-0 border border-bg-3 rounded p-2 text-xs font-mono resize-vertical focus:outline-none focus:border-accent"
            />
            <div className="flex items-center gap-2 text-2xs text-fg-2">
              <button
                className="px-2 py-1 bg-bg-2 border border-bg-3 rounded hover:text-fg-0"
                onClick={() => setDraft(defaultPrompt)}
                title="Replace the editor text. Nothing is saved."
              >
                Load built-in prompt
              </button>
              <button
                className="px-2 py-1 bg-err/15 text-err border border-err/60 rounded hover:bg-err/25"
                onClick={() => (hasGlobalOverride || hasSessionOverride ? setResetConfirm(true) : performReset())}
                title="Clear the saved default and the prompt for this chat"
              >
                Reset to built-in
              </button>
              <span className="ml-auto">{draft.length.toLocaleString()} characters</span>
            </div>
            <div className="flex justify-end gap-2">
              <button
                className="px-3 h-7 text-xs text-fg-1 bg-bg-2 border border-bg-3 rounded hover:text-fg-0"
                onClick={onClose}
              >
                Close
              </button>
              <button
                className="px-3 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15"
                onClick={savePrompt}
              >
                Save prompt
              </button>
            </div>
          </section>

          {/* Memory & preferences */}
          <section className="space-y-3 border-t border-bg-3 pt-3">
            <h3 className="text-xs uppercase tracking-wide text-fg-2">
              Memory &amp; preferences
            </h3>
            <p className="text-2xs text-fg-2">
              Standing instructions, applied from your next message.
              {workingNotes != null && ` Arti has saved ${workingNotes} notes of its own in this chat.`}
            </p>

            {/* Global (user) preferences */}
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="text-2xs font-medium text-fg-1">
                  Your preferences (all projects)
                </span>
                <span
                  className={clsx(
                    "text-2xs ml-auto",
                    userPrefDirty ? "text-warn" : "text-fg-2",
                  )}
                >
                  {userPrefBase == null
                    ? "Loading…"
                    : userPrefDirty
                      ? "Unsaved changes"
                      : "Saved"}
                </span>
              </div>
              <textarea
                value={userPrefDraft}
                aria-label="Your preferences"
                onChange={(e) => setUserPrefDraft(e.target.value)}
                spellCheck={false}
                placeholder="e.g. Always summarise findings as a numbered list. Prefer curl over httpie in examples."
                className="w-full h-24 bg-bg-0 text-fg-0 border border-bg-3 rounded p-2 text-xs font-mono resize-vertical outline-none focus:border-accent placeholder:text-fg-2"
              />
              <div className="flex justify-end">
                <button
                  className="px-3 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15 disabled:opacity-40"
                  onClick={saveUserPref}
                  disabled={userPrefBase == null || !userPrefDirty || userPrefSaving}
                >
                  {userPrefSaving ? "Saving…" : "Save"}
                </button>
              </div>
            </div>

            {/* Project preferences */}
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="text-2xs font-medium text-fg-1">
                  Project preferences ({activeProjectName})
                </span>
                <span
                  className={clsx(
                    "text-2xs ml-auto",
                    projPrefDirty ? "text-warn" : "text-fg-2",
                  )}
                >
                  {projPrefBase == null
                    ? "Loading…"
                    : projPrefDirty
                      ? "Unsaved changes"
                      : "Saved"}
                </span>
              </div>
              <textarea
                value={projPrefDraft}
                aria-label="Project preferences"
                onChange={(e) => setProjPrefDraft(e.target.value)}
                spellCheck={false}
                placeholder="e.g. Scope is *.acme.test only. Treat the staging admin panel as out of bounds."
                className="w-full h-24 bg-bg-0 text-fg-0 border border-bg-3 rounded p-2 text-xs font-mono resize-vertical outline-none focus:border-accent placeholder:text-fg-2"
              />
              <div className="flex justify-end">
                <button
                  className="px-3 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15 disabled:opacity-40"
                  onClick={saveProjPref}
                  disabled={projPrefBase == null || !projPrefDirty || projPrefSaving}
                >
                  {projPrefSaving ? "Saving…" : "Save"}
                </button>
              </div>
            </div>
          </section>

          {/* Rendering */}
          <section className="space-y-2 border-t border-bg-3 pt-3">
            <h3 className="text-xs uppercase tracking-wide text-fg-2">Rendering</h3>
            <div className="flex items-center gap-3 text-xs">
              <label className="flex items-center gap-1">
                <input
                  type="radio"
                  name="render-mode"
                  checked={renderMode === "markdown"}
                  onChange={() => changeRenderMode("markdown")}
                />
                Markdown
              </label>
              <label className="flex items-center gap-1">
                <input
                  type="radio"
                  name="render-mode"
                  checked={renderMode === "plain"}
                  onChange={() => changeRenderMode("plain")}
                />
                Plain text
              </label>
            </div>
          </section>

          {/* Budget + airgap */}
          <section className="space-y-2 border-t border-bg-3 pt-3">
            <div className="flex items-center gap-3 flex-wrap">
              <h3 className="text-xs uppercase tracking-wide text-fg-2">Budget caps</h3>
              <div className="flex items-center gap-3 text-xs">
                <label className="flex items-center gap-1">
                  <input
                    type="radio"
                    name="budget-scope"
                    checked={budgetScope === "session"}
                    onChange={() => setBudgetScope("session")}
                    disabled={!sessionId}
                  />
                  This chat
                </label>
                <label className="flex items-center gap-1">
                  <input
                    type="radio"
                    name="budget-scope"
                    checked={budgetScope === "global"}
                    onChange={() => setBudgetScope("global")}
                  />
                  Default for new chats
                </label>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <label className="flex items-center gap-2">
                <span className="text-fg-2">Max output tokens</span>
                <input
                  type="number"
                  min={100}
                  step={1000}
                  value={maxTokens}
                  onChange={(e) => setMaxTokens(e.target.value)}
                  className="bg-bg-0 border border-bg-3 rounded p-1 w-32 text-fg-0 outline-none focus:border-accent"
                />
              </label>
              <label className="flex items-center gap-2">
                <span className="text-fg-2">Max cost (USD)</span>
                <input
                  type="number"
                  min={0}
                  step={0.5}
                  value={maxUsd}
                  onChange={(e) => setMaxUsd(e.target.value)}
                  className="bg-bg-0 border border-bg-3 rounded p-1 w-24 text-fg-0 outline-none focus:border-accent"
                />
              </label>
              <button
                className="px-2 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15"
                onClick={saveBudget}
              >
                Save budget
              </button>
            </div>
            <label className="flex items-center gap-2 text-xs pt-1">
              <input
                type="checkbox"
                checked={airgap}
                disabled={!sessionId}
                onChange={async (e) => {
                  const next = e.target.checked;
                  setAirgap(next);
                  if (!sessionId) return;
                  try {
                    await api.agentSessionUpdateCaps(sessionId, { airgap: next });
                    setStatus({
                      tone: "ok",
                      text: next ? "Airgap on for this chat." : "Airgap off for this chat.",
                    });
                  } catch (err) {
                    setAirgap(!next);
                    setStatus({ tone: "error", text: `Could not change airgap: ${err}` });
                  }
                }}
              />
              Airgap: block models that are not on this computer
              {!sessionId && <span className="text-fg-2">(select a chat first)</span>}
            </label>
          </section>

          {/* Tool catalogue */}
          <section className="space-y-2 border-t border-bg-3 pt-3">
            <h3 className="text-xs uppercase tracking-wide text-fg-2">
              Tools <span className="text-fg-2 normal-case">({tools.length})</span>
            </h3>
            <div className="border border-bg-3 rounded divide-y divide-bg-3 max-h-56 overflow-auto">
              {tools.length === 0 && (
                <div className="px-2 py-2 text-2xs text-fg-2">No tools available.</div>
              )}
              {tools.map((t) => (
                <div key={t.name} className="px-2 py-1.5 flex items-start gap-2">
                  <span className="font-mono text-2xs text-fg-0 shrink-0">{t.name}</span>
                  <TierPill tier={t.tier} />
                  <span className="text-2xs text-fg-2">{t.description}</span>
                </div>
              ))}
            </div>
          </section>

          {/* Audit chain */}
          <section className="space-y-2 border-t border-bg-3 pt-3">
            <div className="flex items-center gap-3 flex-wrap">
              <h3 className="text-xs uppercase tracking-wide text-fg-2">
                Action log{" "}
                <span className="text-fg-2 normal-case">({audit.length})</span>
              </h3>
              <div className="flex items-center gap-2 ml-auto">
                {verify && (
                  <span
                    className={clsx(
                      "text-2xs px-1.5 py-0.5 rounded border",
                      verify.ok
                        ? "text-ok border-ok/60 bg-ok/10"
                        : verify.unverifiable
                          ? "text-warn border-warn/60 bg-warn/10"
                          : "text-err border-err/60 bg-err/10",
                    )}
                    role="status"
                  >
                    {verify.ok
                      ? "Intact"
                      : verify.unverifiable
                        ? "Cannot verify"
                        : `Altered${
                            verify.broken_seq != null ? ` at #${verify.broken_seq}` : ""
                          }`}
                  </span>
                )}
                <button
                  className="px-2 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15 disabled:opacity-40"
                  onClick={runVerify}
                  disabled={!sessionId || verifying}
                  title="Check that no recorded action was changed or removed"
                >
                  {verifying ? "Verifying…" : "Verify integrity"}
                </button>
              </div>
            </div>
            <p className="text-2xs text-fg-2">
              {verify?.unverifiable
                ? "Some actions were not recorded with this workspace's audit key. This is expected after importing a workspace."
                : "Every tool call in this chat, in a tamper-evident log."}
            </p>
            <div className="border border-bg-3 rounded max-h-56 overflow-auto">
              {!sessionId ? (
                <div className="px-2 py-2 text-2xs text-fg-2">
                  No chat selected.
                </div>
              ) : audit.length === 0 ? (
                <div className="px-2 py-2 text-2xs text-fg-2">
                  No actions recorded yet.
                </div>
              ) : (
                <table className="w-full text-2xs">
                  <thead className="text-fg-2 bg-bg-2/60 sticky top-0">
                    <tr className="text-left">
                      <th className="px-2 py-1 font-medium">#</th>
                      <th className="px-2 py-1 font-medium">Tool</th>
                      <th className="px-2 py-1 font-medium">Outcome</th>
                      <th className="px-2 py-1 font-medium">Time</th>
                      <th className="px-2 py-1 font-medium">Hash</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-bg-3">
                    {audit.map((a) => {
                      const broken = verify && !verify.ok && verify.broken_seq === a.seq;
                      return (
                        <tr
                          key={a.seq}
                          className={clsx(broken && "bg-err/10")}
                        >
                          <td className="px-2 py-1 font-mono text-fg-2">{a.seq}</td>
                          <td className="px-2 py-1 font-mono text-fg-0">{a.tool}</td>
                          <td
                            className={clsx(
                              "px-2 py-1",
                              a.outcome === "ok" ? "text-ok" : "text-err",
                            )}
                          >
                            {a.outcome}
                          </td>
                          <td className="px-2 py-1 font-mono text-fg-2">{formatDateTime(a.created_at)}</td>
                          <td
                            className="px-2 py-1 font-mono text-fg-2"
                            title={a.this_hash}
                          >
                            {a.this_hash.slice(0, 12)}…
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </section>
        </div>
      </Dialog>

      <ConfirmDialog
        open={resetConfirm}
        title="Reset prompt?"
        message={
          <>
            This deletes your custom default prompt and the custom prompt for this chat.{" "}
            <span className="text-fg-2">This can't be undone.</span>
          </>
        }
        confirmLabel="Reset prompt"
        destructive
        onConfirm={performReset}
        onCancel={() => setResetConfirm(false)}
      />
    </>
  );
}

function TierPill({ tier }: { tier: string }) {
  const cls =
    tier === "critical" || tier === "high"
      ? "text-err border-err/60"
      : tier === "medium"
        ? "text-warn border-warn/60"
        : "text-ok border-ok/60";
  return (
    <span
      className={clsx(
        "px-1 border rounded uppercase tracking-wide text-[0.6rem] shrink-0",
        cls,
      )}
    >
      {tier}
    </span>
  );
}
