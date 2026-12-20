import { useEffect, useMemo, useState } from "react";
import clsx from "clsx";
import {
  sessionsApi,
  type Cookie,
  type MacroSummary,
  type SessionRule,
  type SessionRuleInput,
  type SessionTool,
} from "../api/sessions";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DocsLink } from "../components/DocsLink";
import { useNav } from "../context";
import { errorText } from "../lib/errorText";
import { formatDateTime, shortTime } from "../lib/time";

const TOOL_OPTIONS: SessionTool[] = ["scanner", "intruder", "repeater"];

/** Editable shape of the "New rule" form, before coercion into the
 *  `SessionRuleInput` the backend expects (comma-lists → arrays, etc.). */
interface RuleDraft {
  name: string;
  enabled: boolean;
  hostSuffix: string;
  pathPrefix: string;
  tools: SessionTool[];
  macroId: string;
  logoutStatus: string;
  logoutRedirect: string;
  logoutBodyRegex: string;
}

const EMPTY_DRAFT: RuleDraft = {
  name: "",
  enabled: true,
  hostSuffix: "",
  pathPrefix: "",
  tools: ["scanner"],
  macroId: "",
  logoutStatus: "",
  logoutRedirect: "",
  logoutBodyRegex: "",
};

export function SessionsView() {
  const { tab } = useNav();
  const [macros, setMacros] = useState<MacroSummary[]>([]);
  const [rules, setRules] = useState<SessionRule[]>([]);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [refreshBump, setRefreshBump] = useState(0);

  const [draft, setDraft] = useState<RuleDraft>(EMPTY_DRAFT);
  const [saving, setSaving] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<
    { kind: "macro" | "rule"; id: string; name: string } | null
  >(null);

  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(null);
  const [jar, setJar] = useState<Cookie[] | null>(null);
  const [jarErr, setJarErr] = useState<string | null>(null);
  const [jarLoading, setJarLoading] = useState(false);

  useEffect(() => {
    if (!sessionsApi.inTauri) return;
    let cancelled = false;
    setLoading(true);
    setErr(null);
    Promise.all([sessionsApi.listMacros(), sessionsApi.listRules()])
      .then(([ms, rs]) => {
        if (cancelled) return;
        setMacros(ms);
        setRules(rs);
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

  // The view stays mounted across tab switches, so reload when it is opened.
  useEffect(() => {
    if (tab === "sessions") setRefreshBump((n) => n + 1);
  }, [tab]);

  useEffect(() => {
    if (selectedRuleId == null) {
      setJar(null);
      setJarErr(null);
      return;
    }
    if (!sessionsApi.inTauri) return;
    let cancelled = false;
    setJar(null);
    setJarErr(null);
    setJarLoading(true);
    sessionsApi
      .cookieJar(selectedRuleId)
      .then((c) => {
        if (!cancelled) setJar(c);
      })
      .catch((e: unknown) => {
        if (!cancelled) setJarErr(errorText(e));
      })
      .finally(() => {
        if (!cancelled) setJarLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedRuleId, refreshBump]);

  const macroName = useMemo(() => {
    const m = new Map(macros.map((x) => [x.id, x.name]));
    return (id: string | null) => (id ? m.get(id) ?? id : null);
  }, [macros]);

  function toggleDraftTool(tool: SessionTool) {
    setDraft((d) => ({
      ...d,
      tools: d.tools.includes(tool)
        ? d.tools.filter((t) => t !== tool)
        : [...d.tools, tool],
    }));
  }

  async function toggleEnabled(rule: SessionRule) {
    if (busyId) return;
    const next = !rule.enabled;
    setBusyId(rule.id);
    setErr(null);
    setRules((list) => list.map((r) => (r.id === rule.id ? { ...r, enabled: next } : r)));
    try {
      // The frozen contract has no dedicated enable/disable command, so a
      // toggle is a full re-save of the (unchanged) rule with the new flag.
      await sessionsApi.setRule({
        id: rule.id,
        name: rule.name,
        enabled: next,
        hostSuffix: rule.hostSuffix ?? undefined,
        pathPrefix: rule.pathPrefix ?? undefined,
        tools: rule.tools,
        macroId: rule.macroId ?? undefined,
      });
    } catch (e: unknown) {
      setRules((list) => list.map((r) => (r.id === rule.id ? { ...r, enabled: !next } : r)));
      setErr(errorText(e));
    } finally {
      setBusyId(null);
    }
  }

  async function removeConfirmed() {
    if (!confirmDelete || busyId) return;
    const { kind, id } = confirmDelete;
    setConfirmDelete(null);
    setBusyId(id);
    setErr(null);
    try {
      await (kind === "macro" ? sessionsApi.deleteMacro(id) : sessionsApi.deleteRule(id));
      if (selectedRuleId === id) setSelectedRuleId(null);
      setRefreshBump((n) => n + 1);
    } catch (e: unknown) {
      setErr(errorText(e));
    } finally {
      setBusyId(null);
    }
  }

  async function submitRule() {
    if (saving) return;
    const name = draft.name.trim();
    if (!name) {
      setFormErr("Enter a name.");
      return;
    }
    const codes = draft.logoutStatus.split(/[\s,]+/).filter(Boolean);
    if (!codes.every((c) => /^[1-5]\d\d$/.test(c))) {
      setFormErr("Status codes must be numbers from 100 to 599, separated by commas.");
      return;
    }
    const logoutStatus = codes.map(Number);

    const input: SessionRuleInput = {
      name,
      enabled: draft.enabled,
      hostSuffix: draft.hostSuffix.trim() || undefined,
      pathPrefix: draft.pathPrefix.trim() || undefined,
      tools: draft.tools,
      macroId: draft.macroId || undefined,
      logoutStatus: logoutStatus.length ? logoutStatus : undefined,
      logoutRedirect: draft.logoutRedirect.trim() || undefined,
      logoutBodyRegex: draft.logoutBodyRegex.trim() || undefined,
    };

    setSaving(true);
    setFormErr(null);
    try {
      await sessionsApi.setRule(input);
      setDraft(EMPTY_DRAFT);
      setRefreshBump((n) => n + 1);
    } catch (e: unknown) {
      setFormErr(errorText(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="h-full flex flex-col">
      {/* Toolbar: refresh + counts. */}
      <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="text-fg-0 font-semibold">Sessions</span>
        <button
          onClick={() => setRefreshBump((n) => n + 1)}
          className="px-2 h-7 text-fg-1 hover:text-fg-0"
          title="Reload macros and rules"
        >
          Refresh
        </button>
        <span className="text-fg-2">
          {loading
            ? "loading…"
            : `${macros.length} macro${macros.length === 1 ? "" : "s"} · ${rules.length} rule${rules.length === 1 ? "" : "s"}`}
        </span>
        {err && (
          <span className="text-err truncate" title={err}>
            {err}
          </span>
        )}
        <DocsLink feature="sessions" className="ml-auto" />
      </div>

      <div className="flex-1 min-h-0 overflow-auto p-4 space-y-6">
        {/* ---- Macros ---------------------------------------------------- */}
        <section>
          <h2 className="text-fg-0 text-sm font-semibold mb-2">Macros</h2>
          <p className="text-2xs text-fg-2 mb-2 max-w-2xl">
            Recorded request sequences (e.g. a login flow) that a rule replays
            to re-establish session state. To record one, select the requests in
            the Proxy history, right-click and choose “Save N requests as macro”.
          </p>
          <div className="border border-bg-3 rounded overflow-hidden">
            <div
              className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 bg-bg-1 border-b border-bg-3"
              style={{ gridTemplateColumns: MACRO_GRID }}
            >
              <div>Name</div>
              <div>Steps</div>
              <div>Updated</div>
              <div />
            </div>
            {macros.length === 0 ? (
              <div className="px-3 py-4 text-fg-2 text-xs text-center">
                {loading ? "Loading macros…" : "No macros recorded yet."}
              </div>
            ) : (
              macros.map((m) => (
                <div
                  key={m.id}
                  className="grid gap-2 px-3 py-1.5 text-xs items-center border-b border-bg-2 last:border-b-0 text-fg-1"
                  style={{ gridTemplateColumns: MACRO_GRID }}
                >
                  <div className="truncate text-fg-0" title={m.name}>
                    {m.name}
                  </div>
                  <div className="text-fg-2">
                    {m.stepCount} step{m.stepCount === 1 ? "" : "s"}
                  </div>
                  <div className="text-fg-2 truncate" title={formatDateTime(m.updatedAt)}>
                    {shortTime(m.updatedAt)}
                  </div>
                  <DeleteButton
                    label={`Delete macro ${m.name}`}
                    disabled={busyId === m.id}
                    onClick={() => setConfirmDelete({ kind: "macro", id: m.id, name: m.name })}
                  />
                </div>
              ))
            )}
          </div>
        </section>

        {/* ---- Session rules --------------------------------------------- */}
        <section>
          <h2 className="text-fg-0 text-sm font-semibold mb-2">Session rules</h2>
          <p className="text-2xs text-fg-2 mb-2 max-w-2xl">
            Bind a login macro + cookie jar to selected tools, scoped by host /
            path. A logged-out response (status / redirect / body match) re-runs
            the macro mid-scan and retries once. Select a rule to inspect its
            cookie jar.
          </p>
          <div className="border border-bg-3 rounded overflow-hidden">
            <div
              className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 bg-bg-1 border-b border-bg-3"
              style={{ gridTemplateColumns: RULE_GRID }}
            >
              <div>Enabled</div>
              <div>Name</div>
              <div>Scope</div>
              <div>Tools</div>
              <div>Macro</div>
              <div />
            </div>
            {rules.length === 0 ? (
              <div className="px-3 py-4 text-fg-2 text-xs text-center">
                {loading ? "Loading rules…" : "No session rules yet — add one below."}
              </div>
            ) : (
              rules.map((r) => (
                <div
                  key={r.id}
                  onClick={() => setSelectedRuleId(r.id)}
                  className={clsx(
                    "grid gap-2 px-3 py-1.5 text-xs items-center border-b border-bg-2 last:border-b-0 cursor-pointer",
                    selectedRuleId === r.id ? "bg-bg-2 text-fg-0" : "text-fg-1 hover:bg-bg-2",
                  )}
                  style={{ gridTemplateColumns: RULE_GRID }}
                >
                  <div onClick={(e) => e.stopPropagation()}>
                    <label className="flex items-center gap-1 cursor-pointer" title="Enable / disable rule">
                      <input
                        type="checkbox"
                        aria-label={`Enable rule ${r.name}`}
                        checked={r.enabled}
                        disabled={busyId === r.id}
                        onChange={() => toggleEnabled(r)}
                      />
                    </label>
                  </div>
                  <button
                    aria-pressed={selectedRuleId === r.id}
                    className="truncate text-left text-fg-0"
                    title={r.name}
                  >
                    {r.name}
                  </button>
                  <div className="truncate font-mono text-fg-2" title={scopeLabel(r)}>
                    {scopeLabel(r)}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {r.tools.length === 0 ? (
                      <span className="text-fg-2">—</span>
                    ) : (
                      r.tools.map((t) => <ToolChip key={t} tool={t} />)
                    )}
                  </div>
                  <div className="truncate text-fg-2" title={macroName(r.macroId) ?? "no macro"}>
                    {macroName(r.macroId) ?? <span className="text-fg-2">jar only</span>}
                  </div>
                  <DeleteButton
                    label={`Delete rule ${r.name}`}
                    disabled={busyId === r.id}
                    onClick={() => setConfirmDelete({ kind: "rule", id: r.id, name: r.name })}
                  />
                </div>
              ))
            )}
          </div>
        </section>

        {/* ---- New rule form --------------------------------------------- */}
        <section>
          <h3 className="text-fg-0 text-xs font-semibold mb-2 uppercase tracking-wide">
            New rule
          </h3>
          <div className="border border-bg-3 rounded p-3 bg-bg-1 space-y-3 max-w-3xl">
            <div className="grid grid-cols-2 gap-3">
              <Field label="Name">
                <input
                  value={draft.name}
                  onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                  placeholder="e.g. app.example.com login"
                  className="bg-bg-2 h-7 px-2 rounded text-xs w-full"
                />
              </Field>
              <Field label="Macro">
                <select
                  value={draft.macroId}
                  onChange={(e) => setDraft({ ...draft, macroId: e.target.value })}
                  className="bg-bg-2 h-7 px-2 rounded text-xs w-full"
                >
                  <option value="">— jar only (no macro) —</option>
                  {macros.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.name}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Host suffix">
                <input
                  value={draft.hostSuffix}
                  onChange={(e) => setDraft({ ...draft, hostSuffix: e.target.value })}
                  placeholder="example.com (optional)"
                  className="bg-bg-2 h-7 px-2 rounded text-xs w-full font-mono"
                />
              </Field>
              <Field label="Path prefix">
                <input
                  value={draft.pathPrefix}
                  onChange={(e) => setDraft({ ...draft, pathPrefix: e.target.value })}
                  placeholder="/app (optional)"
                  className="bg-bg-2 h-7 px-2 rounded text-xs w-full font-mono"
                />
              </Field>
            </div>

            <fieldset>
              <legend className="text-2xs text-fg-2 mb-1">Bound tools</legend>
              <div className="flex items-center gap-2">
                {TOOL_OPTIONS.map((t) => (
                  <button
                    key={t}
                    type="button"
                    aria-pressed={draft.tools.includes(t)}
                    onClick={() => toggleDraftTool(t)}
                    className={clsx(
                      "px-2 h-7 rounded border text-xs capitalize",
                      draft.tools.includes(t)
                        ? "bg-accent/20 text-accent border-accent/50"
                        : "bg-bg-2 text-fg-2 border-bg-3 hover:text-fg-0",
                    )}
                  >
                    {t}
                  </button>
                ))}
                <label className="ml-2 flex items-center gap-1 text-xs text-fg-1">
                  <input
                    type="checkbox"
                    checked={draft.enabled}
                    onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })}
                  />
                  enabled
                </label>
              </div>
            </fieldset>

            <div>
              <div className="text-2xs uppercase tracking-wide text-fg-2 mb-1">
                Logout detector
              </div>
              <div className="grid grid-cols-3 gap-3">
                <Field label="Status codes">
                  <input
                    value={draft.logoutStatus}
                    onChange={(e) => setDraft({ ...draft, logoutStatus: e.target.value })}
                    placeholder="401, 403"
                    className="bg-bg-2 h-7 px-2 rounded text-xs w-full font-mono"
                  />
                </Field>
                <Field label="Redirect to">
                  <input
                    value={draft.logoutRedirect}
                    onChange={(e) => setDraft({ ...draft, logoutRedirect: e.target.value })}
                    placeholder="/login"
                    className="bg-bg-2 h-7 px-2 rounded text-xs w-full font-mono"
                  />
                </Field>
                <Field label="Body regex">
                  <input
                    value={draft.logoutBodyRegex}
                    onChange={(e) => setDraft({ ...draft, logoutBodyRegex: e.target.value })}
                    placeholder="session expired"
                    className="bg-bg-2 h-7 px-2 rounded text-xs w-full font-mono"
                  />
                </Field>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <button
                onClick={submitRule}
                disabled={saving}
                className="px-3 h-7 bg-accent/20 text-accent rounded text-xs disabled:opacity-50"
              >
                {saving ? "Saving…" : "Save rule"}
              </button>
              {formErr && (
                <span className="text-err text-xs truncate" title={formErr}>
                  {formErr}
                </span>
              )}
            </div>
          </div>
        </section>

        {/* ---- Cookie jar ------------------------------------------------ */}
        <section>
          <h2 className="text-fg-0 text-sm font-semibold mb-2">
            Cookie jar
            {selectedRuleId && (
              <span className="ml-2 text-2xs font-normal text-fg-2">
                {rules.find((r) => r.id === selectedRuleId)?.name ?? selectedRuleId}
              </span>
            )}
          </h2>
          {selectedRuleId == null ? (
            <p className="text-xs text-fg-2">
              Select a session rule above to inspect its live cookie jar.
            </p>
          ) : (
            <div className="border border-bg-3 rounded overflow-hidden">
              <div
                className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 bg-bg-1 border-b border-bg-3"
                style={{ gridTemplateColumns: COOKIE_GRID }}
              >
                <div>Domain</div>
                <div>Path</div>
                <div>Name</div>
                <div>Value</div>
                <div>Flags</div>
              </div>
              {jarErr ? (
                <div className="px-3 py-4 text-err text-xs text-center">{jarErr}</div>
              ) : jar == null ? (
                <div className="px-3 py-4 text-fg-2 text-xs text-center">
                  {jarLoading ? "Loading cookies…" : "—"}
                </div>
              ) : jar.length === 0 ? (
                <div className="px-3 py-4 text-fg-2 text-xs text-center">
                  Jar is empty — run the login macro to populate it.
                </div>
              ) : (
                jar.map((c, i) => (
                  <div
                    key={`${c.domain}${c.path}${c.name}${i}`}
                    className="grid gap-2 px-3 py-1.5 text-xs items-center border-b border-bg-2 last:border-b-0 text-fg-1 font-mono"
                    style={{ gridTemplateColumns: COOKIE_GRID }}
                  >
                    <div className="truncate text-fg-2" title={c.domain}>
                      {c.domain}
                    </div>
                    <div className="truncate text-fg-2" title={c.path}>
                      {c.path}
                    </div>
                    <div className="truncate text-fg-0" title={c.name}>
                      {c.name}
                    </div>
                    <div className="truncate text-fg-1" title={c.value}>
                      {c.value}
                    </div>
                    <div className="flex gap-1">
                      {c.secure && <FlagChip label="Secure" />}
                      {c.httpOnly && <FlagChip label="HttpOnly" />}
                      {!c.secure && !c.httpOnly && <span className="text-fg-2">—</span>}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </section>
      </div>

      <ConfirmDialog
        open={confirmDelete != null}
        title={confirmDelete?.kind === "macro" ? "Delete macro?" : "Delete session rule?"}
        message={
          <>
            <b className="break-all">{confirmDelete?.name}</b>
            {confirmDelete?.kind === "macro"
              ? " will be deleted. This cannot be undone."
              : " and its cookies will be deleted. This cannot be undone."}
          </>
        }
        confirmLabel="Delete"
        destructive
        onConfirm={removeConfirmed}
        onCancel={() => setConfirmDelete(null)}
      />
    </div>
  );
}

const MACRO_GRID = "1fr 120px 140px 60px";
const RULE_GRID = "70px 1fr 220px 180px 160px 60px";
const COOKIE_GRID = "160px 90px 160px 1fr 140px";

function scopeLabel(r: SessionRule): string {
  const host = r.hostSuffix ? `*.${r.hostSuffix}` : "any host";
  const path = r.pathPrefix ? r.pathPrefix : "/";
  return `${host} ${path}`;
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <div className="text-2xs text-fg-2 mb-1">{label}</div>
      {children}
    </label>
  );
}

function ToolChip({ tool }: { tool: SessionTool }) {
  return (
    <span className="px-1.5 h-5 inline-flex items-center rounded border border-accent/40 bg-accent/15 text-accent text-2xs capitalize">
      {tool}
    </span>
  );
}

function DeleteButton({
  label,
  disabled,
  onClick,
}: {
  label: string;
  disabled: boolean;
  onClick: () => void;
}) {
  return (
    <button
      aria-label={label}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        onClick();
      }}
      className="text-fg-2 hover:text-err text-right disabled:opacity-40"
    >
      Delete
    </button>
  );
}

function FlagChip({ label }: { label: string }) {
  return (
    <span className="px-1.5 h-5 inline-flex items-center rounded border border-bg-3 bg-bg-2 text-fg-1 text-2xs">
      {label}
    </span>
  );
}
