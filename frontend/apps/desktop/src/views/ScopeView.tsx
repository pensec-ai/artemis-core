import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { api, type ScopeRule } from "../ipc";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useNav } from "../context";
import { errorText } from "../lib/errorText";

const EMPTY: ScopeRule = {
  include: true,
  host_suffix: "",
  host_regex: null,
  path_prefix: null,
  https_only: false,
};

// Arti and MCP clients edit the same rules without a backend event, so the
// visible list is re-read on this interval.
const POLL_MS = 2_000;

export function ScopeView() {
  const { tab } = useNav();
  const visible = tab === "scope";
  const [rules, setRules] = useState<ScopeRule[] | null>(null);
  const [draft, setDraft] = useState<ScopeRule>(EMPTY);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [anyHostRule, setAnyHostRule] = useState<ScopeRule | null>(null);

  // Bumped by every load and edit, so a slow reply cannot replace a newer list.
  const seq = useRef(0);

  const load = useCallback(async () => {
    const mine = ++seq.current;
    try {
      const next = await api.scopeGet();
      if (mine !== seq.current) return;
      setRules((prev) => (JSON.stringify(prev) === JSON.stringify(next) ? prev : next));
      setLoadErr(null);
    } catch (e: unknown) {
      if (mine === seq.current) setLoadErr(errorText(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!visible || busy) return;
    void load();
    const timer = window.setInterval(load, POLL_MS);
    return () => window.clearInterval(timer);
  }, [visible, busy, load]);

  const editable = rules !== null && loadErr === null && !busy;

  async function commit(edit: () => Promise<ScopeRule[]>): Promise<boolean> {
    if (!editable) return false;
    setBusy(true);
    setErr(null);
    seq.current++;
    try {
      setRules(await edit());
      return true;
    } catch (e: unknown) {
      setErr(errorText(e));
      return false;
    } finally {
      setBusy(false);
    }
  }

  const host = draft.host_suffix?.trim() ?? "";
  const path = draft.path_prefix?.trim() ?? "";
  // The backend ignores dots around a suffix, so "." alone matches any host.
  const anyHost = host.replace(/^\.+|\.+$/g, "") === "";
  const canAdd = editable && !(anyHost && path === "");

  async function save(rule: ScopeRule) {
    setAnyHostRule(null);
    if (await commit(() => api.scopeAdd(rule))) setDraft(EMPTY);
  }

  function add() {
    if (!canAdd) return;
    const rule: ScopeRule = {
      ...draft,
      host_suffix: anyHost ? null : host,
      path_prefix: path || null,
    };
    if (rule.include && anyHost) setAnyHostRule(rule);
    else void save(rule);
  }

  function onDraftKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter") add();
  }

  return (
    <div className="h-full flex flex-col">
      <div className="px-3 py-2 border-b border-bg-3 bg-bg-1 text-xs text-fg-2">
        Artemis only tests and intercepts targets that are in scope. Nothing is in scope until you
        add an include rule. Exclude rules always win.
      </div>

      {loadErr && (
        <div
          role="alert"
          className="px-3 py-1.5 flex items-center gap-3 text-xs text-err border-b border-err/40 bg-err/10"
        >
          <span className="break-words min-w-0">Could not load the scope rules: {loadErr}</span>
          <button onClick={load} className="underline shrink-0">
            Retry
          </button>
        </div>
      )}

      <div className="flex-1 min-h-0 overflow-auto">
        <table className="w-full text-xs">
          <thead className="bg-bg-1 text-fg-2 text-2xs uppercase">
            <tr>
              <th className="text-left px-3 py-1">type</th>
              <th className="text-left px-3 py-1">host suffix</th>
              <th className="text-left px-3 py-1">host regex</th>
              <th className="text-left px-3 py-1">path prefix</th>
              <th className="text-left px-3 py-1">https only</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {rules?.map((r, i) => (
              <tr key={i} className="border-b border-bg-2">
                <td className="px-3 py-1">
                  <span className={r.include ? "text-ok" : "text-err"}>
                    {r.include ? "INCLUDE" : "EXCLUDE"}
                  </span>
                </td>
                <td className="px-3 py-1 font-mono">
                  {r.host_suffix || (!r.host_regex && <span className="text-fg-2">any host</span>)}
                </td>
                <td className="px-3 py-1 font-mono">{r.host_regex ?? ""}</td>
                <td className="px-3 py-1 font-mono">{r.path_prefix ?? ""}</td>
                <td className="px-3 py-1">{r.https_only ? "yes" : ""}</td>
                <td className="px-3 py-1 text-right">
                  <button
                    onClick={() => void commit(() => api.scopeRemove(r))}
                    disabled={!editable}
                    aria-label={`Remove ${r.include ? "include" : "exclude"} rule for ${r.host_suffix || r.host_regex || "any host"}${r.path_prefix ?? ""}`}
                    className="text-err hover:underline disabled:opacity-50"
                  >
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="border-t border-bg-3 bg-bg-1 px-3 py-2 flex flex-wrap items-center gap-2">
        <select
          aria-label="Rule type"
          value={draft.include ? "include" : "exclude"}
          onChange={(e) => setDraft({ ...draft, include: e.target.value === "include" })}
          className="bg-bg-2 h-6 px-2 rounded text-xs"
        >
          <option value="include">include</option>
          <option value="exclude">exclude</option>
        </select>
        <input
          aria-label="Host suffix"
          placeholder="host suffix (e.g. example.com)"
          value={draft.host_suffix ?? ""}
          onChange={(e) => setDraft({ ...draft, host_suffix: e.target.value })}
          onKeyDown={onDraftKeyDown}
          className="bg-bg-2 h-6 px-2 rounded text-xs font-mono min-w-0 grow-[2] basis-64"
        />
        <input
          aria-label="Path prefix"
          placeholder="path prefix (optional)"
          value={draft.path_prefix ?? ""}
          onChange={(e) => setDraft({ ...draft, path_prefix: e.target.value })}
          onKeyDown={onDraftKeyDown}
          className="bg-bg-2 h-6 px-2 rounded text-xs font-mono min-w-0 grow basis-56"
        />
        <label className="text-xs text-fg-1 flex items-center gap-1 whitespace-nowrap">
          <input
            type="checkbox"
            checked={draft.https_only}
            onChange={(e) => setDraft({ ...draft, https_only: e.target.checked })}
          />
          https only
        </label>
        <button
          onClick={add}
          disabled={!canAdd}
          className="px-3 h-6 bg-accent/20 text-accent rounded text-xs whitespace-nowrap disabled:opacity-50"
        >
          Add rule
        </button>
        {err && (
          <span role="alert" className="text-err text-xs w-full break-words">
            {err}
          </span>
        )}
      </div>

      <ConfirmDialog
        open={anyHostRule !== null}
        title="Include any host?"
        message={
          <>
            This rule has no host. It puts <b>every host</b> in scope for{" "}
            {anyHostRule?.https_only ? "HTTPS " : ""}paths that start with{" "}
            <code className="font-mono break-all">{anyHostRule?.path_prefix}</code>.
          </>
        }
        confirmLabel="Include any host"
        onConfirm={() => anyHostRule && void save(anyHostRule)}
        onCancel={() => setAnyHostRule(null)}
      />
    </div>
  );
}
