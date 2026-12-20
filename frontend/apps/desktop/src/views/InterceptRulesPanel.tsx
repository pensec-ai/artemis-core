import { useEffect, useState } from "react";
import clsx from "clsx";
import {
  api,
  type InterceptRule,
  type InterceptRuleAction,
  type RuleDirection,
} from "../ipc";
import {
  statusRangeError,
  statusText,
  statusValue,
  type StatusRange,
} from "../lib/statusRange";

const METHODS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

type DraftRule = Omit<InterceptRule, keyof StatusRange> & StatusRange;
type Draft = { rules: DraftRule[]; defaultAction: InterceptRuleAction };

function emptyRule(): DraftRule {
  return {
    action: "forward",
    method: null,
    host_contains: null,
    path_contains: null,
    direction: "request",
    status_min: "",
    status_max: "",
  };
}

function toDraft(r: InterceptRule): DraftRule {
  return { ...r, status_min: statusText(r.status_min), status_max: statusText(r.status_max) };
}

function fromDraft(r: DraftRule): InterceptRule {
  // The status fields are hidden, and mean nothing, for request rules.
  const response = r.direction !== "request";
  return {
    ...r,
    host_contains: r.host_contains?.trim() || null,
    path_contains: r.path_contains?.trim() || null,
    status_min: response ? statusValue(r.status_min) : null,
    status_max: response ? statusValue(r.status_max) : null,
  };
}

function ruleError(draft: DraftRule): string | null {
  if (draft.direction !== "request") {
    const range = statusRangeError(draft);
    if (range) return range;
  }
  const r = fromDraft(draft);
  if (r.method || r.host_contains || r.path_contains) return null;
  // Requests have no status, so on its own it would match every request.
  if (r.direction !== "response") return "Set a specific method, host or path.";
  return r.status_min !== null || r.status_max !== null
    ? null
    : "Set a specific method, host, path or status.";
}

function actionColour(a: InterceptRuleAction): string {
  switch (a) {
    case "intercept":
      return "text-warn";
    case "forward":
      return "text-ok";
    case "drop":
      return "text-err";
  }
}

type Props = {
  open: boolean;
  onClose: () => void;
  onApplied: () => void;
};

export function InterceptRulesPanel({ open, onClose, onApplied }: Props) {
  // Edits stay in `draft` until applied, so a half-typed rule never reaches
  // live traffic.
  const [saved, setSaved] = useState<Draft | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [showErrors, setShowErrors] = useState(false);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [dragIndex, setDragIndex] = useState<number | null>(null);
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);

  const dirty = draft !== saved;

  useEffect(() => {
    if (!api.inTauri || !open || dirty) return;
    api
      .interceptorRulesGet()
      .then((cfg) => {
        const loaded = { rules: cfg.rules.map(toDraft), defaultAction: cfg.default_action };
        setSaved(loaded);
        setDraft(loaded);
        setErr(null);
      })
      .catch((e) => setErr(String(e)));
    // Reload when the panel opens, unless it still holds changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  async function apply() {
    if (!draft) return;
    setErr(null);
    setShowErrors(true);
    if (draft.rules.some(ruleError)) return;
    setSaving(true);
    try {
      await api.interceptorRulesSet({
        default_action: draft.defaultAction,
        rules: draft.rules.map(fromDraft),
      });
      setSaved(draft);
      setShowErrors(false);
      onApplied();
    } catch (e: unknown) {
      setErr(String(e));
    } finally {
      setSaving(false);
    }
  }

  function discard() {
    setDraft(saved);
    setShowErrors(false);
    setErr(null);
  }

  function setRules(update: (rules: DraftRule[]) => DraftRule[]) {
    setDraft((d) => d && { ...d, rules: update(d.rules) });
  }

  function updateRule(idx: number, patch: Partial<DraftRule>) {
    setRules((rules) => rules.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
  }

  function reorder(from: number, to: number) {
    if (from === to) return;
    setRules((rules) => {
      const copy = [...rules];
      const [moved] = copy.splice(from, 1);
      copy.splice(to, 0, moved);
      return copy;
    });
  }

  if (!open) return null;

  return (
    <div className="bg-bg-1 border-b border-bg-3">
      <div className="flex flex-wrap items-center gap-3 px-3 py-1 min-h-10">
        <span className="text-xs uppercase tracking-wide text-accent">Rules</span>
        <span className="text-xs text-fg-2">
          The first matching rule applies. Other requests get the default action.
        </span>
        <button
          onClick={onClose}
          className="ml-auto text-xs text-fg-2 hover:text-fg-0"
          title="Hide rules panel"
        >
          Hide
        </button>
      </div>

      {!draft ? (
        <div className={clsx("px-3 py-2 text-xs", err ? "text-err" : "text-fg-2")}>
          {err ?? "Loading rules…"}
        </div>
      ) : (
        <>
          <div className="px-3 pb-2 space-y-1 max-h-80 overflow-auto">
            {draft.rules.length === 0 && (
              <div className="text-xs text-fg-2 italic py-2">
                No rules.
              </div>
            )}
            {draft.rules.map((r, i) => (
              <div
                key={i}
                draggable
                onDragStart={() => setDragIndex(i)}
                onDragEnd={() => {
                  setDragIndex(null);
                  setHoverIndex(null);
                }}
                onDragOver={(e) => {
                  e.preventDefault();
                  setHoverIndex(i);
                }}
                onDrop={(e) => {
                  e.preventDefault();
                  if (dragIndex !== null) reorder(dragIndex, i);
                  setDragIndex(null);
                  setHoverIndex(null);
                }}
                className={clsx(
                  "flex flex-wrap items-center gap-2 text-xs bg-bg-2 border rounded px-2 py-1 min-h-8",
                  dragIndex === i && "opacity-50",
                  hoverIndex === i && dragIndex !== null && dragIndex !== i
                    ? "border-accent"
                    : "border-bg-3",
                )}
              >
                <span
                  aria-hidden="true"
                  className="text-fg-2 cursor-grab select-none"
                  title="Drag to reorder"
                >
                  ⋮⋮
                </span>
                <button
                  onClick={() => reorder(i, i - 1)}
                  disabled={i === 0}
                  aria-label={`Move rule ${i + 1} up`}
                  className="text-fg-2 hover:text-fg-0 disabled:opacity-30"
                >
                  ↑
                </button>
                <button
                  onClick={() => reorder(i, i + 1)}
                  disabled={i === draft.rules.length - 1}
                  aria-label={`Move rule ${i + 1} down`}
                  className="text-fg-2 hover:text-fg-0 disabled:opacity-30"
                >
                  ↓
                </button>
                <select
                  aria-label="Action"
                  value={r.action}
                  onChange={(e) => updateRule(i, { action: e.target.value as InterceptRuleAction })}
                  className={clsx(
                    "bg-bg-1 px-2 h-6 rounded border border-bg-3 w-28",
                    actionColour(r.action),
                  )}
                >
                  <option value="intercept">intercept</option>
                  <option value="forward">forward</option>
                  <option value="drop">drop</option>
                </select>
                <select
                  aria-label="Applies to"
                  value={r.direction}
                  onChange={(e) =>
                    updateRule(i, { direction: e.target.value as RuleDirection })
                  }
                  className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-28"
                >
                  <option value="request">requests</option>
                  <option value="response">responses</option>
                  <option value="both">both</option>
                </select>
                <span className="text-fg-2">if</span>
                <select
                  aria-label="Method"
                  value={r.method ?? ""}
                  onChange={(e) => updateRule(i, { method: e.target.value || null })}
                  className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-24"
                >
                  {METHODS.map((m) => (
                    <option key={m} value={m}>
                      {m || "any method"}
                    </option>
                  ))}
                </select>
                <input
                  value={r.host_contains ?? ""}
                  onChange={(e) => updateRule(i, { host_contains: e.target.value || null })}
                  aria-label="Host contains"
                  placeholder="host contains"
                  className="bg-bg-1 px-2 h-6 rounded border border-bg-3 flex-1 min-w-[7rem] font-mono"
                />
                <input
                  value={r.path_contains ?? ""}
                  onChange={(e) => updateRule(i, { path_contains: e.target.value || null })}
                  aria-label="Path contains"
                  placeholder="path contains"
                  className="bg-bg-1 px-2 h-6 rounded border border-bg-3 flex-1 min-w-[7rem] font-mono"
                />
                {(r.direction === "response" || r.direction === "both") && (
                  <>
                    <input
                      aria-label="Lowest status"
                      inputMode="numeric"
                      value={r.status_min}
                      onChange={(e) => updateRule(i, { status_min: e.target.value })}
                      placeholder="≥"
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-14 font-mono text-center"
                      title="Lowest response status"
                    />
                    <input
                      aria-label="Highest status"
                      inputMode="numeric"
                      value={r.status_max}
                      onChange={(e) => updateRule(i, { status_max: e.target.value })}
                      placeholder="≤"
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-14 font-mono text-center"
                      title="Highest response status"
                    />
                  </>
                )}
                <button
                  onClick={() => setRules((rules) => rules.filter((_, idx) => idx !== i))}
                  className="text-fg-2 hover:text-err px-1"
                  aria-label={`Delete rule ${i + 1}`}
                  title="Delete rule"
                >
                  ✕
                </button>
                {showErrors && ruleError(r) && (
                  <div role="alert" className="basis-full text-err">
                    {ruleError(r)}
                  </div>
                )}
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2 px-3 pb-2 text-xs">
            <button
              onClick={() => setRules((rules) => [...rules, emptyRule()])}
              className="bg-bg-2 border border-bg-3 hover:bg-bg-3 px-2 h-7 rounded text-fg-1"
            >
              Add rule
            </button>
            {dirty && (
              <>
                <button
                  onClick={apply}
                  disabled={saving}
                  className="px-3 h-7 bg-ok/20 text-ok rounded disabled:opacity-50"
                >
                  Apply
                </button>
                <button
                  onClick={discard}
                  disabled={saving}
                  className="px-2 h-7 bg-bg-2 border border-bg-3 rounded text-fg-1 hover:bg-bg-3 disabled:opacity-50"
                >
                  Discard changes
                </button>
                <span className="text-warn">Changes not applied</span>
              </>
            )}
            <span className="ml-auto text-fg-2">Default action</span>
            <select
              aria-label="Default action"
              value={draft.defaultAction}
              onChange={(e) =>
                setDraft({ ...draft, defaultAction: e.target.value as InterceptRuleAction })
              }
              className={clsx(
                "bg-bg-2 border border-bg-3 px-2 h-7 rounded",
                actionColour(draft.defaultAction),
              )}
            >
              <option value="intercept">intercept</option>
              <option value="forward">forward</option>
              <option value="drop">drop</option>
            </select>
            {err && (
              <div role="alert" className="basis-full text-err break-words">
                {err}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
