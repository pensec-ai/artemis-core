// Match is either literal bytes or a regex (regex::bytes::Regex on the
// backend, so binary bodies are safe); regex replacements can use $1
// backrefs. Rules execute in declared order on the proxy hot path, each
// seeing the cumulative result of the earlier ones.

import { useEffect, useState } from "react";
import {
  api,
  type MatchType,
  type RewriteDirection,
  type RewriteRule,
  type RewriteTarget,
} from "../ipc";
import {
  statusRangeError,
  statusText,
  statusValue,
  type StatusRange,
} from "../lib/statusRange";

const TARGET_KINDS: { key: RewriteTarget["kind"]; label: string; needsName: boolean }[] = [
  { key: "first_line", label: "first line", needsName: false },
  { key: "header_value", label: "header value", needsName: true },
  { key: "header_name", label: "header name", needsName: false },
  { key: "body", label: "body", needsName: false },
  { key: "query_param", label: "query param", needsName: true },
  { key: "form_param", label: "form param", needsName: true },
];

type DraftRule = Omit<RewriteRule, keyof StatusRange> & StatusRange;

function toDraft(r: RewriteRule): DraftRule {
  return { ...r, status_min: statusText(r.status_min), status_max: statusText(r.status_max) };
}

function fromDraft(r: DraftRule): RewriteRule {
  // The status fields are hidden for request rules.
  const response = r.direction !== "request";
  return {
    ...r,
    status_min: response ? statusValue(r.status_min) : null,
    status_max: response ? statusValue(r.status_max) : null,
  };
}

function ruleError(r: DraftRule): string | null {
  if (r.match_text === "") return "Enter the text to match.";
  if (targetName(r.target)?.trim() === "") return "Enter the name of the header or parameter.";
  return r.direction === "request" ? null : statusRangeError(r);
}

/** Compile each regex on its own, so an error is shown on the rule it is in. */
async function regexErrors(rules: DraftRule[]): Promise<(string | null)[]> {
  return Promise.all(
    rules.map(async (r) => {
      if (r.match_type !== "regex") return null;
      try {
        await api.proxyRulesTest({ ...fromDraft(r), enabled: true }, "");
        return null;
      } catch (e: unknown) {
        return String(e);
      }
    }),
  );
}

function emptyRule(): DraftRule {
  return {
    id: 0,
    position: 0,
    enabled: true,
    direction: "request",
    target: { kind: "header_value", name: "Host" },
    match_type: "literal",
    match_text: "",
    replace_text: "",
    method: null,
    host_glob: null,
    path_glob: null,
    status_min: "",
    status_max: "",
  };
}

function targetName(t: RewriteTarget): string | null {
  if ("name" in t) return t.name;
  return null;
}

function targetKindOf(t: RewriteTarget): RewriteTarget["kind"] {
  return t.kind;
}

function buildTarget(kind: RewriteTarget["kind"], name: string): RewriteTarget {
  switch (kind) {
    case "header_value":
      return { kind, name };
    case "query_param":
      return { kind, name };
    case "form_param":
      return { kind, name };
    case "first_line":
      return { kind };
    case "header_name":
      return { kind };
    case "body":
      return { kind };
  }
}

type Props = {
  open: boolean;
  onClose: () => void;
};

export function RewriteRulesPanel({ open, onClose }: Props) {
  // Edits stay in `rules` until applied, so a half-typed rule never reaches
  // live traffic.
  const [saved, setSaved] = useState<DraftRule[] | null>(null);
  const [rules, setRules] = useState<DraftRule[] | null>(null);
  const [errors, setErrors] = useState<(string | null)[]>([]);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [testIdx, setTestIdx] = useState<number | null>(null);
  const [testSample, setTestSample] = useState("");
  const [testResult, setTestResult] = useState<string>("");

  const dirty = rules !== saved;

  useEffect(() => {
    if (!api.inTauri || !open || dirty) return;
    api
      .proxyRulesList()
      .then((r) => {
        const loaded = r.map(toDraft);
        setSaved(loaded);
        setRules(loaded);
        setErr(null);
      })
      .catch((e) => setErr(String(e)));
    // Reload when the panel opens, unless it still holds changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  /** Change the draft. Errors are by position, so they are cleared with it. */
  function edit(next: (rules: DraftRule[]) => DraftRule[]) {
    setRules((r) => r && next(r));
    setErrors([]);
  }

  function update(i: number, patch: Partial<DraftRule>) {
    edit((r) => r.map((rule, idx) => (idx === i ? { ...rule, ...patch } : rule)));
  }

  function remove(i: number) {
    edit((r) => r.filter((_, idx) => idx !== i));
    toggleTest(null);
  }

  function toggleTest(i: number | null) {
    setTestIdx((cur) => (cur === i ? null : i));
    setTestResult("");
  }

  async function apply() {
    if (!rules) return;
    setErr(null);
    setSaving(true);
    try {
      const invalid = rules.map(ruleError);
      const found = invalid.some(Boolean) ? invalid : await regexErrors(rules);
      setErrors(found);
      if (found.some(Boolean)) return;
      await api.proxyRulesSet(rules.map(fromDraft));
      setSaved(rules);
    } catch (e) {
      setErr(String(e));
    } finally {
      setSaving(false);
    }
  }

  function discard() {
    edit(() => saved ?? []);
    setErr(null);
    toggleTest(null);
  }

  async function runTest(rule: DraftRule) {
    setErr(null);
    setTestResult("");
    const invalid = ruleError(rule);
    if (invalid) {
      setErr(invalid);
      return;
    }
    try {
      const r = await api.proxyRulesTest({ ...fromDraft(rule), enabled: true }, testSample, {
        direction: rule.direction === "both" ? "request" : rule.direction,
      });
      setTestResult(r.after);
    } catch (e) {
      setErr(String(e));
    }
  }

  if (!open) return null;
  return (
    <div className="bg-bg-1 border-b border-bg-3">
      <div className="flex flex-wrap items-center gap-3 px-3 py-1 min-h-10">
        <span className="text-xs uppercase tracking-wide text-accent">
          Match and replace
        </span>
        <span className="text-xs text-fg-2">
          Rules run in order.
        </span>
        <button
          onClick={onClose}
          className="ml-auto text-xs text-fg-2 hover:text-fg-0"
          title="Hide rules"
        >
          Hide
        </button>
      </div>

      {!rules ? (
        <div className={err ? "px-3 py-2 text-xs text-err" : "px-3 py-2 text-xs text-fg-2"}>
          {err ?? "Loading rules…"}
        </div>
      ) : (
        <>
          <div className="px-3 pb-2 space-y-1 max-h-80 overflow-auto">
            {rules.length === 0 && (
              <div className="text-xs text-fg-2 italic py-2">
                No rules.
              </div>
            )}
            {rules.map((r, i) => {
              const kind = targetKindOf(r.target);
              const name = targetName(r.target) ?? "";
              const needsName =
                TARGET_KINDS.find((t) => t.key === kind)?.needsName ?? false;
              return (
                <div
                  key={i}
                  className="flex flex-col gap-1 text-xs bg-bg-2 border border-bg-3 rounded px-2 py-2"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="checkbox"
                      checked={r.enabled}
                      onChange={(e) => update(i, { enabled: e.target.checked })}
                      aria-label={`Enable rule ${i + 1}`}
                      title="Enable rule"
                    />
                    <select
                      aria-label="Applies to"
                      value={r.direction}
                      onChange={(e) =>
                        update(i, { direction: e.target.value as RewriteDirection })
                      }
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-28"
                    >
                      <option value="request">requests</option>
                      <option value="response">responses</option>
                      <option value="both">both</option>
                    </select>
                    <select
                      aria-label="Part to change"
                      value={kind}
                      onChange={(e) =>
                        update(i, {
                          target: buildTarget(
                            e.target.value as RewriteTarget["kind"],
                            name,
                          ),
                        })
                      }
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3"
                    >
                      {TARGET_KINDS.map((t) => (
                        <option key={t.key} value={t.key}>
                          {t.label}
                        </option>
                      ))}
                    </select>
                    {needsName && (
                      <input
                        value={name}
                        onChange={(e) =>
                          update(i, { target: buildTarget(kind, e.target.value) })
                        }
                        aria-label="Header or parameter name"
                        placeholder="name"
                        className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-32 font-mono"
                      />
                    )}
                    <select
                      aria-label="Match type"
                      value={r.match_type}
                      onChange={(e) =>
                        update(i, { match_type: e.target.value as MatchType })
                      }
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-24"
                    >
                      <option value="literal">literal</option>
                      <option value="regex">regex</option>
                    </select>
                    <button
                      onClick={() => toggleTest(i)}
                      aria-expanded={testIdx === i}
                      className="text-2xs text-fg-2 hover:text-accent ml-1"
                      title="Show / hide the test panel"
                    >
                      Test
                    </button>
                    <button
                      onClick={() => remove(i)}
                      aria-label={`Delete rule ${i + 1}`}
                      title="Delete rule"
                      className="ml-auto text-fg-2 hover:text-err px-1"
                    >
                      ✕
                    </button>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      value={r.match_text}
                      onChange={(e) => update(i, { match_text: e.target.value })}
                      aria-label="Match"
                      placeholder="match"
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 flex-1 min-w-[8rem] font-mono"
                    />
                    <span className="text-fg-2">→</span>
                    <input
                      value={r.replace_text}
                      onChange={(e) => update(i, { replace_text: e.target.value })}
                      aria-label="Replace with"
                      placeholder="replace"
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 flex-1 min-w-[8rem] font-mono"
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      value={r.host_glob ?? ""}
                      onChange={(e) =>
                        update(i, { host_glob: e.target.value || null })
                      }
                      aria-label="Host pattern"
                      placeholder="host, e.g. *.example.com"
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 flex-1 min-w-[8rem] font-mono"
                    />
                    <input
                      value={r.path_glob ?? ""}
                      onChange={(e) =>
                        update(i, { path_glob: e.target.value || null })
                      }
                      aria-label="Path pattern"
                      placeholder="path, e.g. /api/*"
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 flex-1 min-w-[8rem] font-mono"
                    />
                    <input
                      value={r.method ?? ""}
                      onChange={(e) =>
                        update(i, { method: e.target.value || null })
                      }
                      aria-label="Method"
                      placeholder="method"
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-20 font-mono"
                    />
                    {(r.direction === "response" || r.direction === "both") && (
                      <>
                        <input
                          aria-label="Lowest status"
                          title="Lowest response status"
                          inputMode="numeric"
                          value={r.status_min}
                          onChange={(e) => update(i, { status_min: e.target.value })}
                          placeholder="≥"
                          className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-12 text-center font-mono"
                        />
                        <input
                          aria-label="Highest status"
                          title="Highest response status"
                          inputMode="numeric"
                          value={r.status_max}
                          onChange={(e) => update(i, { status_max: e.target.value })}
                          placeholder="≤"
                          className="bg-bg-1 px-2 h-6 rounded border border-bg-3 w-12 text-center font-mono"
                        />
                      </>
                    )}
                  </div>
                  {errors[i] && (
                    <div role="alert" className="text-err whitespace-pre-wrap break-words">
                      {errors[i]}
                    </div>
                  )}
                  {testIdx === i && (
                    <div className="grid grid-cols-2 gap-2 mt-1">
                      <textarea
                        value={testSample}
                        onChange={(e) => setTestSample(e.target.value)}
                        aria-label="Sample message"
                        placeholder="Paste a request or response"
                        className="bg-bg-1 border border-bg-3 rounded p-2 text-2xs font-mono h-32"
                      />
                      <div className="flex flex-col gap-1">
                        <button
                          onClick={() => runTest(r)}
                          className="self-start px-2 h-6 text-xs bg-accent/20 text-accent rounded"
                        >
                          Run rule
                        </button>
                        <pre className="bg-bg-1 border border-bg-3 rounded p-2 text-2xs font-mono whitespace-pre-wrap break-all flex-1 overflow-auto">
                          {testResult || "(output)"}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2 px-3 pb-2 text-xs">
            <button
              onClick={() => edit((r) => [...r, emptyRule()])}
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
