import { useEffect, useMemo, useState } from "react";
import clsx from "clsx";
import {
  api,
  type DecoderDirection,
  type OpInfo,
  type Pipeline,
  type RunResult,
  type SmartResult,
  type Step,
  type StepOutput,
} from "../ipc";
import { DocsLink } from "../components/DocsLink";

function bytesToString(bs: number[]): string {
  // Lossy UTF-8 view — non-printable bytes get the replacement char so the
  // textarea doesn't crash on binary output.
  try {
    return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bs));
  } catch {
    return "";
  }
}

/** `wanted` if the operation supports it, else the direction it has. */
function supportedDirection(op: OpInfo | undefined, wanted: DecoderDirection): DecoderDirection {
  if (op?.directions === "encode_only") return "encode";
  if (op?.directions === "decode_only") return "decode";
  return wanted;
}

export function DecoderView() {
  const [ops, setOps] = useState<OpInfo[]>([]);
  const [input, setInput] = useState("");
  const [steps, setSteps] = useState<Step[]>([]);
  const [result, setResult] = useState<RunResult | null>(null);
  const [smart, setSmart] = useState<{ input: string; result: SmartResult } | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!api.inTauri) return;
    api
      .decoderListOps()
      .then(setOps)
      .catch((e) => setErr(String(e)));
  }, []);

  useEffect(() => {
    if (!api.inTauri) return;
    let cancelled = false;
    const pipeline: Pipeline = { steps };
    api
      .decoderRun(input, pipeline)
      .then((r) => {
        if (!cancelled) setResult(r);
      })
      .catch((e) => {
        if (!cancelled) setErr(String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [input, steps]);

  const opsByGroup = useMemo(() => {
    const groups: Record<string, OpInfo[]> = {};
    for (const op of ops) {
      (groups[op.group] ??= []).push(op);
    }
    return groups;
  }, [ops]);

  function addStep() {
    const fallback = ops[0];
    if (!fallback) return;
    const direction = supportedDirection(fallback, "decode");
    setSteps((s) => [...s, { op_id: fallback.id, direction, args: {} }]);
  }

  function updateStep(idx: number, patch: Partial<Step>) {
    setSteps((s) => s.map((st, i) => (i === idx ? { ...st, ...patch } : st)));
  }

  function updateStepArg(idx: number, name: string, value: string) {
    setSteps((s) =>
      s.map((st, i) =>
        i === idx ? { ...st, args: { ...st.args, [name]: value } } : st,
      ),
    );
  }

  function removeStep(idx: number) {
    setSteps((s) => s.filter((_, i) => i !== idx));
  }

  async function runSmart() {
    setErr(null);
    setSmart(null);
    try {
      const r = await api.decoderSmart(input);
      setSmart({ input, result: r });
      // Auto-promote into the manual pipeline.
      const promoted: Step[] = r.steps.map((s) => ({
        op_id: s.op_id,
        direction: s.direction,
        args: {},
      }));
      setSteps(promoted);
    } catch (e: unknown) {
      setErr(String(e));
    }
  }

  return (
    <div className="h-full flex flex-col bg-bg-0">
      <div className="flex flex-wrap items-center gap-2 px-3 py-1 min-h-10 border-b border-bg-3 bg-bg-1">
        <span className="text-xs uppercase tracking-wide text-accent">Decoder</span>
        <span className="text-xs text-fg-2">
          Encode/decode/hash pipeline — output of each step feeds the next.
        </span>
        <button
          onClick={runSmart}
          className="ml-auto px-3 h-7 text-xs bg-accent/20 text-accent rounded hover:bg-accent/30"
          title="Heuristic cascade: detect base64/gzip/JWT/url/etc and decode"
        >
          Smart decode
        </button>
        <button
          onClick={addStep}
          className="px-3 h-7 text-xs bg-bg-2 border border-bg-3 rounded text-fg-1 hover:bg-bg-3"
        >
          Add step
        </button>
        <span className="text-2xs text-fg-2">pipeline: {steps.length}</span>
        {err && <span className="text-err text-xs">{err}</span>}
        <DocsLink feature="decoder" className="ml-auto text-xs" />
      </div>

      <div className="grid grid-cols-2 gap-px bg-bg-3 flex-1 min-h-0">
        <div className="bg-bg-0 flex flex-col min-h-0">
          <div className="px-3 py-1 text-2xs text-fg-2 uppercase">Input</div>
          <textarea
            aria-label="Input"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            spellCheck={false}
            className="flex-1 bg-bg-0 p-3 text-xs font-mono outline-none resize-none"
            placeholder="Paste input here. Bytes as UTF-8 text."
          />
        </div>
        <div className="bg-bg-0 flex flex-col min-h-0 overflow-y-auto">
          <div className="px-3 py-1 text-2xs text-fg-2 uppercase">Pipeline</div>
          {smart && smart.input === input && smart.result.recognised.length > 0 && (
            <div className="px-3 py-2 text-2xs text-fg-2 border-b border-bg-3">
              smart detected: {smart.result.recognised.join(" → ")}
            </div>
          )}
          {steps.length === 0 && (
            <div className="px-3 py-4 text-xs text-fg-2 italic">
              No steps yet. Click "Add step" or "Smart decode".
            </div>
          )}
          {steps.map((s, i) => {
            const out: StepOutput | undefined = result?.steps[i];
            const op = ops.find((o) => o.id === s.op_id);
            return (
              <div key={i} className="border-b border-bg-3 px-3 py-2">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-fg-2 w-6">#{i + 1}</span>
                  <select
                    value={s.op_id}
                    aria-label={`Step ${i + 1} operation`}
                    onChange={(e) => {
                      const next = ops.find((o) => o.id === e.target.value);
                      updateStep(i, {
                        op_id: e.target.value,
                        direction: supportedDirection(next, s.direction),
                      });
                    }}
                    className="bg-bg-1 px-2 h-6 rounded border border-bg-3"
                  >
                    {Object.entries(opsByGroup).map(([group, list]) => (
                      <optgroup key={group} label={group}>
                        {list.map((o) => (
                          <option key={o.id} value={o.id}>
                            {o.name}
                          </option>
                        ))}
                      </optgroup>
                    ))}
                  </select>
                  <select
                    aria-label={`Step ${i + 1} direction`}
                    value={s.direction}
                    onChange={(e) =>
                      updateStep(i, { direction: e.target.value as DecoderDirection })
                    }
                    className="bg-bg-1 px-2 h-6 rounded border border-bg-3"
                    disabled={op?.directions !== "both"}
                  >
                    {(op?.directions === "encode_only" || op?.directions === "both") && (
                      <option value="encode">encode</option>
                    )}
                    {(op?.directions === "decode_only" || op?.directions === "both") && (
                      <option value="decode">decode</option>
                    )}
                  </select>
                  {op?.args.map((arg) => (
                    <input
                      key={arg.name}
                      aria-label={arg.label}
                      value={s.args[arg.name] ?? arg.default ?? ""}
                      onChange={(e) => updateStepArg(i, arg.name, e.target.value)}
                      placeholder={arg.label}
                      className="bg-bg-1 px-2 h-6 rounded border border-bg-3 font-mono w-32"
                    />
                  ))}
                  <button
                    onClick={() => removeStep(i)}
                    aria-label={`Remove step ${i + 1}`}
                    className="ml-auto text-fg-2 hover:text-err px-1"
                  >
                    ✕
                  </button>
                </div>
                <div
                  className={clsx(
                    "mt-1 text-2xs font-mono whitespace-pre-wrap break-all px-2 py-1 rounded max-h-40 overflow-auto",
                    out?.error ? "bg-err/10 text-err" : "bg-bg-1 text-fg-1",
                  )}
                >
                  {out?.error
                    ? out.error
                    : out
                    ? bytesToString(out.bytes) || "(empty)"
                    : "…"}
                </div>
              </div>
            );
          })}
          {result && steps.length > 0 && !result.steps.some((s) => s.error) && (
            <div className="px-3 py-2 border-t border-bg-3 bg-bg-1">
              <div className="text-2xs text-fg-2 uppercase mb-1">Final output</div>
              <pre className="text-xs font-mono whitespace-pre-wrap break-all max-h-60 overflow-auto">
                {bytesToString(result.final_bytes) || "(empty)"}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
