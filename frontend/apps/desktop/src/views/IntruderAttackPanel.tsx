import { useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  type AttackType,
  type ExtractRule,
  type GrepConfig,
  type GrepScope,
  type IntruderLaunchArgs,
  type MatchRule,
  type PayloadSet,
  type ProcessorConfig,
} from "../ipc";
import {
  useNav,
  type IntruderPanelConfig,
  type PayloadEditor,
  type StagedItem,
} from "../context";
import { DocsLink } from "../components/DocsLink";
import { BinaryBodyNote } from "../components/BinaryBodyNote";
import {
  binaryHead,
  loadMessage,
  removeBinaryBody,
  restoreLineEndings,
  toB64,
  toLf,
  wireText,
  type HttpMessage,
} from "../lib/rawHttp";

type Props = {
  item: StagedItem;
  onLaunched: (attackId: string) => void;
};

const DEFAULT_LIST: PayloadEditor = { kind: "list", text: "" };

function freshConfig(message: HttpMessage): IntruderPanelConfig {
  return {
    raw: message.text,
    binaryBody: message.binaryBody,
    attackType: "sniper",
    editors: [DEFAULT_LIST],
    concurrency: "10",
    timeoutMs: "30000",
    autoContentLength: true,
    processors: [],
    matchRule: null,
    extractRules: [],
  };
}

function editorToSet(e: PayloadEditor): PayloadSet {
  if (e.kind === "list") {
    return {
      kind: "list",
      values: e.text.split("\n").filter((line) => line.length > 0),
    };
  }
  return {
    kind: "numeric_range",
    start: Number(e.start),
    end: Number(e.end),
    step: Number(e.step),
    format: e.format,
  };
}

function wholeNumber(text: string): number | null {
  const n = Number(text);
  return /^-?\d+$/.test(text.trim()) && Number.isSafeInteger(n) ? n : null;
}

type Problems = Record<string, string>;

/** Why the attack cannot start, by field. Shown next to the field, except for
 *  an empty payload list, which is only worth saying on launch. */
function findProblems(cfg: IntruderPanelConfig): Problems {
  const out: Problems = {};
  const concurrency = wholeNumber(cfg.concurrency);
  if (concurrency === null || concurrency < 1 || concurrency > 256) {
    out.concurrency = "Concurrency must be from 1 to 256.";
  }
  const timeout = wholeNumber(cfg.timeoutMs);
  if (timeout === null || timeout < 1) out.timeout = "Timeout must be 1 ms or more.";

  cfg.editors.forEach((e, i) => {
    const fail = (text: string) => (out[`set${i}`] = `Set ${i + 1}: ${text}`);
    if (e.kind === "list") {
      if (e.text.trim() === "") fail("add at least one payload.");
      return;
    }
    const [start, end, step] = [e.start, e.end, e.step].map(wholeNumber);
    if (start === null || end === null || step === null) {
      fail("start, end and step must be whole numbers.");
    } else if (step === 0) {
      fail("step cannot be 0.");
    } else if (step > 0 ? start > end : start < end) {
      fail("the range is empty. Check the sign of the step.");
    } else if (!/^(|%d|%x|%X|%0\d{1,3}d)$/.test(e.format)) {
      fail("format must be %d, %x, %X or zero-padded like %05d.");
    }
  });

  cfg.processors.forEach((p, i) => {
    if ((p.kind === "regex_replace" || p.kind === "skip_if_matches") && p.pattern === "") {
      out[`processor${i}`] = `Processor ${i + 1}: enter a pattern.`;
    }
  });

  const names = new Set<string>();
  cfg.extractRules.forEach((r, i) => {
    if (r.pattern === "") return;
    const fail = (text: string) => (out[`extract${i}`] = `Extract rule ${i + 1}: ${text}`);
    const name = r.name.trim();
    if (!name) fail("enter a column name.");
    else if (names.has(name)) fail("this column name is already used.");
    else if (r.group === undefined || !Number.isInteger(r.group) || r.group < 0 || r.group > 999) {
      fail("group must be a whole number, 0 or more.");
    }
    names.add(name);
  });
  return out;
}

function FieldError({ text }: { text?: string }) {
  return text ? (
    <div role="alert" className="text-err text-2xs mt-1">
      {text}
    </div>
  ) : null;
}

function countPositions(template: string): number {
  const markers = (template.match(/§/g) ?? []).length;
  return Math.floor(markers / 2);
}

export function IntruderAttackPanel({ item, onLaunched }: Props) {
  const { getIntruderPanelConfig, setIntruderPanelConfig } = useNav();
  // `fallback` must be referentially identical between the get/set call
  // for a given render so the merge semantics in the provider match
  // what we pass here. We rebuild it on every render — that's fine
  // since the provider only spreads it; identity isn't observed.
  const original = useMemo(() => loadMessage(item.raw, item.rawB64), [item]);
  const fallback = freshConfig(original);
  const cfg = getIntruderPanelConfig(item.key, fallback);
  const updateCfg = (patch: Partial<IntruderPanelConfig>) =>
    setIntruderPanelConfig(item.key, fallback, patch);

  const raw = cfg.raw;
  const binaryBody = cfg.binaryBody;
  const problems = findProblems(cfg);
  const attackType = cfg.attackType;
  const editors = cfg.editors;
  const concurrency = cfg.concurrency;
  const timeoutMs = cfg.timeoutMs;
  const autoContentLength = cfg.autoContentLength;
  const processors = cfg.processors;
  const matchRule = cfg.matchRule;
  const extractRules = cfg.extractRules;

  const setRaw = (v: string) => updateCfg({ raw: restoreLineEndings(v, original.text) });
  const setAttackType = (v: AttackType) => updateCfg({ attackType: v });
  const setEditors = (
    update: PayloadEditor[] | ((prev: PayloadEditor[]) => PayloadEditor[]),
  ) =>
    updateCfg({
      editors: typeof update === "function" ? (update as (p: PayloadEditor[]) => PayloadEditor[])(editors) : update,
    });
  const setConcurrency = (v: string) => updateCfg({ concurrency: v });
  const setTimeoutMs = (v: string) => updateCfg({ timeoutMs: v });
  const setAutoContentLength = (v: boolean) => updateCfg({ autoContentLength: v });
  const setProcessors = (
    update: ProcessorConfig[] | ((prev: ProcessorConfig[]) => ProcessorConfig[]),
  ) =>
    updateCfg({
      processors:
        typeof update === "function" ? (update as (p: ProcessorConfig[]) => ProcessorConfig[])(processors) : update,
    });
  const setMatchRule = (
    update: MatchRule | null | ((prev: MatchRule | null) => MatchRule | null),
  ) =>
    updateCfg({
      matchRule:
        typeof update === "function" ? (update as (p: MatchRule | null) => MatchRule | null)(matchRule) : update,
    });
  const setExtractRules = (
    update: ExtractRule[] | ((prev: ExtractRule[]) => ExtractRule[]),
  ) =>
    updateCfg({
      extractRules:
        typeof update === "function" ? (update as (p: ExtractRule[]) => ExtractRule[])(extractRules) : update,
    });

  const [err, setErr] = useState<string | null>(null);
  const [attempted, setAttempted] = useState(false);
  const [launching, setLaunching] = useState(false);
  const launchErr = err ?? (attempted ? Object.values(problems)[0] : undefined);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    setErr(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [item.key]);

  const positionCount = useMemo(() => countPositions(raw), [raw]);

  // Sniper + Battering Ram use exactly one payload set regardless of
  // position count. Pitchfork + Cluster Bomb want one set per position.
  const desiredSetCount =
    attackType === "sniper" || attackType === "battering_ram"
      ? 1
      : Math.max(1, positionCount);

  // Keep the editors array length in sync with `desiredSetCount`. We
  // preserve existing editor state where we can so flipping between
  // attack types doesn't wipe the user's paste.
  useEffect(() => {
    setEditors((prev) => {
      if (prev.length === desiredSetCount) return prev;
      if (prev.length < desiredSetCount) {
        return [...prev, ...Array(desiredSetCount - prev.length).fill(DEFAULT_LIST)];
      }
      return prev.slice(0, desiredSetCount);
    });
  }, [desiredSetCount]);

  // Capture the textarea selection on `mousedown` of the + position
  // button — by the time `click` fires the textarea has lost focus and,
  // in some cases (Chromium, depending on focus-follows-mouse + how the
  // user got there), `selectionStart` and `selectionEnd` have already
  // collapsed to 0/0 or to the cursor position on the wrong line. We
  // also `e.preventDefault()` the mousedown so the textarea keeps focus
  // and the visible selection isn't redrawn during the click animation.
  const pendingSelection = useRef<{ start: number; end: number } | null>(null);

  function captureSelection(e: React.MouseEvent<HTMLButtonElement>) {
    e.preventDefault(); // keep textarea focus + selection visible
    const el = textareaRef.current;
    if (!el) {
      pendingSelection.current = null;
      return;
    }
    pendingSelection.current = {
      start: el.selectionStart,
      end: el.selectionEnd,
    };
  }

  function wrapSelectionAsPosition() {
    const el = textareaRef.current;
    if (!el) return;
    // Prefer the mousedown-captured range; fall back to the live one
    // (covers keyboard activation via Enter / Space).
    const captured = pendingSelection.current;
    pendingSelection.current = null;
    const start = captured?.start ?? el.selectionStart;
    const end = captured?.end ?? el.selectionEnd;
    if (start === end) {
      setErr("Highlight some text in the request first, then click Add position.");
      return;
    }
    // CRITICAL: slice from the textarea's `value`, not the React-state
    // `raw` closure. HTML5 textareas normalise their value to LF-only
    // (per the spec — "the element's API value uses U+000A only"), and
    // `selectionStart` / `selectionEnd` are offsets into that
    // LF-normalised value. The `raw` we hand to the backend often has
    // CRLF (it came from a captured HTTP request via Send-to-Intruder),
    // so slicing `raw` with LF-relative offsets shifts the cut by one
    // char per `\r` skipped — markers end up "lines above" the
    // highlight, with the error compounding per preceding newline.
    const value = el.value;
    const before = value.slice(0, start);
    const sel = value.slice(start, end);
    const after = value.slice(end);
    setRaw(`${before}§${sel}§${after}`);
    setErr(null);
    // Keep focus in the textarea, cursor just after the inserted pair.
    queueMicrotask(() => {
      el.focus();
      el.selectionStart = el.selectionEnd = start + sel.length + 2;
    });
  }

  function updateEditor(i: number, patch: Partial<PayloadEditor>) {
    setEditors((prev) => prev.map((e, idx) => (idx === i ? ({ ...e, ...patch } as PayloadEditor) : e)));
  }

  function setEditorKind(i: number, kind: "list" | "numeric_range") {
    setEditors((prev) =>
      prev.map((e, idx) => {
        if (idx !== i) return e;
        if (kind === e.kind) return e;
        return kind === "list"
          ? { kind: "list", text: "" }
          : { kind: "numeric_range", start: "1", end: "10", step: "1", format: "" };
      }),
    );
  }

  async function start() {
    setErr(null);
    setAttempted(true);
    if (Object.keys(problems).length > 0) return;
    setLaunching(true);
    try {
      const sets = editors.map(editorToSet);
      // A blank pattern means no rule; as a regex it would match everything.
      const match_rule = matchRule?.pattern ? matchRule : null;
      const extract_rules = extractRules
        .filter((r) => r.pattern !== "")
        .map((r) => ({ ...r, name: r.name.trim() }));
      const grep_config: GrepConfig | null =
        match_rule || extract_rules.length > 0 ? { match_rule, extract_rules } : null;
      const args: IntruderLaunchArgs = {
        scheme: item.scheme,
        host: item.host,
        port: item.port,
        ...wireText(binaryBody ? binaryHead(raw, binaryBody) : raw),
        body_b64: binaryBody ? toB64(binaryBody.bytes) : undefined,
        attack_type: attackType,
        payload_sets: sets,
        concurrency: Number(concurrency),
        timeout_ms: Number(timeoutMs),
        auto_content_length: autoContentLength,
        processor_configs: processors,
        grep_config,
      };
      const resp = await api.intruderLaunch(args);
      onLaunched(resp.attack_id);
    } catch (e: unknown) {
      setErr(String(e));
    } finally {
      setLaunching(false);
    }
  }

  return (
    <div className="flex flex-col h-full min-h-0 min-w-0">
      <div className="flex flex-wrap items-center gap-2 px-3 py-1 min-h-10 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="text-fg-2 uppercase tracking-wide">Configure</span>
        <button
          onMouseDown={captureSelection}
          onClick={wrapSelectionAsPosition}
          className="ml-2 px-2 h-7 bg-bg-2 border border-bg-3 rounded hover:bg-bg-3 text-fg-1"
          title="Mark the selected text as a payload position (§…§)"
        >
          Add position
        </button>
        <span className="text-fg-2 ml-2">
          Positions: <span className="text-fg-0 font-mono">{positionCount}</span>
        </span>
        <select
          value={attackType}
          onChange={(e) => setAttackType(e.target.value as AttackType)}
          className="bg-bg-2 border border-bg-3 rounded px-2 h-7 text-fg-1 ml-2"
          aria-label="Attack type"
          title="Attack type"
        >
          <option value="sniper">Sniper</option>
          <option value="battering_ram">Battering Ram</option>
          <option value="pitchfork">Pitchfork</option>
          <option value="cluster_bomb">Cluster Bomb</option>
        </select>
        <label className="flex items-center gap-1 ml-2 text-fg-2">
          Concurrency
          <input
            value={concurrency}
            inputMode="numeric"
            aria-invalid={"concurrency" in problems}
            onChange={(e) => setConcurrency(e.target.value)}
            className="bg-bg-2 w-12 px-1 h-7 rounded text-fg-0"
          />
        </label>
        <label className="flex items-center gap-1 text-fg-2">
          Timeout (ms)
          <input
            value={timeoutMs}
            inputMode="numeric"
            aria-invalid={"timeout" in problems}
            onChange={(e) => setTimeoutMs(e.target.value)}
            className="bg-bg-2 w-16 px-1 h-7 rounded text-fg-0"
          />
        </label>
        <label
          className="flex items-center gap-1 text-fg-2 ml-2"
          title="Rewrite Content-Length to match the body length after each substitution. Turn off only if you're fuzzing the header itself."
        >
          <input
            type="checkbox"
            checked={autoContentLength}
            onChange={(e) => setAutoContentLength(e.target.checked)}
          />
          auto Content-Length
        </label>
        <button
          onClick={start}
          disabled={launching || positionCount === 0}
          className="ml-auto px-3 h-7 bg-ok/20 text-ok rounded whitespace-nowrap disabled:opacity-50"
        >
          {launching ? "Launching…" : "Start attack"}
        </button>
        <DocsLink feature="intruder" className="text-xs" />
        {(problems.concurrency || problems.timeout) && (
          <div className="basis-full">
            <FieldError text={problems.concurrency} />
            <FieldError text={problems.timeout} />
          </div>
        )}
      </div>

      {item.truncated && (
        <div className="px-3 py-1 border-b border-bg-3 bg-warn/10 text-warn text-xs">
          This request was captured incomplete. Part of its body is missing.
        </div>
      )}

      <div className="flex-1 min-h-0 grid grid-rows-[minmax(6rem,1fr)_auto] grid-cols-[minmax(0,1fr)]">
        <div className="flex flex-col min-h-0">
          <textarea
            ref={textareaRef}
            aria-label="Request template"
            value={toLf(raw)}
            onChange={(e) => setRaw(e.target.value)}
            className="flex-1 min-h-0 bg-bg-0 p-3 text-xs font-mono outline-none resize-none overflow-auto"
            spellCheck={false}
          />
          {binaryBody && (
            <BinaryBodyNote
              body={binaryBody}
              onRemove={() => {
                const next = removeBinaryBody({ text: raw, binaryBody });
                updateCfg({ raw: next.text, binaryBody: next.binaryBody });
              }}
            />
          )}
        </div>
        <div className="border-t border-bg-3 bg-bg-1 p-3 text-xs overflow-auto max-h-[60vh]">
          <div className="uppercase tracking-wide text-fg-2 mb-2">
            Payloads · {desiredSetCount} set{desiredSetCount === 1 ? "" : "s"}
            {attackType === "sniper" && " (reused for every position)"}
            {attackType === "battering_ram" && " (same payload in every position)"}
          </div>
          <div className="space-y-3">
            {editors.map((ed, i) => (
              <div key={i} className="border border-bg-3 rounded p-2 bg-bg-0">
                <div className="flex items-center gap-2 mb-2 text-fg-2">
                  <span>Set {i + 1}</span>
                  <select
                    aria-label={`Set ${i + 1} type`}
                    value={ed.kind}
                    onChange={(e) => setEditorKind(i, e.target.value as "list" | "numeric_range")}
                    className="bg-bg-2 border border-bg-3 rounded px-2 h-6 text-fg-1"
                  >
                    <option value="list">list</option>
                    <option value="numeric_range">numeric range</option>
                  </select>
                </div>
                {ed.kind === "list" ? (
                  <textarea
                    aria-label={`Set ${i + 1} payloads`}
                    value={ed.text}
                    onChange={(e) => updateEditor(i, { text: e.target.value })}
                    placeholder="one payload per line"
                    className="w-full bg-bg-0 border border-bg-3 rounded p-2 font-mono text-fg-0 h-24 outline-none resize-none"
                    spellCheck={false}
                  />
                ) : (
                  <div className="grid grid-cols-[repeat(auto-fit,minmax(5rem,1fr))] gap-2 font-mono">
                    <label className="flex flex-col gap-1 text-fg-2">
                      start
                      <input
                        value={ed.start}
                        onChange={(e) => updateEditor(i, { start: e.target.value })}
                        className="min-w-0 bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0"
                      />
                    </label>
                    <label className="flex flex-col gap-1 text-fg-2">
                      end
                      <input
                        value={ed.end}
                        onChange={(e) => updateEditor(i, { end: e.target.value })}
                        className="min-w-0 bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0"
                      />
                    </label>
                    <label className="flex flex-col gap-1 text-fg-2">
                      step
                      <input
                        value={ed.step}
                        onChange={(e) => updateEditor(i, { step: e.target.value })}
                        className="min-w-0 bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0"
                      />
                    </label>
                    <label className="flex flex-col gap-1 text-fg-2">
                      format
                      <input
                        value={ed.format}
                        onChange={(e) => updateEditor(i, { format: e.target.value })}
                        placeholder="%d or %05d"
                        className="min-w-0 bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0"
                      />
                    </label>
                  </div>
                )}
                {ed.kind !== "list" && <FieldError text={problems[`set${i}`]} />}
              </div>
            ))}
          </div>

          <ProcessorsSection
            problems={problems}
            processors={processors}
            setProcessors={setProcessors}
          />
          <GrepSection
            problems={problems}
            matchRule={matchRule}
            setMatchRule={setMatchRule}
            extractRules={extractRules}
            setExtractRules={setExtractRules}
          />
        </div>
      </div>

      {launchErr && (
        <div
          role="alert"
          className="px-3 py-2 text-xs bg-err/10 text-err border-t border-bg-3 break-words"
        >
          {launchErr}
        </div>
      )}
    </div>
  );
}

// ---- processors ---------------------------------------------------------

const PROCESSOR_LABELS: Record<ProcessorConfig["kind"], string> = {
  prefix: "Add prefix",
  suffix: "Add suffix",
  url_encode: "URL encode",
  url_decode: "URL decode",
  base64_encode: "Base64 encode",
  base64_decode: "Base64 decode",
  hex_encode: "Hex encode",
  hex_decode: "Hex decode",
  hash: "Hash",
  hmac: "HMAC",
  regex_replace: "Replace (regex)",
  skip_if_matches: "Skip if it matches (regex)",
};

function defaultProcessor(kind: ProcessorConfig["kind"]): ProcessorConfig {
  switch (kind) {
    case "prefix":
      return { kind: "prefix", text: "" };
    case "suffix":
      return { kind: "suffix", text: "" };
    case "base64_encode":
      return { kind: "base64_encode", flavour: "standard" };
    case "base64_decode":
      return { kind: "base64_decode", flavour: "standard" };
    case "hex_encode":
      return { kind: "hex_encode", upper: false };
    case "hash":
      return { kind: "hash", algo: "sha256" };
    case "hmac":
      return { kind: "hmac", algo: "sha256", key: [] };
    case "regex_replace":
      return { kind: "regex_replace", pattern: "", replacement: "" };
    case "skip_if_matches":
      return { kind: "skip_if_matches", pattern: "" };
    default:
      return { kind } as ProcessorConfig;
  }
}

function ProcessorsSection({
  problems,
  processors,
  setProcessors,
}: {
  problems: Problems;
  processors: ProcessorConfig[];
  setProcessors: React.Dispatch<React.SetStateAction<ProcessorConfig[]>>;
}) {
  const [open, setOpen] = useState(false);

  function addProcessor() {
    setProcessors((prev) => [...prev, defaultProcessor("prefix")]);
    setOpen(true);
  }

  function update(i: number, patch: Partial<ProcessorConfig>) {
    setProcessors((prev) =>
      prev.map((p, idx) =>
        idx === i ? ({ ...p, ...patch } as ProcessorConfig) : p,
      ),
    );
  }

  function setKind(i: number, kind: ProcessorConfig["kind"]) {
    setProcessors((prev) => prev.map((p, idx) => (idx === i ? defaultProcessor(kind) : p)));
  }

  function remove(i: number) {
    setProcessors((prev) => prev.filter((_, idx) => idx !== i));
  }

  function move(i: number, dir: -1 | 1) {
    setProcessors((prev) => {
      const j = i + dir;
      if (j < 0 || j >= prev.length) return prev;
      const next = prev.slice();
      [next[i], next[j]] = [next[j], next[i]];
      return next;
    });
  }

  return (
    <div className="mt-4 border-t border-bg-3 pt-3">
      <div className="flex items-center gap-2">
        <button
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          className="text-fg-2 uppercase tracking-wide text-2xs hover:text-fg-0"
        >
          <span aria-hidden="true">{open ? "▼" : "▶"}</span> Processors · {processors.length}
        </button>
        <button
          onClick={addProcessor}
          aria-label="Add processor"
          className="px-2 h-6 text-2xs bg-bg-2 border border-bg-3 rounded text-fg-1"
        >
          Add
        </button>
      </div>
      {open && (
        <div className="space-y-2 mt-2">
          {processors.map((p, i) => (
            <div key={i} className="border border-bg-3 rounded p-2 bg-bg-0 flex flex-col gap-2">
              <div className="flex items-center gap-2">
                <select
                  aria-label={`Processor ${i + 1} type`}
                  value={p.kind}
                  onChange={(e) => setKind(i, e.target.value as ProcessorConfig["kind"])}
                  className="bg-bg-2 border border-bg-3 rounded px-2 h-6 text-fg-1"
                >
                  {Object.entries(PROCESSOR_LABELS).map(([kind, label]) => (
                    <option key={kind} value={kind}>
                      {label}
                    </option>
                  ))}
                </select>
                <button
                  onClick={() => move(i, -1)}
                  aria-label={`Move processor ${i + 1} up`}
                  disabled={i === 0}
                  className="px-2 h-6 text-2xs bg-bg-2 border border-bg-3 rounded text-fg-1 disabled:opacity-30"
                >
                  ↑
                </button>
                <button
                  onClick={() => move(i, 1)}
                  aria-label={`Move processor ${i + 1} down`}
                  disabled={i === processors.length - 1}
                  className="px-2 h-6 text-2xs bg-bg-2 border border-bg-3 rounded text-fg-1 disabled:opacity-30"
                >
                  ↓
                </button>
                <button
                  onClick={() => remove(i)}
                  aria-label={`Remove processor ${i + 1}`}
                  className="ml-auto px-2 h-6 text-2xs bg-err/20 text-err rounded"
                >
                  ✕
                </button>
              </div>
              <ProcessorArgsEditor
                processor={p}
                onChange={(patch) => update(i, patch)}
              />
              <FieldError text={problems[`processor${i}`]} />
              <ProcessorTester processor={p} />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function ProcessorArgsEditor({
  processor,
  onChange,
}: {
  processor: ProcessorConfig;
  onChange: (patch: Partial<ProcessorConfig>) => void;
}) {
  switch (processor.kind) {
    case "prefix":
    case "suffix":
      return (
        <input
          value={processor.text}
          onChange={(e) => onChange({ text: e.target.value } as Partial<ProcessorConfig>)}
          aria-label="Text"
          placeholder="text"
          className="bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono"
        />
      );
    case "base64_encode":
    case "base64_decode":
      return (
        <select
          aria-label="Base64 variant"
          value={processor.flavour ?? "standard"}
          onChange={(e) =>
            onChange({ flavour: e.target.value } as Partial<ProcessorConfig>)
          }
          className="bg-bg-2 border border-bg-3 rounded px-2 h-7 text-fg-1 w-fit"
        >
          <option value="standard">standard</option>
          <option value="url_safe">url-safe</option>
          <option value="no_pad">no-pad</option>
        </select>
      );
    case "hex_encode":
      return (
        <label className="flex items-center gap-2 text-fg-2">
          <input
            type="checkbox"
            checked={Boolean(processor.upper)}
            onChange={(e) =>
              onChange({ upper: e.target.checked } as Partial<ProcessorConfig>)
            }
          />
          uppercase
        </label>
      );
    case "hash":
    case "hmac":
      return (
        <div className="flex items-center gap-2">
          <select
            aria-label="Algorithm"
            value={processor.algo}
            onChange={(e) =>
              onChange({ algo: e.target.value } as Partial<ProcessorConfig>)
            }
            className="bg-bg-2 border border-bg-3 rounded px-2 h-7 text-fg-1"
          >
            <option value="md5">md5</option>
            <option value="sha1">sha1</option>
            <option value="sha256">sha256</option>
            <option value="sha384">sha384</option>
            <option value="sha512">sha512</option>
            <option value="blake3">blake3</option>
          </select>
          {processor.kind === "hmac" && (
            <input
              value={new TextDecoder("utf-8", { ignoreBOM: true }).decode(Uint8Array.from(processor.key))}
              onChange={(e) =>
                onChange({
                  key: Array.from(new TextEncoder().encode(e.target.value)),
                } as Partial<ProcessorConfig>)
              }
              aria-label="HMAC key"
              placeholder="key"
              className="min-w-0 bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono flex-1"
            />
          )}
        </div>
      );
    case "regex_replace":
      return (
        <div className="grid grid-cols-2 gap-2">
          <input
            value={processor.pattern}
            onChange={(e) =>
              onChange({ pattern: e.target.value } as Partial<ProcessorConfig>)
            }
            aria-label="Pattern"
            placeholder="pattern"
            className="min-w-0 bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono"
          />
          <input
            value={processor.replacement}
            onChange={(e) =>
              onChange({ replacement: e.target.value } as Partial<ProcessorConfig>)
            }
            aria-label="Replacement"
            placeholder="replacement"
            className="min-w-0 bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono"
          />
        </div>
      );
    case "skip_if_matches":
      return (
        <input
          value={processor.pattern}
          onChange={(e) =>
            onChange({ pattern: e.target.value } as Partial<ProcessorConfig>)
          }
          aria-label="Pattern"
          placeholder="pattern"
          className="bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono"
        />
      );
    default:
      return null;
  }
}

function ProcessorTester({ processor }: { processor: ProcessorConfig }) {
  const [sample, setSample] = useState("");
  const [output, setOutput] = useState<string>("");
  const [err, setErr] = useState<string | null>(null);

  async function test() {
    setErr(null);
    try {
      const r = await api.intruderTestProcessor(processor, sample);
      setOutput(r.printable_preview);
    } catch (e: unknown) {
      setErr(String(e));
    }
  }

  return (
    <div className="grid grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] gap-2 items-center">
      <input
        value={sample}
        onChange={(e) => setSample(e.target.value)}
        aria-label="Sample payload"
        placeholder="sample"
        className="bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono"
      />
      <button
        onClick={test}
        className="px-2 h-7 text-2xs bg-bg-2 border border-bg-3 rounded text-fg-1"
      >
        Test
      </button>
      <div
        className="bg-bg-1 border border-bg-3 rounded px-2 h-7 flex items-center text-fg-0 font-mono text-2xs overflow-hidden"
        title={output}
      >
        {err ? <span className="text-err">{err}</span> : output}
      </div>
    </div>
  );
}

// ---- grep ---------------------------------------------------------------

const SCOPE_LABELS: Record<GrepScope, string> = {
  full: "Whole response",
  headers_only: "Headers",
  body_only: "Body",
};

function ScopeSelect({
  value,
  onChange,
}: {
  value: GrepScope | undefined;
  onChange: (scope: GrepScope) => void;
}) {
  return (
    <select
      aria-label="Search in"
      value={value ?? "full"}
      onChange={(e) => onChange(e.target.value as GrepScope)}
      className="bg-bg-2 border border-bg-3 rounded px-2 h-7 text-fg-1 text-2xs"
    >
      {Object.entries(SCOPE_LABELS).map(([scope, label]) => (
        <option key={scope} value={scope}>
          {label}
        </option>
      ))}
    </select>
  );
}

function GrepSection({
  problems,
  matchRule,
  setMatchRule,
  extractRules,
  setExtractRules,
}: {
  problems: Problems;
  matchRule: MatchRule | null;
  setMatchRule: React.Dispatch<React.SetStateAction<MatchRule | null>>;
  extractRules: ExtractRule[];
  setExtractRules: React.Dispatch<React.SetStateAction<ExtractRule[]>>;
}) {
  const [open, setOpen] = useState(false);

  function updateMatch(patch: Partial<MatchRule>) {
    setMatchRule((prev) => ({
      pattern: prev?.pattern ?? "",
      scope: prev?.scope ?? "full",
      negate: prev?.negate ?? false,
      case_insensitive: prev?.case_insensitive ?? false,
      ...patch,
    }));
  }

  function addExtract() {
    if (extractRules.length >= 8) return;
    setExtractRules((prev) => [
      ...prev,
      { name: `extract${prev.length + 1}`, pattern: "", scope: "full", group: 1, case_insensitive: false },
    ]);
    setOpen(true);
  }

  function updateExtract(i: number, patch: Partial<ExtractRule>) {
    setExtractRules((prev) =>
      prev.map((r, idx) => (idx === i ? { ...r, ...patch } : r)),
    );
  }

  function removeExtract(i: number) {
    setExtractRules((prev) => prev.filter((_, idx) => idx !== i));
  }

  return (
    <div className="mt-4 border-t border-bg-3 pt-3">
      <button
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="text-fg-2 uppercase tracking-wide text-2xs hover:text-fg-0"
      >
        <span aria-hidden="true">{open ? "▼" : "▶"}</span> Grep · match{" "}
        {matchRule?.pattern ? "1" : "0"} · extract{" "}
        {extractRules.filter((r) => r.pattern !== "").length}
      </button>
      {open && (
        <div className="mt-2 space-y-3">
          <div className="border border-bg-3 rounded p-2 bg-bg-0 space-y-2">
            <div className="flex items-center gap-2 text-fg-2 text-2xs">
              <span>Match rule</span>
              {matchRule && (
                <button
                  onClick={() => setMatchRule(null)}
                  className="ml-auto px-2 h-6 text-2xs bg-err/20 text-err rounded"
                >
                  Clear
                </button>
              )}
            </div>
            <input
              value={matchRule?.pattern ?? ""}
              onChange={(e) => updateMatch({ pattern: e.target.value })}
              aria-label="Match pattern"
              placeholder="regex, blank for none"
              className="w-full bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono"
            />
            {matchRule?.pattern && (
              <div className="flex flex-wrap items-center gap-3 text-fg-2 text-2xs">
                <ScopeSelect value={matchRule.scope} onChange={(scope) => updateMatch({ scope })} />
                <label className="flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={Boolean(matchRule.negate)}
                    onChange={(e) => updateMatch({ negate: e.target.checked })}
                  />
                  Invert match
                </label>
                <label className="flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={Boolean(matchRule.case_insensitive)}
                    onChange={(e) => updateMatch({ case_insensitive: e.target.checked })}
                  />
                  Ignore case
                </label>
              </div>
            )}
          </div>

          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <span className="text-fg-2 uppercase tracking-wide text-2xs">Extract rules ({extractRules.length}/8)</span>
              <button
                onClick={addExtract}
                aria-label="Add extract rule"
                disabled={extractRules.length >= 8}
                className="px-2 h-6 text-2xs bg-bg-2 border border-bg-3 rounded text-fg-1 disabled:opacity-50"
              >
                Add
              </button>
            </div>
            {extractRules.map((r, i) => (
              <div key={i} className="border border-bg-3 rounded p-2 bg-bg-0 flex flex-wrap gap-2 items-center">
                <input
                  value={r.name}
                  onChange={(e) => updateExtract(i, { name: e.target.value })}
                  aria-label="Column name"
                  placeholder="column name"
                  className="w-28 bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono text-2xs"
                />
                <input
                  value={r.pattern}
                  onChange={(e) => updateExtract(i, { pattern: e.target.value })}
                  aria-label="Extract pattern"
                  placeholder="regex with a capture group, blank for none"
                  className="flex-1 min-w-[8rem] bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono text-2xs"
                />
                <ScopeSelect
                  value={r.scope}
                  onChange={(scope) => updateExtract(i, { scope })}
                />
                <input
                  type="number"
                  min={0}
                  aria-label="Capture group"
                  title="Capture group"
                  value={r.group ?? ""}
                  onChange={(e) =>
                    updateExtract(i, {
                      group: e.target.value === "" ? undefined : Number(e.target.value),
                    })
                  }
                  className="w-14 bg-bg-0 border border-bg-3 rounded px-2 h-7 text-fg-0 font-mono text-2xs"
                />
                <button
                  onClick={() => removeExtract(i)}
                  aria-label={`Remove extract rule ${i + 1}`}
                  className="px-2 h-7 text-2xs bg-err/20 text-err rounded"
                >
                  ✕
                </button>
                {problems[`extract${i}`] && (
                  <div className="basis-full">
                    <FieldError text={problems[`extract${i}`]} />
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
