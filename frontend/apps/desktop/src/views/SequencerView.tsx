import { useEffect, useMemo, useRef, useState } from "react";
import clsx from "clsx";
import { api, type SequencerEncoding, type SequencerSession } from "../ipc";
import { useNav } from "../context";
import { DocsLink } from "../components/DocsLink";

export function SequencerView() {
  const { sequencerSeed, clearSequencerSeed } = useNav();
  const [text, setText] = useState("");
  const [encoding, setEncoding] = useState<SequencerEncoding>("raw");
  const [session, setSession] = useState<SequencerSession | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Consume the seed once so re-mounts don't trigger duplicate analyses.
  useEffect(() => {
    if (!sequencerSeed) return;
    setText(sequencerSeed.join("\n"));
    clearSequencerSeed();
  }, [sequencerSeed, clearSequencerSeed]);

  const tokens = useMemo(
    () => text.split(/\r?\n/).filter((line) => line.length > 0),
    [text],
  );

  async function analyze() {
    if (tokens.length === 0) {
      setErr("Paste at least one token (one per line).");
      return;
    }
    setErr(null);
    setBusy(true);
    setSession(null);
    try {
      const s = await api.sequencerAnalyze(tokens, encoding);
      setSession(s);
    } catch (e: unknown) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  // Heuristic: if every non-empty line looks like even-length lowercase
  // hex, default the encoding picker to "hex". Same for base64. Saves the
  // user a click in the common case (tokens fetched from the test target).
  useEffect(() => {
    if (tokens.length === 0) return;
    if (tokens.every((t) => /^[0-9a-fA-F]+$/.test(t) && t.length % 2 === 0)) {
      setEncoding((prev) => (prev === "raw" ? "hex" : prev));
      return;
    }
    if (tokens.every((t) => /^[A-Za-z0-9_+/=-]+$/.test(t))) {
      // Don't auto-flip to base64 — too many short ASCII tokens look like
      // base64 too. Only switch on explicit user action.
    }
  }, [tokens]);

  return (
    <div className="flex flex-col h-full min-h-0">
      <div className="flex items-center gap-2 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="text-fg-2 uppercase tracking-wide">Sequencer</span>
        <span className="text-fg-2 ml-2">
          tokens: <span className="text-fg-0 font-mono">{tokens.length}</span>
        </span>
        <label
          className="flex items-center gap-1 text-fg-2 ml-3"
          title="Decode each token before analysis. Real session tokens are usually hex or base64 — analyzing the encoded ASCII fails Monobit/Poker because the alphabet is only 16 / 64 distinct bytes."
        >
          encoding
          <select
            value={encoding}
            onChange={(e) => setEncoding(e.target.value as SequencerEncoding)}
            className="bg-bg-2 border border-bg-3 rounded px-2 h-7 text-fg-1"
          >
            <option value="raw">raw</option>
            <option value="hex">hex</option>
            <option value="base64">base64</option>
          </select>
        </label>
        <button
          onClick={analyze}
          disabled={busy || tokens.length === 0}
          className="ml-auto px-3 h-7 bg-ok/20 text-ok rounded disabled:opacity-50"
        >
          {busy ? "Analyzing…" : "Analyze"}
        </button>
        <button
          onClick={() => {
            setText("");
            setSession(null);
            setErr(null);
          }}
          className="px-3 h-7 bg-bg-2 border border-bg-3 rounded text-fg-1"
        >
          Clear
        </button>
        <DocsLink feature="sequencer" className="ml-3" />
      </div>

      <div className="flex-1 min-h-0 grid grid-cols-2 gap-px bg-bg-3 overflow-hidden">
        <div className="bg-bg-0 flex flex-col min-h-0">
          <div className="px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3">
            Tokens (one per line)
          </div>
          <textarea
            aria-label="Tokens, one per line"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="paste tokens, one per line"
            spellCheck={false}
            className="flex-1 bg-bg-0 text-xs font-mono p-3 outline-none resize-none overflow-auto"
          />
          {err && (
            <div className="px-3 py-2 text-xs bg-err/10 text-err border-t border-bg-3">
              {err}
            </div>
          )}
        </div>

        <div className="bg-bg-0 flex flex-col min-h-0 overflow-auto">
          {session ? (
            <SessionResults session={session} />
          ) : (
            <div className="m-auto text-fg-2 text-sm">
              Paste tokens and click Analyze.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function SessionResults({ session }: { session: SequencerSession }) {
  return (
    <div className="flex flex-col">
      <div className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 p-3 text-xs border-b border-bg-3">
        <span className="text-fg-2">Verdict</span>
        <VerdictPill verdict={session.overall} />
        <span className="text-fg-2">Tokens</span>
        <span className="font-mono text-fg-0">{session.n_tokens}</span>
        <span className="text-fg-2">Total bits</span>
        <span className="font-mono text-fg-0">{session.total_bits}</span>
        <span className="text-fg-2">Bit entropy</span>
        <span className="font-mono text-fg-0">{session.bit_entropy.toFixed(4)} / 1.0</span>
        <span className="text-fg-2">Char entropy</span>
        <span className="font-mono text-fg-0">{session.char_entropy.toFixed(4)} / 8.0</span>
      </div>

      <div className="px-3 py-2 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3">
        FIPS battery
      </div>
      <div className="grid grid-cols-[1fr_80px_80px_60px] gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 bg-bg-1">
        <div>Test</div>
        <div>Statistic</div>
        <div>p-value</div>
        <div>Result</div>
      </div>
      <div>
        {session.fips_tests.map((t) => (
          <div
            key={t.name}
            className="grid grid-cols-[1fr_80px_80px_60px] gap-2 px-3 py-1 text-xs border-b border-bg-3"
            title={t.note ?? ""}
          >
            <div className="text-fg-1">{t.name}</div>
            <div className="font-mono text-fg-2">{t.statistic.toFixed(3)}</div>
            <div className="font-mono text-fg-2">
              {t.p_value === null ? "—" : t.p_value.toFixed(4)}
            </div>
            <div
              className={clsx(
                "uppercase font-semibold text-2xs",
                t.passed ? "text-ok" : "text-err",
              )}
            >
              {t.passed ? "pass" : "fail"}
            </div>
            {t.note && (
              <div className="col-span-4 text-2xs text-fg-2 italic">{t.note}</div>
            )}
          </div>
        ))}
      </div>

      <div className="px-3 py-2 text-2xs uppercase tracking-wide text-fg-2 border-y border-bg-3 mt-2">
        Per-position entropy
      </div>
      <Heatmap entropy={session.per_position_entropy} />
    </div>
  );
}

function VerdictPill({ verdict }: { verdict: SequencerSession["overall"] }) {
  const cls =
    verdict === "pass"
      ? "bg-ok/25 text-ok"
      : verdict === "weak"
        ? "bg-warn/25 text-warn"
        : "bg-err/25 text-err";
  return (
    <span
      className={clsx(
        "inline-flex items-center px-2 h-6 rounded text-2xs uppercase tracking-wide font-semibold w-fit",
        cls,
      )}
    >
      {verdict}
    </span>
  );
}

function Heatmap({ entropy }: { entropy: number[] }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const W = canvas.width;
    const H = canvas.height;
    ctx.clearRect(0, 0, W, H);
    if (entropy.length === 0) return;
    const cellW = Math.max(2, Math.floor(W / entropy.length));
    const max = Math.max(...entropy, 1e-9);
    for (let i = 0; i < entropy.length; i++) {
      const v = entropy[i] / max; // 0..1
      // Cool-to-warm: low entropy = blue, high = green/yellow.
      const r = Math.round(60 + 195 * v);
      const g = Math.round(60 + 160 * v);
      const b = Math.round(180 - 130 * v);
      ctx.fillStyle = `rgb(${r}, ${g}, ${b})`;
      ctx.fillRect(i * cellW, 0, cellW, H);
    }
  }, [entropy]);

  return (
    <div className="p-3">
      <canvas
        ref={canvasRef}
        width={Math.max(256, entropy.length * 4)}
        height={32}
        className="border border-bg-3 rounded w-full"
        style={{ imageRendering: "pixelated" }}
      />
      <div className="mt-1 text-2xs text-fg-2 font-mono">
        positions 0–{Math.max(0, entropy.length - 1)}; bluer = lower entropy
      </div>
    </div>
  );
}
