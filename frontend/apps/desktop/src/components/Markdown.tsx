// Minimal markdown renderer for agent responses.
//
// Why hand-rolled: the agent's output is constrained — headings, bullets,
// inline code, code blocks, links, bold/italic. Pulling in `react-markdown`
// + `remark-gfm` adds ~80 KB to the desktop bundle, drags in a parser
// that's overkill for this surface, and makes safe rendering harder
// because we'd need to whitelist + sanitize tag-by-tag. A 150-line
// renderer with explicit cases is auditable and predictable.
//
// Security: there is no `dangerouslySetInnerHTML` in this file. Every
// rendered node is a plain React element built from a parsed token,
// so XSS via rogue agent output is structurally impossible.

import { Fragment, useState, type ReactNode } from "react";
import clsx from "clsx";
import { openExternal } from "../lib/openExternal";

export function Markdown({ text, className }: { text: string; className?: string }) {
  const blocks = parseBlocks(text);
  return (
    <div className={clsx("space-y-2", className)}>
      {blocks.map((b, i) => renderBlock(b, i))}
    </div>
  );
}

function ExternalLink({ url, children }: { url: string; children: ReactNode }) {
  const [failed, setFailed] = useState(false);
  return (
    <a
      href={url}
      title={url}
      onClick={(e) => {
        e.preventDefault();
        openExternal(url).then(
          () => setFailed(false),
          () => setFailed(true),
        );
      }}
      className="text-accent underline"
    >
      {children}
      {failed && ` (could not open ${url})`}
    </a>
  );
}

// --- Block-level parser ------------------------------------------------------

type Block =
  | { kind: "p"; text: string }
  | { kind: "heading"; level: 1 | 2 | 3; text: string }
  | { kind: "ul"; items: string[] }
  | { kind: "ol"; items: string[] }
  | { kind: "quote"; text: string }
  | { kind: "code"; lang: string; body: string };

function parseBlocks(input: string): Block[] {
  const lines = input.replace(/\r\n/g, "\n").split("\n");
  const out: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    // Fenced code block.
    const fence = /^```(\w*)\s*$/.exec(line);
    if (fence) {
      const lang = fence[1] ?? "";
      i++;
      const body: string[] = [];
      while (i < lines.length && !/^```\s*$/.test(lines[i])) {
        body.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++; // skip closing fence
      out.push({ kind: "code", lang, body: body.join("\n") });
      continue;
    }
    // Heading.
    const h = /^(#{1,3})\s+(.*)$/.exec(line);
    if (h) {
      out.push({
        kind: "heading",
        level: h[1].length as 1 | 2 | 3,
        text: h[2].trim(),
      });
      i++;
      continue;
    }
    // Block quote: collect consecutive `>`-prefixed lines.
    if (/^>\s?/.test(line)) {
      const body: string[] = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) {
        body.push(lines[i].replace(/^>\s?/, ""));
        i++;
      }
      out.push({ kind: "quote", text: body.join("\n") });
      continue;
    }
    // Bullet list: `-`, `*`, `+` followed by space.
    if (/^[-*+]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^[-*+]\s+/, ""));
        i++;
      }
      out.push({ kind: "ul", items });
      continue;
    }
    // Ordered list: `<n>. ` (any digits).
    if (/^\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\d+\.\s+/, ""));
        i++;
      }
      out.push({ kind: "ol", items });
      continue;
    }
    // Blank line — paragraph separator.
    if (/^\s*$/.test(line)) {
      i++;
      continue;
    }
    // Paragraph: collect consecutive non-blank, non-special lines.
    const para: string[] = [line];
    i++;
    while (
      i < lines.length &&
      !/^\s*$/.test(lines[i]) &&
      !/^```/.test(lines[i]) &&
      !/^#{1,3}\s/.test(lines[i]) &&
      !/^>\s?/.test(lines[i]) &&
      !/^[-*+]\s+/.test(lines[i]) &&
      !/^\d+\.\s+/.test(lines[i])
    ) {
      para.push(lines[i]);
      i++;
    }
    out.push({ kind: "p", text: para.join("\n") });
  }
  return out;
}

// --- Block render ------------------------------------------------------------

function renderBlock(b: Block, key: number): ReactNode {
  switch (b.kind) {
    case "heading": {
      // Constrained to h2/h3/h4 visually so we don't blow up the chat.
      const Tag = ("h" + Math.min(b.level + 1, 4)) as "h2" | "h3" | "h4";
      const sizes = {
        1: "text-base font-semibold",
        2: "text-sm font-semibold",
        3: "text-sm font-semibold text-fg-1",
      } as const;
      return (
        <Tag key={key} className={sizes[b.level]}>
          {renderInline(b.text)}
        </Tag>
      );
    }
    case "p":
      return (
        <p key={key} className="whitespace-pre-wrap leading-relaxed">
          {renderInline(b.text)}
        </p>
      );
    case "ul":
      return (
        <ul key={key} className="list-disc list-outside pl-5 space-y-1">
          {b.items.map((it, j) => (
            <li key={j}>{renderInline(it)}</li>
          ))}
        </ul>
      );
    case "ol":
      return (
        <ol key={key} className="list-decimal list-outside pl-5 space-y-1">
          {b.items.map((it, j) => (
            <li key={j}>{renderInline(it)}</li>
          ))}
        </ol>
      );
    case "quote":
      return (
        <blockquote
          key={key}
          className="border-l-2 border-bg-3 pl-3 text-fg-2 whitespace-pre-wrap"
        >
          {renderInline(b.text)}
        </blockquote>
      );
    case "code":
      return (
        <pre
          key={key}
          className="bg-bg-0 border border-bg-3 rounded p-2 text-2xs font-mono overflow-auto"
          title={b.lang || undefined}
        >
          <code>{b.body}</code>
        </pre>
      );
  }
}

// --- Inline parser -----------------------------------------------------------
//
// One pass that tokenises the line into segments. Order matters:
// inline code wins over bold / italic (so `*foo*` inside backticks stays
// literal); links win over plain text but are matched after the
// emphasis tokens so `[**x**](u)` works.
//
// Streaming-safety invariant: every iteration MUST advance `i` by at
// least one character. The agent's text streams in token-by-token and
// the renderer runs on every partial state, so there is always a
// half-open construct in flight: `**bo` (no closing **), `[link` (no
// `](url)`), `` `cod `` (no closing backtick), and so on. Falling through
// an unmatched special char without advancing `i` means zero progress —
// infinite loop, hung tab. The pending-accumulator pattern below
// guarantees forward progress on every branch.

function renderInline(text: string): ReactNode {
  const out: ReactNode[] = [];
  let key = 0;
  let pending = "";

  // Flush the accumulated plain-text run with bold / italic applied.
  // Cheap to call repeatedly: empty string is a no-op.
  function flush() {
    if (pending.length === 0) return;
    out.push(
      <Fragment key={key++}>{renderEmphasis(pending, () => key++)}</Fragment>,
    );
    pending = "";
  }

  let i = 0;
  while (i < text.length) {
    const c = text[i];
    // Inline code: span between matching backticks.
    if (c === "`") {
      const end = text.indexOf("`", i + 1);
      if (end > i) {
        flush();
        out.push(
          <code
            key={key++}
            className="px-1 py-0.5 bg-bg-0 border border-bg-3 rounded text-2xs font-mono"
          >
            {text.slice(i + 1, end)}
          </code>,
        );
        i = end + 1;
        continue;
      }
      // No closing backtick yet — common during streaming. Treat the
      // bare backtick as literal so we don't hang waiting for it.
      pending += c;
      i++;
      continue;
    }
    // Link: [text](url). Only http(s) URLs are linked.
    if (c === "[") {
      const m = /^\[([^\]]+)\]\(([^)\s]+)\)/.exec(text.slice(i));
      if (m) {
        const [, label, url] = m;
        if (/^https?:\/\//i.test(url)) {
          flush();
          out.push(
            <ExternalLink key={key++} url={url}>
              {renderEmphasis(label, () => key++)}
            </ExternalLink>,
          );
        } else {
          pending += m[0];
        }
        i += m[0].length;
        continue;
      }
      // Mid-stream `[` with no completed `](url)` yet — treat as
      // literal and move on. The closing punctuation either streams
      // in later (re-render flips it to a link) or never does (it
      // was just a stray bracket).
      pending += c;
      i++;
      continue;
    }
    pending += c;
    i++;
  }
  flush();
  return out;
}

/// Apply bold / italic to a plain-text run. We do bold first
/// (`**foo**`) then italic (`*foo*` / `_foo_`) so the longer marker
/// wins. Nested emphasis is best-effort — a single pass is enough for
/// the agent's output and avoids the parser-explosion that markdown's
/// real grammar invites.
function renderEmphasis(text: string, nextKey: () => number): ReactNode[] {
  const out: ReactNode[] = [];
  let rest = text;
  const passes: Array<[RegExp, (inner: string, k: number) => ReactNode]> = [
    [
      /\*\*([^*]+)\*\*/,
      (inner, k) => (
        <strong key={k} className="font-semibold">
          {inner}
        </strong>
      ),
    ],
    [
      /__([^_]+)__/,
      (inner, k) => (
        <strong key={k} className="font-semibold">
          {inner}
        </strong>
      ),
    ],
    [/(?<!\*)\*([^*]+)\*(?!\*)/, (inner, k) => <em key={k}>{inner}</em>],
    [/(?<!_)_([^_]+)_(?!_)/, (inner, k) => <em key={k}>{inner}</em>],
  ];

  outer: while (rest.length > 0) {
    for (const [re, build] of passes) {
      const m = re.exec(rest);
      if (m && m.index >= 0) {
        if (m.index > 0) out.push(rest.slice(0, m.index));
        out.push(build(m[1], nextKey()));
        rest = rest.slice(m.index + m[0].length);
        continue outer;
      }
    }
    out.push(rest);
    rest = "";
  }
  return out;
}
