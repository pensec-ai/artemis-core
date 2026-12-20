// Pure decomposition of a raw HTTP message into editable sections. The raw
// textarea in the Repeater / Proxy views is the *source of truth*; the hard
// requirement is byte-fidelity: editing one field must change *exactly* its
// span and leave every other byte — header casing, odd whitespace, duplicate
// params, the request-line version token — verbatim. Parse only decodes a
// value when re-encoding reproduces the original bytes exactly; otherwise it
// falls back to the raw slice with `none` encoding so the field still
// round-trips (showing the wire form).

export type Section = "headers" | "query" | "cookies" | "body";

/** How a field's displayed value maps back onto the wire bytes. `none` splices
 *  the value verbatim; `url` percent-encodes it with `encodeURIComponent`. */
export type FieldEncoding = "none" | "url";

/** One editable field within a section. `valueStart`/`valueEnd` are byte
 *  offsets into the original raw buffer delimiting what an edit replaces. */
export interface Field {
  /** Stable identity within the parsed message (section + index). */
  id: string;
  section: Section;
  /** Display label (decoded where appropriate). */
  name: string;
  /** Display value (decoded where appropriate); edits start from this. */
  value: string;
  valueStart: number;
  valueEnd: number;
  encoding: FieldEncoding;
}

/** The structured projection of a raw message. `fields` is flat (filter by
 *  `section` for rendering) and ordered by position in the buffer. */
export interface Inspected {
  raw: string;
  /** Request-line pieces, when the message is a request. */
  method: string | null;
  target: string | null;
  version: string | null;
  /** The whole first line verbatim (request line or status line). */
  startLine: string;
  /** `true` when the first line looks like an HTTP response status line. */
  isResponse: boolean;
  fields: Field[];
}

export interface FieldEdit {
  id: string;
  value: string;
}

// -- Encoding helpers -------------------------------------------------------

function urlDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

function urlEncode(s: string): string {
  return encodeURIComponent(s);
}

function encodeValue(value: string, encoding: FieldEncoding): string {
  return encoding === "url" ? urlEncode(value) : value;
}

/** Decode a raw slice for display, but only if the decode round-trips exactly
 *  back to the original bytes. Otherwise keep the raw form so edits stay
 *  byte-faithful. Returns the display value + the encoding to splice back. */
function decodeForDisplay(rawSlice: string): { value: string; encoding: FieldEncoding } {
  const decoded = urlDecode(rawSlice);
  if (decoded !== rawSlice && urlEncode(decoded) === rawSlice) {
    return { value: decoded, encoding: "url" };
  }
  return { value: rawSlice, encoding: "none" };
}

// -- Message splitting ------------------------------------------------------

/** Index just past the header/body separator (`\r\n\r\n` or `\n\n`), and the
 *  index where the body starts. Returns `null` when there is no separator
 *  (headers only, no body). */
function findBodyStart(raw: string): number | null {
  const crlf = raw.indexOf("\r\n\r\n");
  const lf = raw.indexOf("\n\n");
  if (crlf !== -1 && (lf === -1 || crlf <= lf)) return crlf + 4;
  if (lf !== -1) return lf + 2;
  return null;
}

/** Split the head (everything before the body separator) into lines, keeping
 *  each line's absolute start offset so field spans stay anchored to the
 *  original buffer. Line text excludes the trailing CR/LF. */
function headLines(raw: string, headEnd: number): { text: string; start: number }[] {
  const out: { text: string; start: number }[] = [];
  let i = 0;
  while (i < headEnd) {
    let nl = raw.indexOf("\n", i);
    if (nl === -1 || nl >= headEnd) nl = headEnd;
    let lineEnd = nl;
    // Trim a trailing CR so the line text matches the on-wire value.
    if (lineEnd > i && raw[lineEnd - 1] === "\r") lineEnd -= 1;
    out.push({ text: raw.slice(i, lineEnd), start: i });
    i = nl + 1;
    if (nl === headEnd) break;
  }
  return out;
}

// -- Pair parsing (query / cookies / urlencoded body) -----------------------

/** Parse `a=1&b=2` style pairs (query / urlencoded body) into fields, with
 *  spans anchored at `base` (the absolute offset of `s[0]`). */
function parsePairs(
  s: string,
  base: number,
  section: Section,
  sep: RegExp,
): Field[] {
  const fields: Field[] = [];
  if (s.length === 0) return fields;
  let idx = 0;
  // Split while tracking the real byte offset of each token, honouring the
  // actual (possibly multi-char) separator length so spans never drift.
  const tokens: { text: string; start: number }[] = [];
  const re = new RegExp(sep.source, "g");
  let cursor = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(s)) !== null) {
    if (m.index === re.lastIndex) {
      re.lastIndex++; // guard against zero-width matches
      continue;
    }
    tokens.push({ text: s.slice(cursor, m.index), start: cursor });
    cursor = m.index + m[0].length;
  }
  tokens.push({ text: s.slice(cursor), start: cursor });
  for (const tok of tokens) {
    const eq = tok.text.indexOf("=");
    if (eq === -1) {
      // Name-only token: the whole token is the editable span.
      const { value, encoding } = decodeForDisplay(tok.text);
      fields.push({
        id: `${section}:${idx++}`,
        section,
        name: value,
        value,
        valueStart: base + tok.start,
        valueEnd: base + tok.start + tok.text.length,
        encoding,
      });
    } else {
      const rawName = tok.text.slice(0, eq);
      const rawVal = tok.text.slice(eq + 1);
      const valStart = base + tok.start + eq + 1;
      const name = urlDecode(rawName);
      const { value, encoding } = decodeForDisplay(rawVal);
      fields.push({
        id: `${section}:${idx++}`,
        section,
        name,
        value,
        valueStart: valStart,
        valueEnd: valStart + rawVal.length,
        encoding,
      });
    }
  }
  return fields;
}

// -- JSON body --------------------------------------------------------------

function skipWs(s: string, i: number): number {
  while (i < s.length && (s[i] === " " || s[i] === "\t" || s[i] === "\n" || s[i] === "\r")) i++;
  return i;
}

/** Given the start of a JSON value, return the exclusive end index. Handles
 *  strings (with escapes), objects/arrays (balanced), and bare primitives. */
function jsonValueEnd(s: string, start: number): number {
  const c = s[start];
  if (c === '"') {
    let i = start + 1;
    while (i < s.length) {
      if (s[i] === "\\") {
        i += 2;
        continue;
      }
      if (s[i] === '"') return i + 1;
      i++;
    }
    return s.length;
  }
  if (c === "{" || c === "[") {
    const open = c;
    const close = c === "{" ? "}" : "]";
    let depth = 0;
    let i = start;
    let inStr = false;
    while (i < s.length) {
      const ch = s[i];
      if (inStr) {
        if (ch === "\\") i += 2;
        else {
          if (ch === '"') inStr = false;
          i++;
        }
        continue;
      }
      if (ch === '"') inStr = true;
      else if (ch === open) depth++;
      else if (ch === close) {
        depth--;
        if (depth === 0) return i + 1;
      }
      i++;
    }
    return s.length;
  }
  // Primitive: number / true / false / null — stop at delimiter.
  let i = start;
  while (i < s.length && !",}] \t\n\r".includes(s[i])) i++;
  return i;
}

/** Parse the top-level keys of a flat-ish JSON object body into fields. Nested
 *  objects/arrays are captured as a single raw value span (editable as raw
 *  JSON). Spans are anchored at `base` (absolute offset of `s[0]`). */
function parseJsonBody(s: string, base: number): Field[] {
  const fields: Field[] = [];
  let i = skipWs(s, 0);
  if (s[i] !== "{") return fields;
  i++;
  let idx = 0;
  while (i < s.length) {
    i = skipWs(s, i);
    if (s[i] === "}") break;
    if (s[i] !== '"') break; // give up on anything we don't recognise
    const keyStart = i;
    const keyEnd = jsonValueEnd(s, keyStart);
    const key = s.slice(keyStart + 1, keyEnd - 1);
    i = skipWs(s, keyEnd);
    if (s[i] !== ":") break;
    i = skipWs(s, i + 1);
    const valStart = i;
    const valEnd = jsonValueEnd(s, valStart);
    // For a string value, make the editable span the inner text (between the
    // quotes); for everything else, the whole token. Either way encoding is
    // `none` so the bytes splice back verbatim.
    const isString = s[valStart] === '"';
    const innerStart = isString ? valStart + 1 : valStart;
    const innerEnd = isString ? valEnd - 1 : valEnd;
    fields.push({
      id: `body:${idx++}`,
      section: "body",
      name: key,
      value: s.slice(innerStart, innerEnd),
      valueStart: base + innerStart,
      valueEnd: base + innerEnd,
      encoding: "none",
    });
    i = skipWs(s, valEnd);
    if (s[i] === ",") i++;
    else break;
  }
  return fields;
}

// -- Content-Type sniffing --------------------------------------------------

function looksUrlEncoded(contentType: string | null, body: string): boolean {
  if (contentType && /application\/x-www-form-urlencoded/i.test(contentType)) return true;
  if (contentType) return false;
  // No content-type: heuristically treat `a=b&c=d` (no spaces/newlines) as a form.
  return /^[^=&\s]+=[^&]*(&[^=&\s]+=[^&]*)*$/.test(body.trim()) && body.includes("=");
}

function looksJson(contentType: string | null, body: string): boolean {
  if (contentType && /application\/(.*\+)?json/i.test(contentType)) return true;
  const t = body.trim();
  return t.startsWith("{") && t.endsWith("}");
}

// -- Public API -------------------------------------------------------------

/** Decompose a raw HTTP request/response into structured, editable fields. */
export function parseMessage(raw: string): Inspected {
  const bodyStart = findBodyStart(raw);
  const headEnd = bodyStart == null ? raw.length : bodyStart - (raw.slice(bodyStart - 4, bodyStart) === "\r\n\r\n" ? 4 : 2);
  const lines = headLines(raw, headEnd);

  const fields: Field[] = [];

  // --- First line (request line or status line). ---
  const first = lines[0] ?? { text: "", start: 0 };
  const startLine = first.text;
  let method: string | null = null;
  let target: string | null = null;
  let version: string | null = null;
  let isResponse = false;

  if (/^HTTP\/\d/i.test(startLine)) {
    isResponse = true;
  } else {
    const sp1 = startLine.indexOf(" ");
    const sp2 = sp1 === -1 ? -1 : startLine.indexOf(" ", sp1 + 1);
    if (sp1 !== -1) {
      method = startLine.slice(0, sp1);
      target = sp2 === -1 ? startLine.slice(sp1 + 1) : startLine.slice(sp1 + 1, sp2);
      version = sp2 === -1 ? null : startLine.slice(sp2 + 1);
      // Query params live inside the request-target after '?'.
      const q = target.indexOf("?");
      if (q !== -1) {
        const queryStr = target.slice(q + 1);
        const queryBase = first.start + sp1 + 1 + q + 1;
        fields.push(...parsePairs(queryStr, queryBase, "query", /&/));
      }
    }
  }

  // --- Header lines. ---
  let contentType: string | null = null;
  let cookieLine: { value: string; base: number } | null = null;
  let headerIdx = 0;
  for (let li = 1; li < lines.length; li++) {
    const line = lines[li];
    if (line.text === "") continue;
    const colon = line.text.indexOf(":");
    if (colon === -1) continue;
    const name = line.text.slice(0, colon);
    // Skip optional whitespace after the colon; the value span starts at the
    // first non-OWS char and runs to end of line (trailing OWS stays in value).
    let vs = colon + 1;
    while (vs < line.text.length && (line.text[vs] === " " || line.text[vs] === "\t")) vs++;
    const rawValue = line.text.slice(vs);
    const valueStart = line.start + vs;

    if (/^cookie$/i.test(name)) {
      cookieLine = { value: rawValue, base: valueStart };
      // Still record the header field so the user can edit the whole line too.
    }
    if (/^content-type$/i.test(name)) contentType = rawValue;

    fields.push({
      id: `headers:${headerIdx++}`,
      section: "headers",
      name,
      value: rawValue,
      valueStart,
      valueEnd: valueStart + rawValue.length,
      encoding: "none",
    });
  }

  // --- Cookies (from the request Cookie header). ---
  if (cookieLine) {
    fields.push(...parsePairs(cookieLine.value, cookieLine.base, "cookies", /;\s?/));
  }

  // --- Body params. ---
  if (bodyStart != null && bodyStart < raw.length) {
    const body = raw.slice(bodyStart);
    if (looksUrlEncoded(contentType, body)) {
      fields.push(...parsePairs(body, bodyStart, "body", /&/));
    } else if (looksJson(contentType, body)) {
      fields.push(...parseJsonBody(body, bodyStart));
    }
  }

  return { raw, method, target, version, startLine, isResponse, fields };
}

/** Apply a single-field edit as a minimal splice on the original buffer. Only
 *  the field's span is replaced (with the re-encoded value); every other byte
 *  is copied verbatim. Unknown field ids return the buffer unchanged. */
export function applyEdit(raw: string, edit: FieldEdit): string {
  const parsed = parseMessage(raw);
  const field = parsed.fields.find((f) => f.id === edit.id);
  if (!field) return raw;
  const encoded = encodeValue(edit.value, field.encoding);
  return raw.slice(0, field.valueStart) + encoded + raw.slice(field.valueEnd);
}

// -- Self-check (no JS test runner in this repo) ----------------------------

const SELF_CHECK_CORPUS: string[] = [
  "GET /api/items?id=1&q=hello+world HTTP/1.1\r\nHost: app.example.com\r\nCookie: session=abc123; theme=dark\r\nAccept: */*\r\n\r\n",
  "POST /login HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 29\r\n\r\nusername=admin&password=hunter2",
  'POST /api/update HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n\r\n{"name": "Ada", "age": 42, "admin": true}',
  "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: session=xyz; HttpOnly\r\n\r\n<html>ok</html>",
  "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
];

/** Returns true when, for every message in the corpus, re-emitting each field
 *  with no change reproduces the input byte-for-byte. Exported so a human (or
 *  a future test runner) can assert byte-fidelity without a framework. */
export function selfCheck(): boolean {
  for (const raw of SELF_CHECK_CORPUS) {
    const parsed = parseMessage(raw);
    // Property 1: splicing every field's current value back in yields the
    // original buffer byte-for-byte (spans are correct + encodings round-trip).
    for (const f of parsed.fields) {
      const out = applyEdit(raw, { id: f.id, value: f.value });
      if (out !== raw) return false;
      // Spans must sit within the buffer and the encoded value must match the
      // original slice exactly.
      if (encodeValue(f.value, f.encoding) !== raw.slice(f.valueStart, f.valueEnd)) {
        return false;
      }
    }
    // Property 2: an edit changes exactly its own span and nothing else.
    const first = parsed.fields[0];
    if (first) {
      const edited = applyEdit(raw, { id: first.id, value: "ZZZ" });
      const before = raw.slice(0, first.valueStart);
      const after = raw.slice(first.valueEnd);
      if (!edited.startsWith(before) || !edited.endsWith(after)) return false;
    }
  }
  return true;
}
