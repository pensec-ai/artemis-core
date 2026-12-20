// Raw HTTP text helpers for the request / response editors. A textarea's value
// only ever contains LF, so edited text needs its CRLFs restored before it
// goes back on the wire.

import type { WireMessage } from "../ipc";

export interface SplitMessage {
  /** Start line and headers, without the blank line. */
  head: string;
  /** The line break ending the last header plus the blank line; "" if absent. */
  separator: string;
  body: string;
}

/** Split a message at its first blank line, accepting CRLF or LF endings. */
export function splitMessage(raw: string): SplitMessage {
  const m = /\r?\n\r?\n/.exec(raw);
  if (!m) return { head: raw, separator: "", body: "" };
  return {
    head: raw.slice(0, m.index),
    separator: m[0],
    body: raw.slice(m.index + m[0].length),
  };
}

/** The form a textarea reports for `s`. */
export function toLf(s: string): string {
  return s.replace(/\r\n?/g, "\n");
}

function toCrlf(s: string): string {
  return toLf(s).replace(/\n/g, "\r\n");
}

function isCrlfOnly(s: string): boolean {
  return s.includes("\r\n") && !/[\r\n]/.test(s.replace(/\r\n/g, ""));
}

/** Restore line endings in textarea output. `original` is the message as it was
 *  loaded into the editor: the head always gets CRLF, an untouched body is kept
 *  as it was, and an edited body gets CRLF only if the original body used
 *  nothing else (multipart). */
export function restoreLineEndings(edited: string, original: string): string {
  const next = splitMessage(edited);
  const originalBody = splitMessage(original).body;
  let body = next.body;
  if (toLf(body) === toLf(originalBody)) body = originalBody;
  else if (isCrlfOnly(originalBody)) body = toCrlf(body);
  return toCrlf(next.head) + toCrlf(next.separator) + body;
}

/** Restore the line endings of edited text that is not an HTTP message. */
export function restoreTextEndings(edited: string, original: string): string {
  return isCrlfOnly(original) ? toCrlf(edited) : edited;
}

/** Set Content-Length to the body's byte length, adding the header when a body
 *  has no framing at all. Chunked messages are returned unchanged. */
export function updateContentLength(raw: string): string {
  const { head, separator, body } = splitMessage(raw);
  if (!separator) return raw;
  return setContentLength(head, separator, encodeText(body).length) + separator + body;
}

function setContentLength(head: string, separator: string, length: number): string {
  if (/^transfer-encoding[ \t]*:.*\bchunked\b/im.test(head)) return head;
  if (/^content-length[ \t]*:/im.test(head)) {
    return head.replace(
      /^(content-length[ \t]*:[ \t]*)[^\r\n]*/gim,
      (_, name: string) => `${name}${length}`,
    );
  }
  if (length === 0) return head;
  const eol = separator.startsWith("\r") ? "\r\n" : "\n";
  return `${head}${eol}Content-Length: ${length}`;
}

// -- Exact bytes ------------------------------------------------------------
// Captured messages are bytes, the editors hold text. A byte that is not valid
// UTF-8 becomes the lone surrogate U+DC00 + byte, so any message survives a
// round trip. A binary body is kept apart and never enters the editor.

export interface BinaryBody {
  /** The line break and blank line between the head and the body. */
  separator: string;
  bytes: Uint8Array;
}

export interface HttpMessage {
  /** The whole message, or only its head when `binaryBody` is set. */
  text: string;
  binaryBody: BinaryBody | null;
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Text for `bytes`, or null when they are not text. */
export function decodeText(bytes: Uint8Array): string | null {
  try {
    const text = utf8.decode(bytes);
    return text.includes("\0") ? null : text;
  } catch {
    return null;
  }
}

function decodeEscaped(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b = bytes[i];
    const length = b < 0x80 ? 1 : b < 0xe0 ? 2 : b < 0xf0 ? 3 : 4;
    try {
      out += utf8.decode(bytes.subarray(i, i + length));
      i += length;
    } catch {
      out += String.fromCharCode(0xdc00 + b);
      i += 1;
    }
  }
  return out;
}

// With the `u` flag this matches only lone surrogates, not halves of a pair.
const ESCAPED = /[\udc80-\udcff]/u;

export function encodeText(text: string): Uint8Array {
  const encoder = new TextEncoder();
  if (!ESCAPED.test(text)) return encoder.encode(text);
  const parts = text.split(/([\udc80-\udcff])/u);
  return concat(
    parts.map((s, i) => (i % 2 ? Uint8Array.of(s.charCodeAt(0) - 0xdc00) : encoder.encode(s))),
  );
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function fromB64(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

export function toB64(bytes: Uint8Array): string {
  let s = "";
  // Spreading a whole body would exceed the argument limit.
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

/** Offsets of the end of the head and the start of the body. */
function findBlankLine(bytes: Uint8Array): [number, number] | null {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 10) continue;
    const next = bytes[i + 1] === 13 ? i + 2 : i + 1;
    if (bytes[next] === 10) return [bytes[i - 1] === 13 ? i - 1 : i, next + 1];
  }
  return null;
}

export function decodeMessage(bytes: Uint8Array): HttpMessage {
  const text = decodeText(bytes);
  if (text !== null) return { text, binaryBody: null };
  const split = findBlankLine(bytes);
  if (!split) return { text: decodeEscaped(bytes), binaryBody: null };
  const [headEnd, bodyStart] = split;
  const head = decodeEscaped(bytes.subarray(0, headEnd));
  const separator = decodeEscaped(bytes.subarray(headEnd, bodyStart));
  const body = bytes.slice(bodyStart);
  const bodyText = decodeText(body);
  return bodyText === null
    ? { text: head, binaryBody: { separator, bytes: body } }
    : { text: head + separator + bodyText, binaryBody: null };
}

/** A message from the backend, which sends base64 when it is not text. */
export function loadMessage(raw: string, rawB64?: string): HttpMessage {
  return decodeMessage(rawB64 ? fromB64(rawB64) : encodeText(raw));
}

/** The head and blank line as sent before a binary body. */
export function binaryHead(text: string, body: BinaryBody): string {
  return text.replace(/[\r\n]+$/, "") + body.separator;
}

/** `text` as IPC arguments: base64 only when it holds escaped bytes. */
export function wireText(text: string): WireMessage {
  return ESCAPED.test(text) ? { raw_b64: toB64(encodeText(text)) } : { raw: text };
}

export function wireMessage({ text, binaryBody }: HttpMessage): WireMessage {
  if (!binaryBody) return wireText(text);
  const head = encodeText(binaryHead(text, binaryBody));
  return { raw_b64: toB64(concat([head, binaryBody.bytes])) };
}

/** `updateContentLength` for a message that may have a binary body. */
export function withContentLength(message: HttpMessage): HttpMessage {
  const { text, binaryBody } = message;
  if (!binaryBody) return { text: updateContentLength(text), binaryBody };
  const { head, separator, body } = splitMessage(binaryHead(text, binaryBody));
  const length = encodeText(body).length + binaryBody.bytes.length;
  const next = setContentLength(head, separator, length) + separator + body;
  return { text: next.slice(0, next.length - binaryBody.separator.length), binaryBody };
}

/** Drop a binary body so one can be typed instead. */
export function removeBinaryBody({ text, binaryBody }: HttpMessage): HttpMessage {
  return { text: binaryBody ? binaryHead(text, binaryBody) : text, binaryBody: null };
}
