// Builds a curl command that replays a stored request. Everything in it comes
// from captured traffic, so it must be inert when pasted into a terminal: each
// argument is single-quoted, and control characters (which a terminal may act
// on while pasting) are only ever written as escapes or base64.

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Above this, Linux refuses a single command-line argument. */
const MAX_ARGUMENT = 100_000;

/** Headers that describe the original connection, or that curl writes itself. */
const SKIP = new Set([
  "connection",
  "content-length",
  "keep-alive",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return utf8.decode(bytes);
  } catch {
    return null;
  }
}

function latin1(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    s += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return s;
}

function fromLatin1(s: string): Uint8Array {
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

/** One shell word for text whose characters each stand for one byte. */
function quoteBytes(s: string): string {
  const text = decodeUtf8(fromLatin1(s));
  if (text != null && !/\p{Cc}/u.test(text)) return shellQuote(text);
  const escaped = s.replace(/[^\w ./:;,=&?-]/g, (c) =>
    `\\${c.charCodeAt(0).toString(8).padStart(3, "0")}`,
  );
  return `"$(printf '${escaped}')"`;
}

function dechunk(body: string): string {
  let out = "";
  let at = 0;
  for (;;) {
    const eol = body.indexOf("\r\n", at);
    const size = /^[0-9a-f]+/i.exec(eol < 0 ? "" : body.slice(at, eol));
    if (!size) throw new Error("The chunked request body is malformed.");
    const length = parseInt(size[0], 16);
    if (length === 0) return out;
    at = eol + 2;
    if (at + length > body.length) throw new Error("The chunked request body is incomplete.");
    out += body.slice(at, at + length);
    at += length + 2;
  }
}

/** `origin` is `scheme://host[:port]`; `raw` is the request as stored. */
export function buildCurl(origin: string, raw: Uint8Array): string {
  const message = latin1(raw);
  const split = message.indexOf("\r\n\r\n");
  const [requestLine, ...lines] = (split < 0 ? message : message.slice(0, split)).split("\r\n");
  let body = split < 0 ? "" : message.slice(split + 4);
  const line = /^(\S+) (.*?)(?: HTTP\/[\d.]+)?$/s.exec(requestLine);
  if (!line) throw new Error("The stored request has no request line.");
  const [, method, target] = line;

  const headers = lines.flatMap((l) => {
    // A name curl could read as `@file` is not a valid header name.
    const m = /^([\w!#$%&'*+.^`|~-]+):[ \t]*(.*?)[ \t]*$/s.exec(l);
    return m ? [{ name: m[1], key: m[1].toLowerCase(), value: m[2] }] : [];
  });
  const has = (key: string) => headers.some((h) => h.key === key);
  if (headers.some((h) => h.key === "transfer-encoding" && /chunked/i.test(h.value))) {
    body = dechunk(body);
  }
  const sendsBody = body !== "" || (has("content-length") && !/^(GET|HEAD)$/.test(method));

  const args: string[] = [];
  if (method === "HEAD" && !sendsBody) args.push("--head");
  else if (method !== "GET" || sendsBody) args.push(`-X ${quoteBytes(method)}`);

  for (const { name, key, value } of headers) {
    if (SKIP.has(key)) continue;
    if (key === "host" && `${origin.split("://")[0]}://${value}` === origin) continue;
    if (key === "accept-encoding") continue;
    // `Name;` is how curl spells a header with an empty value.
    args.push(`-H ${quoteBytes(value ? `${name}: ${value}` : `${name};`)}`);
  }
  // Let curl ask only for encodings it can decode.
  if (has("accept-encoding")) args.push("--compressed");
  // `Name:` stops curl adding a header the original did not have.
  for (const name of ["User-Agent", "Accept", ...(sendsBody ? ["Content-Type"] : [])]) {
    if (!has(name.toLowerCase())) args.push(`-H '${name}:'`);
  }

  let stdin = "";
  if (sendsBody) {
    const text = decodeUtf8(fromLatin1(body));
    if (
      text != null &&
      body.length <= MAX_ARGUMENT &&
      !/[^\P{Cc}\n]/u.test(text)
    ) {
      args.push(`--data-raw ${shellQuote(text)}`);
    } else {
      stdin = `printf %s '${btoa(body)}' | base64 --decode | `;
      args.push("--data-binary @-");
    }
  }

  // curl normalises or rejects anything unusual in a URL, so send it verbatim.
  const plain = /^\/[\x21\x22\x24-\x7e]*$/.test(target);
  if (!plain) args.push(`--request-target ${quoteBytes(target)}`);
  args.push(quoteBytes(origin + (plain ? target : "/")));
  return `${stdin}curl -i --globoff --path-as-is ${args.join(" \\\n  ")}`;
}
