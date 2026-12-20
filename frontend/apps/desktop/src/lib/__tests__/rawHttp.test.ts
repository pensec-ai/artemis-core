import { describe, it, expect } from "vitest";
import {
  decodeMessage,
  encodeText,
  fromB64,
  removeBinaryBody,
  restoreLineEndings,
  splitMessage,
  toLf,
  updateContentLength,
  wireMessage,
  withContentLength,
  type HttpMessage,
} from "../rawHttp";

const HEAD = "POST /u HTTP/1.1\r\nHost: app.test";

describe("splitMessage", () => {
  it("accepts CRLF and LF separators", () => {
    expect(splitMessage("A\r\nB: 1\r\n\r\nx\n\ny")).toEqual({
      head: "A\r\nB: 1",
      separator: "\r\n\r\n",
      body: "x\n\ny",
    });
    expect(splitMessage("A\nB: 1\n\nbody").body).toBe("body");
  });

  it("treats a message without a blank line as head only", () => {
    expect(splitMessage("A\r\nB: 1")).toEqual({ head: "A\r\nB: 1", separator: "", body: "" });
  });
});

describe("restoreLineEndings", () => {
  it("restores CRLF in the head", () => {
    const original = `${HEAD}\r\n\r\n`;
    const edited = toLf(original).replace("/u", "/v");
    expect(restoreLineEndings(edited, original)).toBe("POST /v HTTP/1.1\r\nHost: app.test\r\n\r\n");
  });

  it("restores CRLF in an edited body that used it exclusively", () => {
    const original = `${HEAD}\r\n\r\n--b\r\nX: 1\r\n\r\nold\r\n--b--\r\n`;
    const edited = toLf(original).replace("old", "new");
    expect(restoreLineEndings(edited, original)).toBe(original.replace("old", "new"));
  });

  it("leaves an edited LF body as LF", () => {
    const original = `${HEAD}\r\n\r\n{\n"a":1\n}`;
    const edited = toLf(original).replace('"a":1', '"a":2');
    expect(restoreLineEndings(edited, original)).toBe(original.replace('"a":1', '"a":2'));
  });

  it("keeps a mixed-ending body intact when only the head changes", () => {
    const original = `${HEAD}\r\n\r\na\r\nb\nc`;
    const edited = toLf(original).replace("Host", "X-Host");
    expect(restoreLineEndings(edited, original)).toBe(original.replace("Host", "X-Host"));
  });
});

describe("updateContentLength", () => {
  it("updates an existing header to the UTF-8 byte length", () => {
    expect(updateContentLength(`${HEAD}\r\ncontent-length: 1\r\nA: b\r\n\r\né€`)).toBe(
      `${HEAD}\r\ncontent-length: 5\r\nA: b\r\n\r\né€`,
    );
  });

  it("sets the header to 0 when the body was removed", () => {
    expect(updateContentLength(`${HEAD}\r\nContent-Length: 9\r\n\r\n`)).toContain(
      "Content-Length: 0\r\n\r\n",
    );
  });

  it("adds the header only when there is a body", () => {
    expect(updateContentLength(`${HEAD}\r\n\r\nabc`)).toBe(
      `${HEAD}\r\nContent-Length: 3\r\n\r\nabc`,
    );
    expect(updateContentLength(`${HEAD}\r\n\r\n`)).toBe(`${HEAD}\r\n\r\n`);
  });

  it("leaves chunked requests alone, with or without Content-Length", () => {
    const chunked = `${HEAD}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n`;
    expect(updateContentLength(chunked)).toBe(chunked);
    const both = `${HEAD}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG`;
    expect(updateContentLength(both)).toBe(both);
  });
});

describe("exact bytes", () => {
  const bytes = (...parts: (string | number[])[]) =>
    parts.flatMap((p) => (typeof p === "string" ? Array.from(new TextEncoder().encode(p)) : p));
  const sent = (m: HttpMessage) => {
    const wire = wireMessage(m);
    return Array.from(wire.raw_b64 ? fromB64(wire.raw_b64) : encodeText(wire.raw ?? ""));
  };

  it.each([
    ["a binary body", bytes("POST / HTTP/1.1\r\nA: 1\r\n\r\n", [0, 255, 13, 10, 10, 0xc2, 0xa7])],
    ["every byte value", bytes("POST / HTTP/1.1\r\n\r\n", [...Array(256).keys()])],
    ["LF line endings", bytes("POST / HTTP/1.1\nA: 1\n\n", [0xfe, 10])],
    ["a Latin-1 header", bytes("GET / HTTP/1.1\r\nA: caf", [0xe9], "\r\nB: \u20ac\ud83d\ude00\r\n\r\ntext")],
    ["a byte order mark", bytes("POST / HTTP/1.1\r\n\r\n", [0xef, 0xbb, 0xbf], "x")],
    ["no blank line", bytes("GET ", [0x80, 0xed, 0xb2, 0x80])],
  ])("replays %s unchanged", (_name, raw) => {
    expect(sent(decodeMessage(Uint8Array.from(raw)))).toEqual(raw);
  });

  it("keeps a binary body through head edits and corrects its length", () => {
    const raw = bytes("POST /a HTTP/1.1\r\nContent-Length: 9\r\n\r\n", [255, 0, 10]);
    const m = decodeMessage(Uint8Array.from(raw));
    expect(m.text).toBe("POST /a HTTP/1.1\r\nContent-Length: 9");
    const text = restoreLineEndings(`${toLf(m.text).replace("/a", "/b")}\nX: 1\n\n`, m.text);
    expect(sent(withContentLength({ ...m, text }))).toEqual(
      bytes("POST /b HTTP/1.1\r\nContent-Length: 3\r\nX: 1\r\n\r\n", [255, 0, 10]),
    );
    expect(removeBinaryBody(m).text).toBe("POST /a HTTP/1.1\r\nContent-Length: 9\r\n\r\n");
  });
});
