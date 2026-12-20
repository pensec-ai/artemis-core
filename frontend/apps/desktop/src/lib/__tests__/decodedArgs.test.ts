import { describe, it, expect } from "vitest";
import { decodedArgs } from "../decodedArgs";
import { toB64 } from "../rawHttp";

const b64 = (s: string) => toB64(new TextEncoder().encode(s));

describe("decodedArgs", () => {
  it("decodes base64 arguments at any depth", () => {
    const args = {
      host: "app.test",
      raw_b64: b64("GET / HTTP/1.1\r\nHost: app.test\r\n\r\n"),
      steps: [{ body_b64: b64("é") }],
    };
    expect(decodedArgs(args)).toEqual([
      { name: "raw", text: "GET / HTTP/1.1\nHost: app.test\n\n", size: 34 },
      { name: "body", text: "é", size: 2 },
    ]);
  });

  it("shows characters that could hide part of the request", () => {
    const [arg] = decodedArgs({ raw_b64: b64("a\u202eb\rc\u200b") });
    expect(arg.text).toBe("a\\u{202e}b\\u{d}c\\u{200b}");
  });

  it("reports binary data and skips what is not base64", () => {
    expect(decodedArgs({ raw_b64: toB64(Uint8Array.of(0xff, 0)) })).toEqual([
      { name: "raw", text: null, size: 2 },
    ]);
    expect(decodedArgs({ raw_b64: "%%%", n: 1, x: null })).toEqual([]);
    expect(decodedArgs("{}")).toEqual([]);
  });
});
