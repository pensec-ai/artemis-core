// @vitest-environment node
// @ts-ignore The app has no Node types.
import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { buildCurl } from "../curl";

const bytes = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));

/** Run the command in a POSIX shell with `curl` replaced by a function that
 *  reports its arguments and, when asked to read it, its stdin. */
function run(command: string): { args: string[]; stdin: string } {
  const script = `curl() {
    for a in "$@"; do printf '%s\\0' "$a"; done
    case "$*" in *"@-"*) printf 'STDIN\\0'; cat;; esac
  }
  ${command}`;
  const out: string = execFileSync("/bin/sh", ["-c", script]).toString("latin1");
  const end = out.indexOf("\0STDIN\0");
  return {
    args: (end < 0 ? out.slice(0, -1) : out.slice(0, end)).split("\0"),
    stdin: end < 0 ? "" : out.slice(end + 7),
  };
}

describe("buildCurl", () => {
  it("passes shell syntax in the URL, headers and body through as plain text", () => {
    const nasty = "$(echo${IFS}pwned)`id`'\";&|\\!*~";
    const body = `a=${nasty}\nb=%s -d @/etc/passwd`;
    const command = buildCurl(
      "http://t.test:8080",
      bytes(`POST /x?q=${nasty} HTTP/1.1\r\nHost: t.test:8080\r\nX-A: ${nasty}\r\n\r\n${body}`),
    );
    const { args } = run(command);
    expect(args.at(-1)).toBe(`http://t.test:8080/x?q=${nasty}`);
    expect(args).toContain(`X-A: ${nasty}`);
    expect(args[args.indexOf("--data-raw") + 1]).toBe(body);
    expect(args[args.indexOf("-X") + 1]).toBe("POST");
  });

  it("reproduces binary bodies and never emits raw control characters", () => {
    const body = Array.from({ length: 256 }, (_, i) => String.fromCharCode(i)).join("");
    const command = buildCurl(
      "https://t.test",
      bytes(`PUT /\x1b[201~%d HTTP/1.1\r\nX-Esc: a\x1b[31m\xff%s\\'b\r\n\r\n${body}`),
    );
    expect(command.replace(/\n/g, "")).toMatch(/^[\x20-\x7e]*$/);
    const { args, stdin } = run(command);
    expect(stdin).toBe(body);
    expect(args).toContain("X-Esc: a\x1b[31m\xff%s\\'b");
    expect(args[args.indexOf("--request-target") + 1]).toBe("/\x1b[201~%d");
  });

  it("drops connection headers, keeps a changed Host and decodes chunks", () => {
    const { args } = run(
      buildCurl(
        "https://t.test",
        bytes(
          "POST / HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n" +
            "Accept: */*\r\nUser-Agent: UA\r\nX-Empty:\r\nCookie: a=1\r\nCookie: b=2\r\n" +
            "@/etc/passwd: x\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n",
        ),
      ),
    );
    expect(args.filter((_, i) => args[i - 1] === "-H")).toEqual([
      "Host: other.test",
      "Accept: */*",
      "User-Agent: UA",
      "X-Empty;",
      "Cookie: a=1",
      "Cookie: b=2",
      "Content-Type:",
    ]);
    expect(args[args.indexOf("--data-raw") + 1]).toBe("abcde");
  });

  it("sends an empty body when the original declared one", () => {
    const post = buildCurl("http://t.test", bytes("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n"));
    const { args } = run(post);
    expect(args[args.indexOf("--data-raw") + 1]).toBe("");
    expect(run(buildCurl("http://t.test", bytes("HEAD / HTTP/1.1\r\n\r\n"))).args).toContain("--head");
  });
});
