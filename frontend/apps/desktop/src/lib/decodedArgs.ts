import { decodeText, fromB64 } from "./rawHttp";

export interface DecodedArg {
  /** Argument name without its `_b64` suffix. */
  name: string;
  /** Null when the bytes are not text. */
  text: string | null;
  size: number;
}

// Control, zero-width and direction characters could hide or reorder what the
// operator is approving.
const HIDDEN = /(?![\n\t])[\p{Cc}\p{Cf}\u2028\u2029]/gu;

function visible(text: string): string {
  return text
    .replace(/\r\n/g, "\n")
    .replace(HIDDEN, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
}

/** Every base64 argument of a tool call, decoded for display. */
export function decodedArgs(args: unknown): DecodedArg[] {
  if (typeof args !== "object" || args === null) return [];
  return Object.entries(args).flatMap(([key, value]) => {
    if (typeof value !== "string") return decodedArgs(value);
    if (!key.endsWith("_b64") || value === "") return [];
    try {
      const bytes = fromB64(value);
      const text = decodeText(bytes);
      return [
        { name: key.slice(0, -4), text: text === null ? null : visible(text), size: bytes.length },
      ];
    } catch {
      return [];
    }
  });
}
