import type { ProviderKind } from "../ipc";

/** A base URL on the local machine, where a key is optional. */
function isLocalBase(base: string | null): boolean {
  if (!base) return false;
  return /\/\/(localhost|127(?:\.\d{1,3}){3}|\[::1\])(:|\/|$)/i.test(base);
}

/** Cloud providers and remote OpenAI-compatible endpoints need a key; local
 *  ones (Ollama, LM Studio) generally don't. */
export function needsKey(kind: ProviderKind, base: string | null): boolean {
  if (kind === "anthropic" || kind === "openai") return true;
  return !isLocalBase(base);
}
