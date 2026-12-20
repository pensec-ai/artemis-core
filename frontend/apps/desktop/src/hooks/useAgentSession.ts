// State for the Arti chats. One turn is driven by
// `api.agentSendTurn(id, text, onEvent)`, which opens a Tauri
// `Channel<AgentEvent>` and resolves when the turn ends. We do NOT use a
// long-lived `onAgentEvent(session)` subscription — events arrive only
// through the per-turn channel callback.
//
// High-tier approvals are NOT handled here: the agent uses the same
// GuiApprovalGateway as the MCP adapter, so the existing McpApprovalHost
// modal pops for them. A `tool_call_needs_approval` event only flips the
// matching tool card to an informational "awaiting approval" state.

import { useCallback, useRef, useState } from "react";
import { api, type AgentEvent, type AgentMessageRow } from "../ipc";
import {
  parseAttachmentMarkers,
  type AgentAttachment,
} from "../context";

export type RenderMode = "markdown" | "plain";

export type TranscriptItem =
  | {
      kind: "user";
      id: string;
      text: string;
      attachments?: AgentAttachment[];
    }
  | {
      kind: "assistant";
      id: string;
      text: string;
      /// Per-bubble override of the global render mode (for mangled
      /// markdown). Undefined = follow the global setting.
      renderOverride?: RenderMode;
    }
  | { kind: "thinking"; id: string; text: string }
  | { kind: "system"; id: string; text: string }
  | {
      kind: "tool";
      id: string;
      name: string;
      /** Absent when the tool is no longer installed. */
      tier?: string;
      args: unknown;
      status: "running" | "needs_approval" | "ok" | "error";
      summary?: string;
      structured?: unknown;
    };

export interface Usage {
  inputTokens: number;
  outputTokens: number;
}

/// Everything shown for one chat. Each chat keeps its own, so a reply that is
/// still arriving lands in its chat whichever one is on screen.
interface ChatState {
  items: TranscriptItem[];
  streaming: boolean;
  usage: Usage;
  error: string | null;
  /// Ids of the items being streamed into, so text and thinking deltas append
  /// to the right block even when they interleave.
  assistantId: string | null;
  thinkingId: string | null;
  /// Whether the stored messages are in `items`.
  history: "none" | "loading" | "loaded";
}

const EMPTY: ChatState = {
  items: [],
  streaming: false,
  usage: { inputTokens: 0, outputTokens: 0 },
  error: null,
  assistantId: null,
  thinkingId: null,
  history: "none",
};

/// Key for messages shown while no chat is selected.
const NO_CHAT = "";

let counter = 0;
const mkId = () => `m_${++counter}`;

const END_TEXT: Record<string, string> = {
  tool_call_cap_hit:
    "Arti reached the tool call limit for one reply. Send a message to continue.",
  max_tokens: "The reply was cut off at the length limit.",
  cancelled: "Stopped.",
  denied: "Stopped because a tool call was denied.",
};

function appendDelta(
  chat: ChatState,
  kind: "assistant" | "thinking",
  text: string,
): ChatState {
  const key = kind === "assistant" ? "assistantId" : "thinkingId";
  const open = chat[key];
  if (open) {
    return {
      ...chat,
      items: chat.items.map((it) =>
        it.id === open && it.kind === kind ? { ...it, text: it.text + text } : it,
      ),
    };
  }
  const id = mkId();
  return { ...chat, [key]: id, items: [...chat.items, { kind, id, text }] };
}

function foldEvent(chat: ChatState, ev: AgentEvent): ChatState {
  switch (ev.kind) {
    case "text":
      return appendDelta(chat, "assistant", ev.text);
    case "thinking":
      return appendDelta(chat, "thinking", ev.text);
    case "tool_call_start":
      // A tool call breaks the current text / thinking run.
      return {
        ...chat,
        assistantId: null,
        thinkingId: null,
        items: [
          ...chat.items,
          {
            kind: "tool",
            id: ev.id,
            name: ev.name,
            tier: ev.tier,
            args: ev.args,
            status: "running",
          },
        ],
      };
    case "tool_call_needs_approval":
      return {
        ...chat,
        items: chat.items.map((it) =>
          it.kind === "tool" && it.id === ev.id ? { ...it, status: "needs_approval" } : it,
        ),
      };
    case "tool_call_result":
      return {
        ...chat,
        items: chat.items.map((it) =>
          it.kind === "tool" && it.id === ev.id
            ? {
                ...it,
                status: ev.ok ? "ok" : "error",
                summary: ev.summary,
                structured: ev.structured,
              }
            : it,
        ),
      };
    case "usage":
      return {
        ...chat,
        usage: {
          inputTokens: chat.usage.inputTokens + ev.input_tokens,
          outputTokens: chat.usage.outputTokens + ev.output_tokens,
        },
      };
    case "turn_end":
      // A clean finish needs no marker, and an error already says why.
      if (!ev.reason || ev.reason === "natural" || chat.error) return chat;
      return addSystem(chat, END_TEXT[ev.reason] ?? "The reply ended early.");
    case "error":
      return { ...chat, error: ev.message };
    default:
      return chat;
  }
}

function addSystem(chat: ChatState, text: string): ChatState {
  return {
    ...chat,
    assistantId: null,
    thinkingId: null,
    items: [...chat.items, { kind: "system", id: mkId(), text }],
  };
}

export function useAgentSession() {
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [chats, setChats] = useState<Record<string, ChatState>>({});
  // Same values, readable from callbacks that outlive a render.
  const currentRef = useRef<string | null>(null);
  const chatsRef = useRef(chats);

  const show = useCallback((id: string | null) => {
    currentRef.current = id;
    setSessionId(id);
  }, []);

  const commit = useCallback((next: Record<string, ChatState>) => {
    chatsRef.current = next;
    setChats(next);
  }, []);

  const put = useCallback(
    (id: string, chat: ChatState) => commit({ ...chatsRef.current, [id]: chat }),
    [commit],
  );

  /// Change a chat that is still open here; late events for a deleted chat
  /// are dropped.
  const patch = useCallback(
    (id: string, fn: (chat: ChatState) => ChatState) => {
      const chat = chatsRef.current[id];
      if (chat) put(id, fn(chat));
    },
    [put],
  );

  const send = useCallback(
    async (
      wireText: string,
      opts?: { displayText?: string; attachments?: AgentAttachment[] },
    ) => {
      const id = currentRef.current;
      if (!id || chatsRef.current[id]?.streaming) return;
      const chat = chatsRef.current[id] ?? EMPTY;
      put(id, {
        ...chat,
        error: null,
        streaming: true,
        assistantId: null,
        thinkingId: null,
        items: [
          ...chat.items,
          {
            kind: "user",
            id: mkId(),
            text: opts?.displayText ?? wireText,
            attachments: opts?.attachments?.length ? opts.attachments : undefined,
          },
        ],
      });
      try {
        await api.agentSendTurn(id, wireText, (ev) => patch(id, (c) => foldEvent(c, ev)));
      } catch (e) {
        patch(id, (c) => ({ ...c, error: String(e) }));
      } finally {
        patch(id, (c) => ({ ...c, streaming: false, assistantId: null, thinkingId: null }));
      }
    },
    [patch, put],
  );

  /// Stop the reply in the chat on screen.
  const cancel = useCallback(async () => {
    const id = currentRef.current;
    if (!id) return;
    try {
      await api.agentCancel(id);
    } catch (e) {
      patch(id, (c) => ({ ...c, error: `Could not stop: ${e}` }));
    }
  }, [patch]);

  /// Create a new chat and show it with an empty transcript.
  const startSession = useCallback(
    async (opts?: {
      model?: string;
      providerId?: string;
      label?: string;
      engagementId?: string;
    }): Promise<string> => {
      const id = await api.agentSessionCreate(opts);
      put(id, { ...EMPTY, history: "loaded" });
      show(id);
      return id;
    },
    [put, show],
  );

  /// Show an existing chat. Its stored messages are read once; after that the
  /// copy in memory is the complete one, since a reply in progress is stored
  /// only when it ends.
  const selectSession = useCallback(
    async (id: string) => {
      show(id);
      const open = chatsRef.current[id];
      if (open && (open.streaming || open.history !== "none")) return;
      put(id, { ...EMPTY, history: "loading" });
      try {
        const [rows, tools] = await Promise.all([
          api.agentLoadMessages(id),
          api.agentToolsList().catch(() => []),
        ]);
        const stored = restoreItems(rows, new Map(tools.map((t) => [t.name, t.tier])));
        // Keep anything added while loading, such as a message just sent.
        patch(id, (c) => ({ ...c, history: "loaded", items: [...stored, ...c.items] }));
      } catch (e) {
        patch(id, (c) => ({
          ...addSystem(c, `Could not load earlier messages: ${e}`),
          history: "none",
        }));
      }
    },
    [patch, put, show],
  );

  /// Show no chat.
  const clearSession = useCallback(() => {
    put(NO_CHAT, EMPTY);
    show(null);
  }, [put, show]);

  /// Forget a deleted chat.
  const removeSession = useCallback(
    (id: string) => {
      const { [id]: _removed, ...rest } = chatsRef.current;
      commit(rest);
      if (currentRef.current === id) clearSession();
    },
    [clearSession, commit],
  );

  /// Append a local-only line (e.g. "Model changed") to one chat, or to the
  /// empty view when `id` is null.
  const appendSystem = useCallback(
    (id: string | null, text: string) => {
      const key = id ?? NO_CHAT;
      put(key, addSystem(chatsRef.current[key] ?? EMPTY, text));
    },
    [put],
  );

  /// Flip one assistant bubble between markdown and plain rendering.
  const setRenderOverride = useCallback(
    (itemId: string, mode: RenderMode) => {
      const id = currentRef.current;
      if (!id) return;
      patch(id, (c) => ({
        ...c,
        items: c.items.map((it) =>
          it.kind === "assistant" && it.id === itemId ? { ...it, renderOverride: mode } : it,
        ),
      }));
    },
    [patch],
  );

  const { items, streaming, usage, error } = chats[sessionId ?? NO_CHAT] ?? EMPTY;

  return {
    sessionId,
    /// The chat on screen right now, for code that resumes after an await.
    currentRef,
    items,
    streaming,
    usage,
    error,
    send,
    cancel,
    startSession,
    selectSession,
    clearSession,
    removeSession,
    appendSystem,
    setRenderOverride,
  };
}

// --- History restore ---------------------------------------------------------

/// Parse a stored `content` string into content blocks. The backend writes
/// `serde_json::to_string(&Vec<ContentBlock>)`; each block is
/// `{ kind: "text" | "tool_use" | "tool_result" | "untrusted_text", … }`.
/// We tolerate an empty string, a bare string, or a single object so a
/// malformed / legacy row degrades gracefully instead of throwing.
function parseBlocks(content: string): unknown[] {
  if (!content) return [];
  try {
    const parsed = JSON.parse(content);
    if (Array.isArray(parsed)) return parsed;
    if (parsed && typeof parsed === "object") return [parsed];
    if (typeof parsed === "string") return [{ kind: "text", text: parsed }];
    return [];
  } catch {
    // Not JSON — treat the whole thing as literal text.
    return [{ kind: "text", text: content }];
  }
}

function blockText(b: unknown): string | null {
  if (typeof b === "string") return b;
  if (b && typeof b === "object") {
    const o = b as Record<string, unknown>;
    if ((o.kind === "text" || o.kind === "untrusted_text") && typeof o.text === "string") {
      return o.text;
    }
  }
  return null;
}

/** Stored messages do not record tiers, so `tiers` supplies them by tool name. */
function restoreItems(rows: AgentMessageRow[], tiers: Map<string, string>): TranscriptItem[] {
  const out: TranscriptItem[] = [];
  for (const r of rows) {
    const blocks = parseBlocks(r.content);
    if (r.role === "user") {
      const text = blocks.map(blockText).filter((t): t is string => t != null).join("");
      const { atts, body } = parseAttachmentMarkers(text);
      if (body.length === 0 && atts.length === 0) continue; // skip empty rows
      out.push({
        kind: "user",
        id: mkId(),
        text: body,
        attachments: atts.length > 0 ? atts : undefined,
      });
    } else if (r.role === "assistant") {
      let textAccum = "";
      for (const b of blocks) {
        const t = blockText(b);
        if (t != null) {
          textAccum += t;
          continue;
        }
        const o = b as Record<string, unknown>;
        if (o && o.kind === "tool_use") {
          if (textAccum) {
            out.push({ kind: "assistant", id: mkId(), text: textAccum });
            textAccum = "";
          }
          const name = typeof o.name === "string" ? o.name : "tool";
          out.push({
            kind: "tool",
            id: typeof o.id === "string" ? o.id : mkId(),
            name,
            tier: tiers.get(name),
            args: o.input ?? {},
            status: "ok",
          });
        }
      }
      if (textAccum) out.push({ kind: "assistant", id: mkId(), text: textAccum });
    } else if (r.role === "tool") {
      for (const b of blocks) {
        const o = b as Record<string, unknown>;
        if (o && o.kind === "tool_result") {
          const i = out.findIndex(
            (x) => x.kind === "tool" && x.id === o.tool_use_id,
          );
          const text = typeof o.text === "string" ? o.text : "";
          if (i >= 0) {
            const t = out[i] as Extract<TranscriptItem, { kind: "tool" }>;
            out[i] = {
              ...t,
              status: o.is_error ? "error" : "ok",
              summary: text || t.summary,
            };
          } else if (text) {
            out.push({ kind: "system", id: mkId(), text });
          }
        }
      }
    }
  }
  return out;
}
