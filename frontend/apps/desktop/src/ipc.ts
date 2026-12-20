// Thin wrapper around the Tauri command surface defined in
// `crates/ipc/src/commands.rs`. Every method on `api` is a typed call
// into one of those Rust functions — keep the signatures mirrored. The
// `args: { … }` nesting you see on most calls is required: Tauri's
// `invoke()` unpacks the top-level object into the command's named
// parameters, and every command that takes a struct has that struct
// named `args`. Changing one side without the other leads to
// "missing required key" errors at runtime.
//
// When the renderer isn't running inside Tauri (plain `vite dev` in a
// browser, Playwright's default setup, etc.) `inTauri` is false and
// every call throws. The dev workflow is therefore `pnpm tauri dev`,
// not `pnpm dev`.
//
// Event helpers (`onProxyEvent`, `onHistoryCleared`, `onInterceptorState`)
// return an unsubscribe function. Always call the unsubscribe in your
// `useEffect` cleanup or you'll leak listeners on hot reload.

import { invoke as tauriInvoke, Channel } from "@tauri-apps/api/core";
import { listen as tauriListen, type UnlistenFn } from "@tauri-apps/api/event";
import type { TargetReport } from "./api/manual";

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export async function onHistoryCleared(cb: () => void): Promise<UnlistenFn> {
  if (!inTauri) return () => {};
  return tauriListen<number>("history-cleared", () => cb());
}

export async function onInterceptorState(
  cb: (s: { enabled: boolean; pending: number }) => void,
): Promise<UnlistenFn> {
  if (!inTauri) return () => {};
  return tauriListen<{ enabled: boolean; pending: number }>("interceptor-state", (ev) =>
    cb(ev.payload),
  );
}

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri) {
    throw new Error(`Tauri command "${cmd}" called outside Tauri runtime`);
  }
  return tauriInvoke<T>(cmd, args);
}

export type StatusResponse = {
  data_dir: string;
  proxy_listen: string | null;
  ca_cert_pem_first_line: string;
};

export type ExchangeSummary = {
  id: string;
  ts: string;
  method: string;
  scheme: string;
  host: string;
  port: number;
  path: string;
  status_code: number | null;
  request_size: number;
  response_size: number;
  latency_ms: number | null;
  tool_source: string;
  protocol: string;
  ws_frame_count: number;
};

/** One Site Map endpoint; `path` has no query string. */
export type Endpoint = { scheme: string; host: string; port: number; path: string };

export type HistoryFilter = {
  host_contains?: string;
  status?: number;
  /** Full-text search; terms need at least 3 characters. */
  search?: string;
  /** Substring of the method, host or path. */
  url_contains?: string;
  /** First digits of the status codes to keep; 0 keeps rows without one. */
  status_classes?: number[];
  endpoint?: Endpoint;
};

export type ExchangeBodies = {
  request: string;
  response: string;
  request_size: number;
  response_size: number;
  request_truncated: boolean;
  response_truncated: boolean;
};

export type ScopeRule = {
  include: boolean;
  host_suffix: string | null;
  host_regex: string | null;
  path_prefix: string | null;
  https_only: boolean;
};

export type FrameDirection = "c2s" | "s2c";

export type ProxyEvent =
  | { type: "proxy_started"; listen: string }
  | { type: "proxy_stopped" }
  | {
      type: "exchange_start";
      id: string;
      method: string;
      host: string;
      port: number;
      path: string;
      tls: boolean;
    }
  | {
      type: "exchange_complete";
      id: string;
      status: number;
      latency_ms: number;
      request_bytes: number;
      response_bytes: number;
    }
  | { type: "exchange_error"; id: string; message: string }
  | {
      type: "request_intercepted";
      id: string;
      method: string;
      host: string;
      port: number;
      path: string;
      tls: boolean;
      size: number;
    }
  | { type: "request_released"; id: string; action: "forward" | "drop" }
  | { type: "response_intercepted"; id: string; status: number; size: number }
  | { type: "response_released"; id: string; action: "forward" | "drop"; edited: boolean }
  | { type: "response_too_large_to_intercept"; id: string; size: number }
  | { type: "h2_stream_start"; id: string; stream_id: number }
  | { type: "websocket_open"; id: string; subprotocol: string | null }
  | {
      type: "websocket_frame";
      id: string;
      direction: FrameDirection;
      opcode: number;
      size: number;
      seq: number;
    }
  | { type: "websocket_close"; id: string; code: number | null };

/** HTTP message bytes: `raw_b64` when they cannot be sent as text. */
export type WireMessage = { raw?: string; raw_b64?: string };

export type InterceptorStatus = { enabled: boolean; pending: number };

export type InterceptDirection = "request" | "response";

export type InterceptedRequestSummary = {
  id: string;
  method: string;
  scheme: string;
  host: string;
  port: number;
  path: string;
  tls: boolean;
  size: number;
  direction: InterceptDirection;
  status?: number;
};

export type InterceptedRequestBody = {
  raw: string;
  /** The exact bytes when the message is not text; `raw` is then empty. */
  raw_b64?: string;
  size: number;
  host: string;
  port: number;
  scheme: string;
  direction: InterceptDirection;
  status?: number;
};

export type InterceptRuleAction = "intercept" | "forward" | "drop";
export type RuleDirection = "request" | "response" | "both";
export type InterceptRule = {
  action: InterceptRuleAction;
  method: string | null;
  host_contains: string | null;
  path_contains: string | null;
  direction: RuleDirection;
  status_min: number | null;
  status_max: number | null;
};
export type InterceptorRulesConfig = {
  default_action: InterceptRuleAction;
  rules: InterceptRule[];
};

// -- Match-and-replace ------------------------------------------------------

export type RewriteDirection = "request" | "response" | "both";
export type MatchType = "literal" | "regex";
export type RewriteTarget =
  | { kind: "header_name" }
  | { kind: "header_value"; name: string }
  | { kind: "first_line" }
  | { kind: "body" }
  | { kind: "query_param"; name: string }
  | { kind: "form_param"; name: string };

export type RewriteRule = {
  id: number;
  position: number;
  enabled: boolean;
  direction: RewriteDirection;
  target: RewriteTarget;
  match_type: MatchType;
  match_text: string;
  replace_text: string;
  method: string | null;
  host_glob: string | null;
  path_glob: string | null;
  status_min: number | null;
  status_max: number | null;
};

export type RewriteTestResult = {
  before: string;
  after: string;
  applications: number;
};

// -- Decoder ---------------------------------------------------------------

export type DecoderDirection = "encode" | "decode";
export type Directions = "encode_only" | "decode_only" | "both";

export type ArgKind = "text" | "bytes" | "choice";
export type ArgSpec = {
  name: string;
  label: string;
  kind: ArgKind;
  default: string | null;
};

export type OpInfo = {
  id: string;
  name: string;
  group: string;
  directions: Directions;
  args: ArgSpec[];
};

export type Step = {
  op_id: string;
  direction: DecoderDirection;
  args: Record<string, string>;
};

export type Pipeline = { steps: Step[] };

export type StepOutput = {
  op_id: string;
  direction: DecoderDirection;
  bytes: number[];
  printable_ratio: number;
  error: string | null;
};

export type RunResult = {
  steps: StepOutput[];
  final_bytes: number[];
};

export type SmartResult = {
  steps: StepOutput[];
  final_bytes: number[];
  recognised: string[];
};

// -- Comparer --------------------------------------------------------------

export type Granularity = "word" | "line" | "byte" | "http_token";
export type ChangeTag = "equal" | "insert" | "delete" | "replace";
export type ByteRange = { start: number; end: number };
export type ChangeSpan = {
  tag: ChangeTag;
  left: ByteRange | null;
  right: ByteRange | null;
  region_tag: string | null;
};
export type DiffStats = {
  added: number;
  removed: number;
  similarity: number;
  equal_runs: number;
};
export type DiffResult = {
  granularity: Granularity;
  spans: ChangeSpan[];
  stats: DiffStats;
};

// -- WebSocket frames -------------------------------------------------------

export type WsFrameDto = {
  seq: number;
  ts: number;
  direction: "c2s" | "s2c";
  opcode: number;
  fin: boolean;
  size: number;
  preview: string | null;
};

export type PendingWsFrame = {
  exchange_id: string;
  seq: number;
  direction: "c2s" | "s2c";
  size: number;
  preview: string;
};

// -- Intruder ---------------------------------------------------------------

export type AttackType = "sniper" | "battering_ram" | "pitchfork" | "cluster_bomb";
export type PayloadSet =
  | { kind: "list"; values: string[] }
  | { kind: "numeric_range"; start: number; end: number; step?: number; format?: string };

// Payload processors.
export type B64Flavour = "standard" | "url_safe" | "no_pad";
export type HashAlgo = "md5" | "sha1" | "sha256" | "sha384" | "sha512" | "blake3";

export type ProcessorConfig =
  | { kind: "prefix"; text: string }
  | { kind: "suffix"; text: string }
  | { kind: "url_encode" }
  | { kind: "url_decode" }
  | { kind: "base64_encode"; flavour?: B64Flavour }
  | { kind: "base64_decode"; flavour?: B64Flavour }
  | { kind: "hex_encode"; upper?: boolean }
  | { kind: "hex_decode" }
  | { kind: "hash"; algo: HashAlgo }
  | { kind: "hmac"; algo: HashAlgo; key: number[] }
  | { kind: "regex_replace"; pattern: string; replacement: string }
  | { kind: "skip_if_matches"; pattern: string };

export type ProcessorTestResult = {
  output: number[] | null;
  printable_preview: string;
};

// Grep match + extract.
export type GrepScope = "full" | "headers_only" | "body_only";
export type MatchRule = {
  pattern: string;
  scope?: GrepScope;
  negate?: boolean;
  case_insensitive?: boolean;
};
export type ExtractRule = {
  name: string;
  pattern: string;
  scope?: GrepScope;
  group?: number;
  case_insensitive?: boolean;
};
export type GrepConfig = {
  match_rule?: MatchRule | null;
  extract_rules?: ExtractRule[];
};

export type IntruderLaunchArgs = {
  scheme: string;
  host: string;
  port: number;
  raw?: string;
  /** Exact template bytes, used instead of `raw`. */
  raw_b64?: string;
  /** Binary body sent unchanged after the template. */
  body_b64?: string;
  attack_type: AttackType;
  payload_sets: PayloadSet[];
  concurrency?: number;
  timeout_ms?: number;
  /// Default-on. Rewrites Content-Length to the actual body length after
  /// payload substitution; turn off only if you're fuzzing the header itself.
  auto_content_length?: boolean;
  /// Payload processor pipeline. Empty / undefined = identity.
  processor_configs?: ProcessorConfig[];
  /// Grep config. Undefined / null = no grep.
  grep_config?: GrepConfig | null;
};

export type IntruderLaunchResponse = { attack_id: string; estimate: number | null };

export type AttackState = "running" | "done" | "cancelled" | "failed";

export type AttackStatus = {
  attack_id: string;
  state: AttackState;
  sent: number;
  total: number | null;
  elapsed_ms: number;
  error: string | null;
  attack_type: AttackType;
  /// Scheme, host and port the attack sends to.
  target: string;
  /// Started by Arti or an MCP client rather than from this tab.
  from_tool: boolean;
  /// Names of the grep extract columns. Empty when the
  /// attack was launched without a grep config.
  extracted_columns: string[];
};

export type IntruderRow = {
  seq: number;
  payload_preview: string;
  status: number;
  response_length: number;
  latency_ms: number;
  error: string | null;
  grep_matched: boolean;
  /// One entry per `extracted_columns`. `null` = rule didn't match.
  extracted: (string | null)[];
};

export type IntruderRowDetail = {
  seq: number;
  request: string;
  response: string;
  request_size: number;
  response_size: number;
};

export type IntruderResultsResponse = {
  items: IntruderRow[];
  total: number;
  done: boolean;
};

export type IntruderEvent =
  | { type: "rows"; attack_id: string; rows: IntruderRow[] }
  | { type: "status"; status: AttackStatus }
  | { type: "done"; status: AttackStatus };

// -- Sequencer --------------------------------------------------------------

/// How the Sequencer should interpret each token before analysis.
/// `raw` passes UTF-8 bytes through unchanged; `hex` and `base64` decode
/// the token first so the FIPS battery sees the underlying random bytes,
/// not the encoded ASCII alphabet. Real session tokens are almost always
/// hex or base64 encoded — analysing the encoded form is what fails
/// Monobit/Poker on raw uniformly-distributed input.
export type SequencerEncoding = "raw" | "hex" | "base64";

export type SequencerVerdict = "pass" | "weak" | "fail";

export type SequencerTestResult = {
  name: string;
  p_value: number | null;
  statistic: number;
  passed: boolean;
  note: string | null;
};

export type SequencerSession = {
  n_tokens: number;
  total_bits: number;
  bit_entropy: number;
  char_entropy: number;
  per_position_entropy: number[];
  fips_tests: SequencerTestResult[];
  overall: SequencerVerdict;
};

// -- Site Map ---------------------------------------------------------------

export type SiteMapNode = {
  scheme: string;
  host: string;
  port: number;
  path: string;
  methods: string[];
  status_codes: number[];
  last_seen: string;
  count: number;
  in_scope: boolean;
};

export const api = {
  inTauri,
  status: () => invoke<StatusResponse>("status"),
  caPem: () => invoke<string>("ca_pem"),
  installCaToSystem: () => invoke<string>("install_ca_to_system"),
  proxyStart: (listen: string) => invoke<string>("proxy_start", { args: { listen } }),
  proxyStop: () => invoke<void>("proxy_stop"),
  launchBrowser: (listen: string) => invoke<string>("launch_browser", { args: { listen } }),
  listHistory: (filter?: HistoryFilter & { limit?: number; before_id?: string; ids?: string[] }) =>
    invoke<ExchangeSummary[]>("list_history", { filter }),
  getExchange: (id: string) => invoke<ExchangeBodies>("get_exchange", { id }),
  /** The complete stored request (request line, headers, undecoded body) as
   *  base64. `truncated` means part of the body was never captured. */
  exchangeRawRequest: (id: string) =>
    invoke<{ b64: string; truncated: boolean }>("exchange_raw_request", { exchangeId: id }),
  clearHistory: () => invoke<number>("clear_history"),
  historyCount: (filter?: HistoryFilter) => invoke<number>("history_count", { filter }),
  scopeGet: () => invoke<ScopeRule[]>("scope_get"),
  /** Both return the resulting list. Edits go through the backend one rule at
   *  a time so they cannot overwrite changes made by Arti or MCP clients. */
  scopeAdd: (rule: ScopeRule) => invoke<ScopeRule[]>("scope_add", { rule }),
  scopeRemove: (rule: ScopeRule) => invoke<ScopeRule[]>("scope_remove", { rule }),
  repeaterCreate: (
    label: string,
    scheme: string,
    host: string,
    port: number,
    raw: string,
    raw_b64?: string,
  ) => invoke<string>("repeater_create", { args: { label, scheme, host, port, raw, raw_b64 } }),
  repeaterList: () =>
    invoke<
      { id: string; label: string; scheme: string; host: string; port: number; history_len: number }[]
    >("repeater_list"),
  repeaterGet: (id: string) =>
    invoke<{
      id: string;
      label: string;
      scheme: string;
      host: string;
      port: number;
      raw: string;
      raw_b64?: string;
    }>("repeater_get", { id }),
  repeaterUpdateTarget: (id: string, scheme: string, host: string, port: number) =>
    invoke<void>("repeater_update_target", { args: { id, scheme, host, port } }),
  repeaterClose: (id: string) => invoke<boolean>("repeater_close", { id }),
  repeaterRename: (id: string, label: string) =>
    invoke<void>("repeater_rename", { args: { id, label } }),
  repeaterSend: (id: string, message: WireMessage = {}, timeout_ms?: number) =>
    invoke<{
      exchange_id: string;
      status: number;
      latency_ms: number;
      response_size: number;
      response: string;
      response_truncated: boolean;
    }>("repeater_send", { args: { id, ...message, timeout_ms } }),
  interceptorStatus: () => invoke<InterceptorStatus>("interceptor_status"),
  interceptorEnable: (on: boolean) => invoke<InterceptorStatus>("interceptor_enable", { on }),
  interceptorList: () => invoke<InterceptedRequestSummary[]>("interceptor_list"),
  interceptorGet: (id: string) => invoke<InterceptedRequestBody>("interceptor_get", { id }),
  interceptorForward: (id: string, edited: WireMessage = {}) =>
    invoke<void>("interceptor_forward", { args: { id, ...edited } }),
  interceptorDrop: (id: string) => invoke<void>("interceptor_drop", { id }),
  interceptorRulesGet: () => invoke<InterceptorRulesConfig>("interceptor_rules_get"),
  interceptorRulesSet: (cfg: { default_action?: InterceptRuleAction; rules: InterceptRule[] }) =>
    invoke<void>("interceptor_rules_set", { args: cfg }),
  intruderLaunch: (args: IntruderLaunchArgs) =>
    invoke<IntruderLaunchResponse>("intruder_launch", { args }),
  intruderStatus: (attack_id: string) =>
    invoke<AttackStatus>("intruder_status", { attackId: attack_id }),
  intruderResults: (attack_id: string, offset?: number, limit?: number) =>
    invoke<IntruderResultsResponse>("intruder_results", {
      args: { attack_id, offset, limit },
    }),
  intruderCancel: (attack_id: string) =>
    invoke<boolean>("intruder_cancel", { attackId: attack_id }),
  intruderGet: (attack_id: string, seq: number) =>
    invoke<IntruderRowDetail>("intruder_get", { args: { attack_id, seq } }),
  intruderTestProcessor: (config: ProcessorConfig, sample: string) =>
    invoke<ProcessorTestResult>("intruder_test_processor", { args: { config, sample } }),
  sequencerAnalyze: (tokens: string[], encoding: SequencerEncoding = "raw") =>
    invoke<SequencerSession>("sequencer_analyze", { args: { tokens, encoding } }),
  sequencerCollectFromIntruder: (attack_id: string, column: string) =>
    invoke<string[]>("sequencer_collect_from_intruder", { args: { attack_id, column } }),
  siteMap: () => invoke<SiteMapNode[]>("site_map"),
  /** Summarise the captured traffic of one scheme, host and port. */
  targetAnalyze: (scheme: string, host: string, port: number) =>
    invoke<TargetReport>("target_analyze", { scheme, host, port }),

  // Response intercept.
  interceptResponseForward: (id: string, edited: WireMessage = {}) =>
    invoke<void>("intercept_response_forward", { args: { id, ...edited } }),
  interceptResponseDrop: (id: string) => invoke<void>("intercept_response_drop", { id }),

  // Match-and-replace rules.
  proxyRulesList: () => invoke<RewriteRule[]>("proxy_rules_list"),
  proxyRulesSet: (rules: RewriteRule[]) => invoke<void>("proxy_rules_set", { args: { rules } }),
  proxyRulesTest: (
    rule: RewriteRule,
    sample: string,
    opts?: { direction?: RewriteDirection; method?: string; host?: string; path?: string; status?: number },
  ) =>
    invoke<RewriteTestResult>("proxy_rules_test", {
      args: { rule, sample, ...(opts ?? {}) },
    }),

  // Decoder.
  decoderRun: (input: string, pipeline: Pipeline) =>
    invoke<RunResult>("decoder_run", { args: { input, pipeline } }),
  decoderSmart: (input: string) => invoke<SmartResult>("decoder_smart", { input }),
  decoderListOps: () => invoke<OpInfo[]>("decoder_list_ops"),

  // Comparer.
  comparerDiff: (left: string, right: string, granularity: Granularity) =>
    invoke<DiffResult>("comparer_diff", { args: { left, right, granularity } }),

  // WebSocket frames + intercept.
  proxyWebsocketFrames: (exchange_id: string, since_seq?: number, limit?: number) =>
    invoke<WsFrameDto[]>("proxy_websocket_frames", {
      args: { exchange_id, since_seq, limit },
    }),
  /** One frame's complete payload as base64. */
  websocketFramePayload: (exchangeId: string, seq: number) =>
    invoke<string>("websocket_frame_payload", { exchangeId, seq }),
  interceptWsEnable: (on: boolean) => invoke<boolean>("intercept_ws_enable", { on }),
  interceptWsStatus: () => invoke<boolean>("intercept_ws_status"),
  interceptWsPending: () => invoke<PendingWsFrame[]>("intercept_ws_pending"),
  /** Full payload of one paused frame, as base64. */
  interceptWsGet: (exchange_id: string, seq: number) =>
    invoke<string>("intercept_ws_get", { exchangeId: exchange_id, seq }),
  interceptWsForward: (
    exchange_id: string,
    seq: number,
    edit: { edited?: string; edited_b64?: string } = {},
  ) => invoke<void>("intercept_ws_forward", { args: { exchange_id, seq, ...edit } }),
  interceptWsDrop: (exchange_id: string, seq: number) =>
    invoke<void>("intercept_ws_drop", { args: { exchange_id, seq } }),

  // ---------------------------------------------------------------------
  // MCP approval gateway (GUI mode).
  // ---------------------------------------------------------------------
  mcpListPending: () => invoke<PendingApproval[]>("mcp_list_pending"),
  mcpResolveApproval: (id: string, allow: boolean) =>
    invoke<void>("mcp_resolve_approval", { id, allow }),
  /** Dispatch a tool call through the in-process registry with the GUI
   *  gateway in the loop. Low/Medium auto-grant; High fires the modal
   *  first and only runs the handler after the operator clicks Allow. */
  mcpDispatch: (tool: string, args: Record<string, unknown>) =>
    invoke<unknown>("mcp_dispatch", { tool, args }),

  // Streamable HTTP MCP gateway (desktop-app transport).
  mcpGatewayStart: (port?: number) =>
    invoke<McpGatewayStatus>("mcp_gateway_start", { port }),
  mcpGatewayStop: () => invoke<McpGatewayStatus>("mcp_gateway_stop"),
  mcpGatewayStatus: () => invoke<McpGatewayStatus>("mcp_gateway_status"),

  // ---------------------------------------------------------------------
  // Copilot agent — multi-provider backend.
  // ---------------------------------------------------------------------
  /** Back-compat single-key setter: routes `key` to the default Anthropic
   *  provider's in-memory slot. Prefer `providerUpsert` with `api_key`. */
  agentSetKey: (key: string) => invoke<void>("agent_set_key", { key }),
  /** True when ANY configured provider currently holds a key in memory. */
  agentHasKey: () => invoke<boolean>("agent_has_key"),

  // -- Providers -------------------------------------------------------
  /** Persist a provider's NON-SECRET config; if `api_key` is supplied it is
   *  held in memory only (never written to SQLite). Returns the id. */
  providerUpsert: (cfg: ProviderUpsertArgs) =>
    invoke<string>("provider_upsert", { cfg }),
  providerList: () => invoke<ProviderInfo[]>("provider_list"),
  providerRemove: (id: string) => invoke<void>("provider_remove", { id }),
  /** Credential / connectivity smoke test against a provider's config +
   *  in-memory key. `providerId` defaults to the default (first ready /
   *  anthropic) provider; `model` defaults to the provider's default_model. */
  providerTest: (providerId?: string, model?: string) =>
    invoke<void>("provider_test", { providerId, model }),
  providerListModels: (providerId: string) =>
    invoke<string[]>("provider_list_models", { providerId }),

  // -- Sessions --------------------------------------------------------
  agentSessionCreate: (opts?: {
    model?: string;
    providerId?: string;
    label?: string;
    /** Omitted / unknown ids resolve to the seeded `ad-hoc` default
     *  server-side. */
    engagementId?: string;
  }) =>
    invoke<string>("agent_session_create", {
      model: opts?.model,
      providerId: opts?.providerId,
      label: opts?.label,
      engagementId: opts?.engagementId,
    }),
  /** List chat sessions, newest-first. Pass an `engagementId` to scope to a
   *  single project ("engagement"); the seeded `"ad-hoc"` engagement also folds
   *  in legacy NULL-engagement sessions. Omit it for every session. */
  agentListSessions: (engagementId?: string) =>
    invoke<AgentSessionRow[]>("agent_list_sessions", { engagementId }),
  agentLoadMessages: (sessionId: string) =>
    invoke<AgentMessageRow[]>("agent_load_messages", { sessionId }),
  agentCancel: (sessionId: string) =>
    invoke<void>("agent_cancel", { sessionId }),
  /** Switch a session's model, optionally repointing to another provider.
   *  Picked up on the next turn; message history is preserved. */
  agentSessionUpdateModel: (sessionId: string, model: string, providerId?: string) =>
    invoke<void>("agent_session_update_model", { sessionId, model, providerId }),
  /** Delete a session (store + in-memory) and cancel any running turn. */
  agentSessionDelete: (sessionId: string) =>
    invoke<void>("agent_session_delete", { sessionId }),
  agentCost: (sessionId: string) =>
    invoke<CostSnapshot>("agent_cost", { sessionId }),

  // -- System prompt ---------------------------------------------------
  agentDefaultSystemPrompt: () => invoke<string>("agent_default_system_prompt"),
  /** The effective prompt for a session (override if set, else default). */
  agentSessionGetSystemPrompt: (sessionId: string) =>
    invoke<string | null>("agent_session_get_system_prompt", { sessionId }),
  /** Set (or reset with `null`) a session's system-prompt override. */
  agentSessionSetSystemPrompt: (sessionId: string, prompt: string | null) =>
    invoke<void>("agent_session_set_system_prompt", { sessionId, prompt }),

  // -- Caps / airgap ---------------------------------------------------
  /** Apply TokenBudget caps to a session and/or toggle the shared airgap.
   *  Omitted fields are left unchanged. */
  agentSessionUpdateCaps: (sessionId: string, caps: AgentCaps) =>
    invoke<void>("agent_session_update_caps", { sessionId, caps }),

  // -- Tools (settings / debug view) -----------------------------------
  agentToolsList: () => invoke<AgentToolInfo[]>("agent_tools_list"),

  // -- Working memory (Phase C) ----------------------------------------
  /** Pin one working-memory row for a session. `kind` is one of
   *  "fact" | "hypothesis" | "plan" | "note". Returns the new row's id. */
  agentMemoryAdd: (sessionId: string, kind: string, content: string) =>
    invoke<string>("agent_memory_add", { sessionId, kind, content }),
  /** Query a session's working-memory rows, newest-first, optionally filtered
   *  to one `kind`. `limit` defaults to 50 server-side. */
  agentMemoryQuery: (sessionId: string, kind?: string, limit?: number) =>
    invoke<MemoryRow[]>("agent_memory_query", { sessionId, kind, limit }),

  // -- Audit chain (Phase F) -------------------------------------------
  /** List a session's hash-chained tool-action audit rows, in chain order
   *  (seq ascending). Read-only view over the existing `agent_actions`. */
  agentAuditList: (sessionId: string) =>
    invoke<AuditActionRow[]>("agent_audit_list", { sessionId }),
  /** Verify a session's audit chain. Reports the first broken link's seq. */
  agentAuditVerify: (sessionId: string) =>
    invoke<AuditVerify>("agent_audit_verify", { sessionId }),

  // -- Engagements (Phase F governance) --------------------------------
  /** Create an engagement from a name + authorization-document text. Returns
   *  the new id; the server computes the blake3 hash + confirmation time. */
  engagementCreate: (name: string, authDocText: string) =>
    invoke<string>("engagement_create", { name, authDocText }),
  /** List all engagements (newest-first; the seeded `ad-hoc` default is
   *  always present). */
  engagementList: () => invoke<Engagement[]>("engagement_list"),
  engagementGet: (id: string) => invoke<Engagement>("engagement_get", { id }),
  engagementSetAirgap: (id: string, on: boolean) =>
    invoke<void>("engagement_set_airgap", { id, on }),
  /** Re-bind an existing session to an engagement (null / unknown -> the
   *  `ad-hoc` default). The new airgap floor applies on the next turn. */
  agentSessionSetEngagement: (sessionId: string, engagementId: string | null) =>
    invoke<void>("agent_session_set_engagement", { sessionId, engagementId }),

  // -- Preference memory -----------------------------------------------
  // Operator-authored preference text layered into the agent's system prompt
  // each turn (like a global + per-project CLAUDE.md). `scope` is either the
  // literal "user" (global preferences, applied to every chat) or an
  // engagement id (that project's preferences).
  /** Read the preference text for a scope. `scope` is "user" (global) or an
   *  engagement id (project). Resolves to null when nothing is stored. */
  preferencesGet: (scope: string) =>
    invoke<string | null>("preferences_get", { scope }),
  /** Upsert the preference text for a scope ("user" = global, else an
   *  engagement id). Empty / whitespace-only content clears the scope. */
  preferencesSet: (scope: string, content: string) =>
    invoke<void>("preferences_set", { scope, content }),

  /** Run one turn, streaming AgentEvents to `onEvent`. Resolves when the
   *  turn completes. */
  agentSendTurn: (
    sessionId: string,
    text: string,
    onEvent: (ev: AgentEvent) => void,
  ) => {
    const ch = new Channel<AgentEvent>();
    ch.onmessage = onEvent;
    return invoke<void>("agent_send_turn", {
      sessionId,
      text,
      onEvent: ch,
    });
  },
};

/** Provider wire kind (serde snake_case). */
export type ProviderKind = "anthropic" | "openai" | "openai_compat";

export interface CompatFlags {
  native_tool_use: boolean;
  streaming: boolean;
  prompt_caching: boolean;
}

/** Argument to `providerUpsert`. `api_key`, when present, is held in memory
 *  only and never persisted. Fields are snake_case (deserialized directly by
 *  the Rust command's struct). */
export interface ProviderUpsertArgs {
  id?: string;
  kind: ProviderKind;
  name: string;
  base_url?: string | null;
  default_model: string;
  flags?: CompatFlags;
  api_key?: string;
}

export interface ProviderInfo {
  id: string;
  kind: ProviderKind;
  name: string;
  base_url: string | null;
  default_model: string;
  flags: CompatFlags;
  has_key: boolean;
}

export interface CostSnapshot {
  input_tokens: number;
  output_tokens: number;
  total_cost_usd: number;
  max_cost_usd: number | null;
}

/** Omitted fields are left unchanged. */
export interface AgentCaps {
  max_output?: number;
  max_cost_usd?: number;
  airgap?: boolean;
}

export interface AgentToolInfo {
  name: string;
  description: string;
  tier: string;
}

export interface MemoryRow {
  id: string;
  session_id: string | null;
  /** "fact" | "hypothesis" | "plan" | "note". */
  kind: string;
  content: string;
  created_at: string;
}

export interface AgentSessionRow {
  id: string;
  created_at: string;
  model: string;
  provider: string;
  title: string | null;
  tokens_in: number;
  tokens_out: number;
  cost_usd: number;
  tip_hash: string;
  /** Null for legacy rows (fall back to `provider`). */
  provider_id: string | null;
  label: string | null;
  /** null = default. */
  system_prompt_override: string | null;
  /** Null for a legacy / unassigned session (treated as the `ad-hoc`
   *  default). */
  engagement_id: string | null;
  /** The session's own toggle; its project may also require airgap. */
  airgap: boolean;
  /** Null = unlimited. */
  max_output: number | null;
  max_cost_usd: number | null;
}

/** One hash-chained audit row. Mirrors history::AuditActionRow. */
export interface AuditActionRow {
  seq: number;
  tool: string;
  args_digest: string;
  outcome: string;
  prev_hash: string;
  this_hash: string;
  created_at: string;
}

/** Result of verifying a session's audit chain. Mirrors
 *  history::AuditVerify. `broken_seq` names the first broken link. */
export interface AuditVerify {
  ok: boolean;
  broken_seq: number | null;
  /** The audit key is missing, or newer than some of the actions. */
  unverifiable: boolean;
}

/** An authorization engagement (governance envelope). Mirrors
 *  history::Engagement. `auth_doc_hash` is the blake3 of `auth_doc_text`. */
export interface Engagement {
  id: string;
  name: string;
  auth_doc_hash: string | null;
  auth_doc_text: string | null;
  airgap: boolean;
  created_at: string;
  confirmed_at: string | null;
  reconfirmed_at: string | null;
}

export interface AgentMessageRow {
  id: string;
  seq: number;
  role: string;
  content: string; // JSON array of ContentBlock
  created_at: string;
}

/** Mirrors agent::AgentEvent (serde tag="kind", snake_case). */
export type AgentEvent =
  | { kind: "text"; text: string }
  | { kind: "thinking"; text: string }
  | {
      kind: "tool_call_start";
      id: string;
      name: string;
      args: unknown;
      tier: string;
    }
  | { kind: "tool_call_needs_approval"; id: string; name: string }
  | {
      kind: "tool_call_result";
      id: string;
      ok: boolean;
      summary: string;
      structured: unknown | null;
    }
  | { kind: "usage"; input_tokens: number; output_tokens: number }
  | { kind: "turn_end"; reason: string }
  | { kind: "error"; message: string };

export interface McpGatewayStatus {
  running: boolean;
  url: string | null;
  port: number | null;
  /** Per-session bearer token; send as `Authorization: Bearer <token>`. */
  token: string | null;
}

export interface PendingApproval {
  id: string;
  tool: string;
  tier: "low" | "medium" | "high";
  source: string;
  client: string;
  args_preview: string;
}

export async function onMcpApprovalPending(
  cb: (a: PendingApproval) => void,
): Promise<UnlistenFn> {
  if (!inTauri) return () => {};
  return tauriListen<PendingApproval>("mcp-approval-pending", (ev) => cb(ev.payload));
}

export interface ResolvedApproval {
  id: string;
  outcome: "allowed" | "denied" | "expired" | "withdrawn";
}

/** Fires when a pending approval ends: answered, expired, or withdrawn
 *  because its caller stopped waiting. */
export async function onMcpApprovalResolved(
  cb: (r: ResolvedApproval) => void,
): Promise<UnlistenFn> {
  if (!inTauri) return () => {};
  return tauriListen<ResolvedApproval>("mcp-approval-resolved", (ev) => cb(ev.payload));
}

export async function onProxyEvent(cb: (e: ProxyEvent) => void): Promise<UnlistenFn> {
  if (!inTauri) return () => {};
  return tauriListen<ProxyEvent>("proxy-event", (ev) => cb(ev.payload));
}

/// Fires when the Rust event forwarder detected a broadcast lag (UI may have
/// missed `n` events). Consumers should re-sync their view against the source
/// of truth (e.g. re-fetch history) rather than relying on per-event deltas.
export async function onProxyEventLagged(cb: (skipped: number) => void): Promise<UnlistenFn> {
  if (!inTauri) return () => {};
  return tauriListen<number>("proxy-event-lagged", (ev) => cb(ev.payload));
}

/// Live updates for a running Intruder attack: new rows, status refreshes,
/// and a terminal `done` event. Scoped to its own Tauri channel so
/// high-rate attack traffic doesn't swamp the shared proxy-event listeners.
export async function onIntruderEvent(cb: (e: IntruderEvent) => void): Promise<UnlistenFn> {
  if (!inTauri) return () => {};
  return tauriListen<IntruderEvent>("intruder-event", (ev) => cb(ev.payload));
}
