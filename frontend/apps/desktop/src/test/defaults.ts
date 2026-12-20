// Default invoke handlers so every view mounts cleanly without each test
// re-stating the boilerplate backend responses. These return empty / minimal
// shapes (the "nothing captured yet" state). Individual tests override the
// handful of commands they actually exercise via `setInvoke`.

import { setInvokes, type InvokeHandler } from "./mocks/tauri-core";

export const DEFAULT_INVOKES: Record<string, InvokeHandler> = {
  // Core status / proxy.
  status: () => ({
    data_dir: "/tmp/artemis-test",
    proxy_listen: null,
    ca_cert_pem_first_line: "-----BEGIN CERTIFICATE-----",
  }),
  list_history: () => [],
  history_count: () => 0,
  site_map: () => [],

  // Interceptor (also read by the NavProvider on mount).
  interceptor_status: () => ({ enabled: false, pending: 0 }),
  interceptor_list: () => [],
  interceptor_rules_get: () => ({ default_action: "intercept", rules: [] }),
  intercept_ws_status: () => false,
  intercept_ws_pending: () => [],

  // Scope.
  scope_get: () => [],

  // Decoder.
  decoder_list_ops: () => [],
  decoder_run: () => ({ steps: [], final_bytes: [] }),

  // Comparer.
  comparer_diff: () => ({
    granularity: "word",
    spans: [],
    stats: { added: 0, removed: 0, similarity: 1, equal_runs: 0 },
  }),

  // Repeater.
  repeater_list: () => [],

  // Intruder.
  intruder_status: (args) => ({
    attack_id: args?.attackId,
    state: "done",
    sent: 0,
    total: 0,
    elapsed_ms: 0,
    error: null,
    attack_type: "sniper",
    extracted_columns: [],
  }),
  intruder_results: () => ({ items: [], total: 0, done: true }),

  // Findings / Issues.
  findings_list: () => [],

  // Organizer.
  organizer_list: () => [],

  // Collaborator.
  collaborator_interactions: () => [],
  collaborator_status: () => ({
    mode: "local",
    health: "local",
    healthReason: null,
    payloadsIssued: 0,
    interactionsSeen: 0,
  }),

  // Scheduler.
  schedules_list: () => [],

  // Sessions.
  macros_list: () => [],
  session_rules_list: () => [],

  // Extensions / plugins.
  plugins_list: () => [],
  plugins_installed: () => [],
  plugins_dir: () => "",
  plugins_subprocess_allowed: () => false,

  // Settings panels.
  mcp_gateway_status: () => ({ running: false, url: null, port: null, token: null }),
  network_settings_get: () => ({ allowPrivateTargets: false, lockedByEnv: false }),
  ratelimit_get: () => ({ defaultRatePerSec: null, defaultConcurrency: 4, hosts: [] }),

  // Agent.
  provider_list: () => [],
  agent_list_sessions: () => [],
  agent_tools_list: () => [],
  agent_memory_query: () => [],
  agent_audit_list: () => [],
  agent_default_system_prompt: () => "",
  agent_session_get_system_prompt: () => null,
  engagement_list: () => [],
  mcp_list_pending: () => [],
};

export function installDefaults(): void {
  setInvokes(DEFAULT_INVOKES);
}
