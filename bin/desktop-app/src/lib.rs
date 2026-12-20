//! Tauri desktop shell. `run()` sets up logging, bootstraps the Artemis runtime
//! (via [`artemis_ipc::Artemis::bootstrap`]), hands it to Tauri's state manager,
//! and registers every `#[tauri::command]` the React frontend can invoke.

use std::sync::Arc;

use artemis_audit::AuditWriter;
use artemis_capability_bus::ToolRegistry;
use artemis_ipc::{
    appdeps_from_artemis, AgentManager, Artemis, GuiApprovalGateway, HttpGatewaySlot,
};
use artemis_tools::{register_all, AppDeps};
use tauri::Manager;
use tracing_subscriber::EnvFilter;

mod native;

/// Turn off macOS text substitutions for this app. Curly quotes and long dashes
/// would silently corrupt requests, payloads and regexes typed into the UI.
#[cfg(target_os = "macos")]
fn disable_text_substitutions() {
    use objc2_foundation::{NSString, NSUserDefaults};

    let defaults = NSUserDefaults::standardUserDefaults();
    for key in [
        "NSAutomaticQuoteSubstitutionEnabled",
        "NSAutomaticDashSubstitutionEnabled",
        "NSAutomaticTextReplacementEnabled",
        "NSAutomaticSpellingCorrectionEnabled",
        "NSAutomaticPeriodSubstitutionEnabled",
        "NSAutomaticCapitalizationEnabled",
        "WebAutomaticQuoteSubstitutionEnabled",
        "WebAutomaticDashSubstitutionEnabled",
        "WebAutomaticTextReplacementEnabled",
        "WebAutomaticSpellingCorrectionEnabled",
    ] {
        defaults.setBool_forKey(false, &NSString::from_str(key));
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // `tracing_subscriber` wires up tracing to stderr. The filter defaults to
    // `info` everywhere except the `artemis` crates themselves, which stay at
    // `debug`. Set `RUST_LOG=trace` to crank everything up.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,artemis=debug")),
        )
        .init();

    #[cfg(target_os = "macos")]
    disable_text_substitutions();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            // Per-user data dir — this is where the SQLite file and blobs
            // live. On Windows this is %APPDATA%\io.artemis.desktop\; on
            // macOS ~/Library/Application Support/io.artemis.desktop/.
            // ARTEMIS_DATA_DIR opens another one, e.g. an imported workspace.
            let data_dir = match std::env::var_os("ARTEMIS_DATA_DIR") {
                Some(dir) if !dir.is_empty() => dir.into(),
                _ => app
                    .path()
                    .app_data_dir()
                    .unwrap_or_else(|_| std::env::temp_dir().join("artemis")),
            };
            artemis_tls_ca::create_data_dir(&data_dir).ok();

            // Bootstrap the runtime on the tokio runtime that Tauri already
            // manages. `block_on` inside `setup` is acceptable because the
            // UI window isn't open yet.
            let bootstrap_dir = data_dir.clone();
            let handle =
                tauri::async_runtime::block_on(
                    async move { Artemis::bootstrap(bootstrap_dir).await },
                )?;

            // Build the in-process MCP context: AppDeps + ToolRegistry sharing
            // engines with the Artemis runtime (see `ipc::mcp::appdeps_from_artemis`).
            let deps = Arc::new(appdeps_from_artemis(&handle));
            let registry: Arc<ToolRegistry<AppDeps>> = Arc::new(ToolRegistry::new());
            register_all(&registry);

            // Audit writer for every MCP-dispatched call.
            let audit_path = data_dir.join("artemis.audit.jsonl");
            let audit =
                tauri::async_runtime::block_on(async { AuditWriter::open(audit_path).await })?;

            // GUI-mode MCP approval gateway. Needs an `AppHandle` to emit
            // the `mcp-approval-pending` event, which is only available
            // inside `setup`. Stored in Tauri state so every mcp_*
            // command can pull it out as State<Arc<GuiApprovalGateway>>.
            let gateway = Arc::new(GuiApprovalGateway::new(app.handle().clone()));

            // Build the plugin host over the live registry and set it on the
            // shared `plugin_host` cell, so the `plugins.*` bus tools + the
            // Extensions tab can reach it. Must happen before `handle`/`deps`/
            // `registry` are moved into Tauri state below.
            artemis_ipc::init_plugin_host(
                &handle,
                deps.clone(),
                registry.clone(),
                gateway.clone() as Arc<dyn artemis_capability_bus::ApprovalGateway>,
                artemis_ipc::plugin_dir(&handle.data_dir),
            );

            // Spawn the per-minute scheduler fire loop. Dispatches
            // due scans/crawls through the registry (gateway + audit).
            let artemis_arc = Arc::new(handle);
            artemis_ipc::spawn_scheduler(
                artemis_arc.clone(),
                deps.clone(),
                registry.clone(),
                gateway.clone() as Arc<dyn artemis_capability_bus::ApprovalGateway>,
            );

            // Grab a handle on the agent store (same SQLite pool) before the
            // runtime is moved into Tauri state — the AgentManager persists
            // its non-secret provider config through it.
            let agent_store = artemis_arc.agent_store.clone();

            artemis_ipc::spawn_event_forwarder(app.handle().clone(), &artemis_arc);
            artemis_ipc::stream_intruder_events(app.handle().clone(), &artemis_arc.intruder);

            // `manage` stashes this value in Tauri's state map so each
            // `#[tauri::command]` can pull it out via `State<Arc<Artemis>>`.
            app.manage(artemis_arc);
            app.manage(deps);
            app.manage(registry);
            app.manage(audit);
            app.manage(gateway);

            // Slot for the Streamable HTTP server. Starts None; the
            // operator toggles it on from Settings.
            let http_slot: HttpGatewaySlot = Default::default();
            app.manage(http_slot);

            // Copilot agent manager (holds in-memory provider keys
            // + live sessions; non-secret provider config persists in the
            // store). Seeds keys from ANTHROPIC_API_KEY / OPENAI_API_KEY at
            // startup so a fresh install with an env key "just works".
            app.manage(Arc::new(AgentManager::new(agent_store)));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            artemis_ipc::status,
            artemis_ipc::ca_pem,
            artemis_ipc::install_ca_to_system,
            artemis_ipc::proxy_start,
            artemis_ipc::proxy_stop,
            artemis_ipc::launch_browser,
            artemis_ipc::list_history,
            artemis_ipc::get_exchange,
            artemis_ipc::exchange_raw_request,
            artemis_ipc::clear_history,
            artemis_ipc::history_count,
            artemis_ipc::scope_get,
            artemis_ipc::scope_set,
            artemis_ipc::scope_add,
            artemis_ipc::scope_remove,
            artemis_ipc::repeater_create,
            artemis_ipc::repeater_list,
            artemis_ipc::repeater_get,
            artemis_ipc::repeater_update_target,
            artemis_ipc::repeater_close,
            artemis_ipc::repeater_rename,
            artemis_ipc::repeater_send,
            artemis_ipc::interceptor_status,
            artemis_ipc::interceptor_enable,
            artemis_ipc::interceptor_list,
            artemis_ipc::interceptor_get,
            artemis_ipc::interceptor_forward,
            artemis_ipc::interceptor_drop,
            artemis_ipc::interceptor_rules_get,
            artemis_ipc::interceptor_rules_set,
            artemis_ipc::intercept_response_forward,
            artemis_ipc::intercept_response_drop,
            artemis_ipc::proxy_rules_list,
            artemis_ipc::proxy_rules_set,
            artemis_ipc::proxy_rules_test,
            artemis_ipc::decoder_run,
            artemis_ipc::decoder_smart,
            artemis_ipc::decoder_list_ops,
            artemis_ipc::comparer_diff,
            artemis_ipc::proxy_websocket_frames,
            artemis_ipc::websocket_frame_payload,
            artemis_ipc::intercept_ws_enable,
            artemis_ipc::intercept_ws_status,
            artemis_ipc::intercept_ws_pending,
            artemis_ipc::intercept_ws_get,
            artemis_ipc::intercept_ws_forward,
            artemis_ipc::intercept_ws_drop,
            artemis_ipc::intruder_launch,
            artemis_ipc::intruder_status,
            artemis_ipc::intruder_results,
            artemis_ipc::intruder_cancel,
            artemis_ipc::intruder_get,
            artemis_ipc::intruder_test_processor,
            artemis_ipc::sequencer_analyze,
            artemis_ipc::sequencer_collect_from_intruder,
            artemis_ipc::site_map,
            artemis_ipc::mcp_list_pending,
            artemis_ipc::mcp_resolve_approval,
            artemis_ipc::mcp_dispatch,
            artemis_ipc::mcp_gateway_start,
            artemis_ipc::mcp_gateway_stop,
            artemis_ipc::mcp_gateway_status,
            artemis_ipc::agent::agent_set_key,
            artemis_ipc::agent::agent_has_key,
            artemis_ipc::agent::provider_upsert,
            artemis_ipc::agent::provider_list,
            artemis_ipc::agent::provider_remove,
            artemis_ipc::agent::provider_test,
            artemis_ipc::agent::provider_list_models,
            artemis_ipc::agent::agent_session_create,
            artemis_ipc::agent::agent_list_sessions,
            artemis_ipc::agent::agent_load_messages,
            artemis_ipc::agent::agent_cancel,
            artemis_ipc::agent::agent_send_turn,
            artemis_ipc::agent::agent_session_update_model,
            artemis_ipc::agent::agent_session_delete,
            artemis_ipc::agent::agent_cost,
            artemis_ipc::agent::agent_default_system_prompt,
            artemis_ipc::agent::agent_session_get_system_prompt,
            artemis_ipc::agent::agent_session_set_system_prompt,
            artemis_ipc::agent::agent_session_update_caps,
            artemis_ipc::agent::agent_tools_list,
            artemis_ipc::agent::agent_memory_add,
            artemis_ipc::agent::agent_memory_query,
            artemis_ipc::agent::agent_audit_list,
            artemis_ipc::agent::agent_audit_verify,
            artemis_ipc::agent::engagement_create,
            artemis_ipc::agent::engagement_list,
            artemis_ipc::agent::engagement_get,
            artemis_ipc::agent::engagement_set_airgap,
            artemis_ipc::agent::agent_session_set_engagement,
            artemis_ipc::agent::preferences_get,
            artemis_ipc::agent::preferences_set,
            artemis_ipc::findings_list,
            artemis_ipc::findings_get,
            artemis_ipc::findings_set_status,
            artemis_ipc::scanner_list_checks,
            artemis_ipc::scanner_passive_enable,
            artemis_ipc::scanner_active_scan,
            artemis_ipc::crawler_start,
            artemis_ipc::crawler_status,
            artemis_ipc::discovery_run,
            artemis_ipc::collaborator_status,
            artemis_ipc::collaborator_generate,
            artemis_ipc::collaborator_poll,
            artemis_ipc::collaborator_interactions,
            artemis_ipc::collaborator_configure,
            artemis_ipc::organizer_add,
            artemis_ipc::organizer_list,
            artemis_ipc::organizer_set_status,
            artemis_ipc::organizer_remove,
            artemis_ipc::target_analyze,
            artemis_ipc::csrf_generate,
            artemis_ipc::clickbandit_generate,
            artemis_ipc::plugins_list,
            artemis_ipc::plugins_dir,
            artemis_ipc::plugins_installed,
            artemis_ipc::plugins_load,
            artemis_ipc::plugins_unload,
            artemis_ipc::plugins_subprocess_allowed,
            artemis_ipc::plugins_subprocess_ack,
            artemis_ipc::plugins_set_subprocess_allowed,
            artemis_ipc::macros_list,
            artemis_ipc::macros_record,
            artemis_ipc::macros_delete,
            artemis_ipc::network_settings_get,
            artemis_ipc::network_settings_set,
            artemis_ipc::session_rules_list,
            artemis_ipc::session_rules_set,
            artemis_ipc::session_rules_delete,
            artemis_ipc::cookie_jar_get,
            artemis_ipc::ratelimit_get,
            artemis_ipc::ratelimit_set,
            artemis_ipc::ratelimit_clear,
            artemis_ipc::schedules_list,
            artemis_ipc::scanner_schedule,
            artemis_ipc::schedule_set_enabled,
            artemis_ipc::schedule_delete,
            artemis_ipc::workspace_export,
            artemis_ipc::workspace_manifest,
            artemis_ipc::workspace_import,
            native::open_external,
            native::save_text_file,
            native::pick_path,
            native::workspace_open_command,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Artemis tauri application");
}
