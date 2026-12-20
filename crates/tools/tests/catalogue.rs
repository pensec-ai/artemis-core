//! Catalogue-shape tests: every MVP tool is registered, in the right tier,
//! with a non-empty description and schema.

use artemis_capability_bus::{Tier, ToolRegistry};
use artemis_tools::{register_all, AppDeps, TOOL_COUNT};

mod common;

#[tokio::test]
async fn register_all_installs_the_full_catalogue() {
    let h = common::harness(common::allow_all()).await;
    let _ = &h.deps; // keep harness alive for the duration

    let reg: ToolRegistry<AppDeps> = ToolRegistry::new();
    register_all(&reg);
    let infos = reg.list();
    assert_eq!(infos.len(), TOOL_COUNT, "expected {} tools", TOOL_COUNT);

    let expected: &[(&str, Tier)] = &[
        ("proxy.status", Tier::Low),
        ("proxy.start", Tier::Medium),
        ("proxy.stop", Tier::Medium),
        ("proxy.list_requests", Tier::Low),
        ("proxy.get_exchange", Tier::Low),
        ("scope.get", Tier::Low),
        ("scope.set", Tier::Medium),
        ("repeater.send", Tier::Medium),
        ("decoder.transform", Tier::Low),
        ("comparer.diff", Tier::Low),
        ("intruder.launch", Tier::High),
        ("intruder.get_results", Tier::Low),
        ("findings.list", Tier::Low),
        ("findings.get", Tier::Low),
        ("findings.create", Tier::Medium),
        ("findings.update", Tier::Medium),
        ("scanner.list_checks", Tier::Low),
        ("scanner.status", Tier::Low),
        ("scanner.passive_enable", Tier::Medium),
        ("scanner.active_scan", Tier::High),
        ("crawler.start", Tier::High),
        ("crawler.status", Tier::Low),
        ("discovery.run", Tier::High),
        ("collaborator.status", Tier::Low),
        ("collaborator.generate_payload", Tier::Medium),
        ("collaborator.poll", Tier::Low),
        ("collaborator.configure", Tier::High),
        ("csrf.generate_poc", Tier::Low),
        ("clickbandit.generate", Tier::Low),
        ("target.analyze", Tier::Low),
        ("organizer.add", Tier::Low),
        ("organizer.list", Tier::Low),
        ("plugins.list", Tier::Low),
        ("plugins.load", Tier::High),
        ("plugins.unload", Tier::Medium),
        ("macros.record", Tier::Medium),
        ("macros.list", Tier::Low),
        ("macros.replay", Tier::High),
        ("session_rules.set", Tier::Medium),
        ("session_rules.list", Tier::Low),
        ("ratelimit.set", Tier::Medium),
        ("scanner.schedule", Tier::High),
        ("scanner.schedules", Tier::Low),
        // Parity gap-fillers.
        ("proxy.rewrite_rules_get", Tier::Low),
        ("proxy.rewrite_rules_set", Tier::Medium),
        ("proxy.rewrite_test", Tier::Low),
        ("proxy.ws_frames", Tier::Low),
        ("proxy.clear_history", Tier::Medium),
        ("sitemap.get", Tier::Low),
        ("repeater.from_exchange", Tier::Low),
        ("intercept.set_enabled", Tier::Medium),
        ("intercept.list", Tier::Low),
        ("intercept.get", Tier::Low),
        ("intercept.forward", Tier::Medium),
        ("intercept.drop", Tier::Medium),
        ("intercept.rules_get", Tier::Low),
        ("intercept.rules_set", Tier::Medium),
        ("intercept.ws_set_enabled", Tier::Medium),
        ("intercept.ws_pending", Tier::Low),
        ("intercept.ws_forward", Tier::Medium),
        ("intercept.ws_drop", Tier::Medium),
        ("sequencer.analyze", Tier::Low),
        ("sequencer.collect_from_intruder", Tier::Medium),
        ("workspace.export", Tier::High),
        ("workspace.manifest", Tier::Low),
        ("workspace.import", Tier::High),
        ("decoder.smart", Tier::Low),
        ("decoder.list_ops", Tier::Low),
        ("organizer.set_status", Tier::Medium),
        ("organizer.remove", Tier::Medium),
        ("ratelimit.get", Tier::Low),
        ("scanner.schedule_set_enabled", Tier::Medium),
        ("scanner.schedule_delete", Tier::Medium),
        ("session_rules.cookie_jar", Tier::Low),
        ("intruder.cancel", Tier::Medium),
        ("intruder.test_processor", Tier::Low),
        // Phase C net-new agent capabilities.
        ("notes.remember", Tier::Low),
        ("notes.recall", Tier::Low),
        ("docs.search", Tier::Low),
    ];

    for (name, tier) in expected {
        let found = infos
            .iter()
            .find(|i| i.name == *name)
            .unwrap_or_else(|| panic!("missing tool {name}"));
        assert_eq!(found.tier, *tier, "tier mismatch for {name}");
        assert!(!found.description.is_empty(), "no description for {name}");
    }
}
