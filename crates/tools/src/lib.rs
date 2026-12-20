//! The tool catalogue: `ToolHandler` implementations over the generic
//! [`AppDeps`] context, wrapping the proxy, history, scope, repeater,
//! sendengine, intruder, decoder, and comparer crates.

pub mod automation;
pub mod clickbandit;
pub mod collaborator;
pub mod comparer;
pub mod crawler;
pub mod csrf;
pub mod decoder;
pub mod deps;
pub mod docs;
pub mod findings;
pub mod intercept;
pub mod intruder;
pub mod notes;
pub mod organizer;
pub mod plugins;
pub mod proxy;
pub mod ratelimit;
pub mod repeater;
pub mod scanner;
pub mod scope;
pub mod sequencer;
pub mod target;
pub mod workspace;

pub use deps::AppDeps;

use artemis_capability_bus::ToolRegistry;

/// Register all built-in tools on the given registry.
pub fn register_all(reg: &ToolRegistry<AppDeps>) {
    reg.register(proxy::ProxyStatus);
    reg.register(proxy::ProxyStart);
    reg.register(proxy::ProxyStop);
    reg.register(proxy::ProxyListRequests);
    reg.register(proxy::ProxyGetExchange);
    reg.register(scope::ScopeGet);
    reg.register(scope::ScopeSet);
    reg.register(repeater::RepeaterSend);
    reg.register(decoder::DecoderTransform);
    reg.register(comparer::ComparerDiff);
    reg.register(intruder::IntruderLaunch);
    reg.register(intruder::IntruderGetResults);
    reg.register(findings::FindingsList);
    reg.register(findings::FindingsGet);
    reg.register(findings::FindingsCreate);
    reg.register(findings::FindingsUpdate);
    reg.register(scanner::ScannerListChecks);
    reg.register(scanner::ScannerStatus);
    reg.register(scanner::ScannerPassiveEnable);
    reg.register(scanner::ScannerActiveScan);
    reg.register(crawler::CrawlerStart);
    reg.register(crawler::CrawlerStatus);
    reg.register(crawler::DiscoveryRun);
    reg.register(collaborator::CollaboratorStatus);
    reg.register(collaborator::CollaboratorGeneratePayload);
    reg.register(collaborator::CollaboratorPoll);
    reg.register(collaborator::CollaboratorConfigure);
    reg.register(csrf::CsrfGeneratePoc);
    reg.register(clickbandit::ClickbanditGenerate);
    reg.register(target::TargetAnalyze);
    reg.register(organizer::OrganizerAdd);
    reg.register(organizer::OrganizerList);
    reg.register(plugins::PluginsList);
    reg.register(plugins::PluginsLoad);
    reg.register(plugins::PluginsUnload);
    reg.register(automation::MacrosRecord);
    reg.register(automation::MacrosList);
    reg.register(automation::MacrosReplay);
    reg.register(automation::SessionRulesSet);
    reg.register(automation::SessionRulesList);
    reg.register(automation::RatelimitSet);
    reg.register(automation::ScannerSchedule);
    reg.register(automation::ScannerSchedules);
    // Proxy / match-and-replace / site map / websocket frames.
    reg.register(proxy::ProxyRewriteRulesGet);
    reg.register(proxy::ProxyRewriteRulesSet);
    reg.register(proxy::ProxyRewriteTest);
    reg.register(proxy::ProxyWsFrames);
    reg.register(proxy::ProxyClearHistory);
    reg.register(proxy::SitemapGet);
    reg.register(repeater::RepeaterFromExchange);
    // Interception queue + rules + websocket-frame intercept.
    reg.register(intercept::InterceptSetEnabled);
    reg.register(intercept::InterceptList);
    reg.register(intercept::InterceptGet);
    reg.register(intercept::InterceptForward);
    reg.register(intercept::InterceptDrop);
    reg.register(intercept::InterceptRulesGet);
    reg.register(intercept::InterceptRulesSet);
    reg.register(intercept::InterceptWsSetEnabled);
    reg.register(intercept::InterceptWsPending);
    reg.register(intercept::InterceptWsForward);
    reg.register(intercept::InterceptWsDrop);
    // Sequencer (pure compute + intruder cross-tool loop).
    reg.register(sequencer::SequencerAnalyze);
    reg.register(sequencer::SequencerCollectFromIntruder);
    // Workspace export / inspect / import.
    reg.register(workspace::WorkspaceExport);
    reg.register(workspace::WorkspaceManifest);
    reg.register(workspace::WorkspaceImport);
    // Decoder fill-ins.
    reg.register(decoder::DecoderSmart);
    reg.register(decoder::DecoderListOps);
    // Organizer mutation.
    reg.register(organizer::OrganizerSetStatus);
    reg.register(organizer::OrganizerRemove);
    // Rate-limit read + schedule lifecycle + session cookie jar.
    reg.register(automation::RatelimitGet);
    reg.register(automation::ScannerScheduleSetEnabled);
    reg.register(automation::ScannerScheduleDelete);
    reg.register(automation::SessionRulesCookieJar);
    // Intruder lifecycle + processor preview.
    reg.register(intruder::IntruderCancel);
    reg.register(intruder::IntruderTestProcessor);
    // Working memory + user-guide search.
    reg.register(notes::NotesRemember);
    reg.register(notes::NotesRecall);
    reg.register(docs::DocsSearch);
}

/// Count of tools [`register_all`] installs. Exposed as a constant so tests
/// catch accidental shrinkage.
pub const TOOL_COUNT: usize = 79;

/// Deprecated alias for [`register_all`], kept so older callers still compile.
#[deprecated(
    since = "0.1.0",
    note = "use register_all; the shared-subset limitation is gone"
)]
pub fn register_shared_subset(reg: &ToolRegistry<AppDeps>) {
    register_all(reg);
}

/// Deprecated alias for [`TOOL_COUNT`].
#[deprecated(since = "0.1.0", note = "use TOOL_COUNT")]
pub const SHARED_SUBSET_TOOL_COUNT: usize = TOOL_COUNT;
