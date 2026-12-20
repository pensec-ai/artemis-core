mod http_util;
pub mod jar;
pub mod logout;
pub mod macros;
pub mod store;

pub use jar::{Cookie, CookieJar};
pub use logout::LogoutDetector;
pub use macros::{Extract, Inject, Macro, MacroStep, ReplayResult};
pub use store::{MacroSummary, SessionStore};

use artemis_core::ToolSource;
use artemis_sendengine::{SendEngine, SendRequest, SendResponse, SessionHooks};
use async_trait::async_trait;
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// Binds a login macro + cookie jar to selected tools, scoped by host/path.
/// The first enabled rule whose scope matches a request's host/path wins
/// (callers resolve the match; `position` orders them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    /// Lower positions are considered first.
    pub position: i32,
    /// Host suffix this rule scopes to (`None` = any host). Reuses scope
    /// semantics: `example.com` matches `a.example.com`.
    pub host_suffix: Option<String>,
    /// Path prefix this rule scopes to (`None` = any path).
    pub path_prefix: Option<String>,
    /// Which tools this rule binds (`"scanner"`, `"intruder"`, `"repeater"`, …),
    /// matched against [`tool_name`].
    pub tools: HashSet<String>,
    /// Login macro to (re)run when logged out; `None` = cookie jar only.
    pub macro_id: Option<Uuid>,
    pub logout: LogoutDetector,
}

impl SessionRule {
    /// Does this rule's scope (host suffix + path prefix) cover `host`/`path`?
    pub fn scope_matches(&self, host: &str, path: &str) -> bool {
        let host_ok = match &self.host_suffix {
            None => true,
            Some(s) if s.is_empty() => true,
            Some(s) => host == s || host.ends_with(&format!(".{s}")) || host.ends_with(s),
        };
        let path_ok = match &self.path_prefix {
            None => true,
            Some(p) if p.is_empty() => true,
            Some(p) => path.starts_with(p.as_str()),
        };
        host_ok && path_ok
    }

    /// Does this (enabled) rule bind the given tool source?
    pub fn binds(&self, source: &ToolSource) -> bool {
        self.enabled && self.tools.contains(tool_name(source))
    }
}

/// The canonical tool name for a [`ToolSource`], as stored in a rule's `tools`.
pub fn tool_name(source: &ToolSource) -> &'static str {
    match source {
        ToolSource::Proxy => "proxy",
        ToolSource::Repeater { .. } => "repeater",
        ToolSource::Intruder { .. } => "intruder",
        ToolSource::Scanner { .. } => "scanner",
        ToolSource::Crawler { .. } => "crawler",
        ToolSource::Agent { .. } => "agent",
        ToolSource::Plugin { .. } => "plugin",
        ToolSource::Headless => "headless",
    }
}

/// Holds the session rules and their per-rule cookie jars in memory (optionally
/// backed by a [`SessionStore`]), and implements the SendEngine session hooks.
pub struct SessionManager {
    rules: RwLock<HashMap<Uuid, SessionRule>>,
    jars: RwLock<HashMap<Uuid, CookieJar>>,
    /// Login macro runs per rule since start-up.
    logins: RwLock<HashMap<Uuid, u64>>,
    /// Held while a login macro runs, so concurrent requests wait for it.
    login_lock: tokio::sync::Mutex<()>,
    store: Option<SessionStore>,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    /// An in-memory manager with no persistence.
    pub fn new() -> Self {
        Self {
            rules: RwLock::new(HashMap::new()),
            jars: RwLock::new(HashMap::new()),
            logins: RwLock::new(HashMap::new()),
            login_lock: tokio::sync::Mutex::new(()),
            store: None,
        }
    }

    /// A manager backed by a store; rules + jars are persisted on change.
    pub fn with_store(store: SessionStore) -> Self {
        Self {
            rules: RwLock::new(HashMap::new()),
            jars: RwLock::new(HashMap::new()),
            logins: RwLock::new(HashMap::new()),
            login_lock: tokio::sync::Mutex::new(()),
            store: Some(store),
        }
    }

    /// Load all rules and their jars from the backing store into memory.
    pub fn load_from_store(&self) -> anyhow::Result<()> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let mut rules = self.rules.write();
        let mut jars = self.jars.write();
        rules.clear();
        jars.clear();
        for rule in store.list_rules()? {
            let jar = store.load_cookie_jar(rule.id)?;
            jars.insert(rule.id, jar);
            rules.insert(rule.id, rule);
        }
        Ok(())
    }

    /// Insert or replace a rule (and ensure it has a jar). Persists if a store
    /// is attached.
    pub fn set_rule(&self, rule: SessionRule) -> anyhow::Result<()> {
        if let Some(store) = &self.store {
            store.save_rule(&rule)?;
        }
        let id = rule.id;
        self.jars.write().entry(id).or_default();
        self.rules.write().insert(id, rule);
        Ok(())
    }

    /// Delete a rule and its cookie jar.
    pub fn delete_rule(&self, id: Uuid) -> anyhow::Result<()> {
        if let Some(store) = &self.store {
            store.delete_rule(id)?;
        }
        self.rules.write().remove(&id);
        self.jars.write().remove(&id);
        self.logins.write().remove(&id);
        Ok(())
    }

    /// Delete a macro. Refused while a rule still logs in with it.
    pub fn delete_macro(&self, id: Uuid) -> anyhow::Result<()> {
        if let Some(rule) = self
            .list_rules()
            .into_iter()
            .find(|r| r.macro_id == Some(id))
        {
            anyhow::bail!("session rule \"{}\" uses this macro", rule.name);
        }
        match &self.store {
            Some(store) => store.delete_macro(id),
            None => Ok(()),
        }
    }

    /// All rules, ordered by `position` (first match wins).
    pub fn list_rules(&self) -> Vec<SessionRule> {
        let mut rules: Vec<SessionRule> = self.rules.read().values().cloned().collect();
        rules.sort_by_key(|r| (r.position, r.id));
        rules
    }

    /// The first enabled rule binding `source` whose scope covers `host`/`path`.
    pub fn resolve(&self, source: &ToolSource, host: &str, path: &str) -> Option<Uuid> {
        self.list_rules()
            .into_iter()
            .find(|r| r.binds(source) && r.scope_matches(host, path))
            .map(|r| r.id)
    }

    /// Snapshot of a rule's jar (clone), if the rule exists.
    pub fn jar(&self, rule: Uuid) -> Option<CookieJar> {
        self.jars.read().get(&rule).cloned()
    }

    /// Replace a rule's jar (and persist if a store is attached).
    pub fn set_jar(&self, rule: Uuid, jar: CookieJar) {
        if let Some(store) = &self.store {
            let _ = store.save_cookie_jar(rule, &jar);
        }
        self.jars.write().insert(rule, jar);
    }

    /// The login macro bound to a rule, if it has one.
    fn login_macro(&self, rule: Uuid) -> anyhow::Result<Option<Macro>> {
        let id = self.rules.read().get(&rule).and_then(|r| r.macro_id);
        match (id, &self.store) {
            (Some(id), Some(store)) => store.get_macro(id),
            _ => Ok(None),
        }
    }
}

#[async_trait]
impl SessionHooks for SessionManager {
    fn resolve(&self, source: &ToolSource, host: &str, path: &str) -> Option<Uuid> {
        SessionManager::resolve(self, source, host, path)
    }

    /// Splice the rule's cookie jar into `req.raw`, scoped to the request's
    /// host + path. A pre-existing `Cookie:` header is replaced; otherwise one
    /// is inserted right after the request line, byte-exactly.
    fn decorate(&self, rule: Uuid, _source: &ToolSource, req: &mut SendRequest) {
        let jars = self.jars.read();
        let Some(jar) = jars.get(&rule) else {
            return;
        };
        let path = http_util::request_path(&req.raw);
        if let Some(cookie_value) = jar.cookie_header(&req.host, &path) {
            req.raw = http_util::splice_cookie_header(&req.raw, &cookie_value);
        }
    }

    /// Harvest every `Set-Cookie` from the response into the rule's jar, then
    /// persist the jar if a store is attached.
    fn observe(&self, rule: Uuid, host: &str, resp: &SendResponse) {
        let mut jars = self.jars.write();
        let jar = jars.entry(rule).or_default();
        jar.parse_set_cookie(&resp.raw, host);
        if let Some(store) = &self.store {
            let _ = store.save_cookie_jar(rule, jar);
        }
    }

    /// Does the rule's logout detector consider this response logged out?
    fn is_logged_out(&self, rule: Uuid, resp: &SendResponse) -> bool {
        self.rules
            .read()
            .get(&rule)
            .map(|r| r.logout.matches(resp))
            .unwrap_or(false)
    }

    fn needs_login(&self, rule: Uuid) -> bool {
        let has_macro = self
            .rules
            .read()
            .get(&rule)
            .is_some_and(|r| r.macro_id.is_some());
        has_macro
            && self.login_count(rule) == 0
            && self.jars.read().get(&rule).is_none_or(CookieJar::is_empty)
    }

    fn login_count(&self, rule: Uuid) -> u64 {
        self.logins.read().get(&rule).copied().unwrap_or(0)
    }

    async fn login(&self, rule: Uuid, seen: u64, engine: &SendEngine) -> bool {
        let _running = self.login_lock.lock().await;
        if self.login_count(rule) != seen {
            return true;
        }
        let replayed = match self.login_macro(rule) {
            Ok(Some(login)) => login.replay(&engine.without_sessions()).await,
            Ok(None) => return false,
            Err(e) => Err(e),
        };
        *self.logins.write().entry(rule).or_default() += 1;
        match replayed {
            Ok(result) => {
                let mut jar = self.jar(rule).unwrap_or_default();
                for cookie in result.jar.cookies() {
                    jar.upsert(cookie.clone());
                }
                self.set_jar(rule, jar);
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, %rule, "session login macro failed");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::time::Duration;

    fn req(raw: &str) -> SendRequest {
        SendRequest {
            scheme: "http".into(),
            host: "example.com".into(),
            port: 80,
            raw: Bytes::from(raw.as_bytes().to_vec()),
            timeout: Duration::from_secs(5),
            source: ToolSource::Headless,
            session_rule: None,
        }
    }

    fn rule_with_jar() -> (SessionManager, Uuid) {
        let mgr = SessionManager::new();
        let id = Uuid::now_v7();
        let rule = SessionRule {
            id,
            name: "r".into(),
            enabled: true,
            position: 0,
            host_suffix: Some("example.com".into()),
            path_prefix: None,
            tools: HashSet::from(["scanner".to_string()]),
            macro_id: None,
            logout: LogoutDetector {
                status: vec![401],
                ..Default::default()
            },
        };
        mgr.set_rule(rule).unwrap();
        let mut jar = CookieJar::new();
        jar.upsert(Cookie {
            name: "sid".into(),
            value: "x".into(),
            domain: "example.com".into(),
            path: "/".into(),
            secure: false,
            http_only: false,
            expires: None,
        });
        mgr.set_jar(id, jar);
        (mgr, id)
    }

    #[test]
    fn decorate_inserts_cookie_when_absent() {
        let (mgr, id) = rule_with_jar();
        let mut r = req("GET /dash HTTP/1.1\r\nHost: example.com\r\n\r\n");
        mgr.decorate(id, &ToolSource::Headless, &mut r);
        let s = String::from_utf8(r.raw.to_vec()).unwrap();
        assert!(s.contains("Cookie: sid=x"), "{s}");
    }

    #[test]
    fn decorate_replaces_existing_cookie() {
        let (mgr, id) = rule_with_jar();
        let mut r = req("GET /dash HTTP/1.1\r\nHost: example.com\r\nCookie: stale=1\r\n\r\n");
        mgr.decorate(id, &ToolSource::Headless, &mut r);
        let s = String::from_utf8(r.raw.to_vec()).unwrap();
        assert!(s.contains("Cookie: sid=x"), "{s}");
        assert!(!s.contains("stale=1"), "{s}");
    }

    #[test]
    fn observe_harvests_set_cookie() {
        let (mgr, id) = rule_with_jar();
        let resp = SendResponse {
            status: 200,
            raw: Bytes::from(
                "HTTP/1.1 200 OK\r\nSet-Cookie: new=42; Path=/\r\nContent-Length: 0\r\n\r\n"
                    .as_bytes()
                    .to_vec(),
            ),
            latency_ms: 1,
        };
        mgr.observe(id, "example.com", &resp);
        assert_eq!(mgr.jar(id).unwrap().get("new"), Some("42"));
    }

    #[test]
    fn is_logged_out_uses_rule_detector() {
        let (mgr, id) = rule_with_jar();
        let r401 = SendResponse {
            status: 401,
            raw: Bytes::from("HTTP/1.1 401 Unauthorized\r\n\r\n".as_bytes().to_vec()),
            latency_ms: 1,
        };
        let r200 = SendResponse {
            status: 200,
            raw: Bytes::from("HTTP/1.1 200 OK\r\n\r\n".as_bytes().to_vec()),
            latency_ms: 1,
        };
        assert!(mgr.is_logged_out(id, &r401));
        assert!(!mgr.is_logged_out(id, &r200));
    }

    #[test]
    fn resolve_picks_matching_bound_rule() {
        let (mgr, id) = rule_with_jar();
        let scanner = ToolSource::Scanner {
            session: artemis_core::id::SessionId::new(),
        };
        assert_eq!(mgr.resolve(&scanner, "api.example.com", "/dash"), Some(id));
        // A tool the rule doesn't bind -> no match.
        assert_eq!(
            mgr.resolve(&ToolSource::Proxy, "api.example.com", "/dash"),
            None
        );
    }
}
