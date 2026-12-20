//! Execute a parsed [`BCheck`] against a live target. The executor owns the
//! scope-gated [`SendEngine`] (its only route to the network) and an optional
//! OAST [`CollabClient`], and reuses the scanner's [`RequestTemplate`] and
//! insertion-point enumeration so a BCheck perturbs a request exactly as a
//! hand-written check does.
//!
//! Collaborator predicates (`dns/http/… interactions`) poll the attached client
//! for a callback; with no client attached they are always false — the
//! documented blind-OAST gap.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use artemis_collaborator::{CollabClient, FindingHint, InteractionKind};
use artemis_core::id::SessionId;
use artemis_core::tool::ToolSource;
use artemis_findings::{Confidence, Evidence, NewFinding, Severity};
use artemis_scanner::{
    attach_exchange, enumerate, InsertionPoint, PointKind, RequestTemplate, ScanTarget, SeedRequest,
};
use artemis_sendengine::{SendEngine, SendRequest as EngineRequest};
use bytes::Bytes;

use crate::ast::*;

/// Executes parsed BChecks against a target.
#[derive(Clone)]
pub struct BCheckEngine {
    send: SendEngine,
    collab: Option<Arc<dyn CollabClient>>,
    timeout: Duration,
}

impl BCheckEngine {
    /// Build an engine over a (scope-gated) send engine.
    pub fn new(send: SendEngine) -> Self {
        Self {
            send,
            collab: None,
            timeout: Duration::from_secs(20),
        }
    }

    /// Attach an OAST collaborator client so `generate_collaborator_address`
    /// mints real addresses and the `… interactions` predicates can fire.
    pub fn with_collaborator(mut self, collab: Arc<dyn CollabClient>) -> Self {
        self.collab = Some(collab);
        self
    }

    /// Set the per-request timeout (default 20s).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Run one BCheck against `target`, returning every issue it reports.
    pub async fn run(&self, check: &BCheck, target: &ScanTarget) -> Vec<NewFinding> {
        let mut findings = Vec::new();
        let session = SessionId::new();

        // Each `run for each` value drives one independent pass; with no
        // `run for each`, a single pass with no extra binding.
        let iterations: Vec<Option<(String, String)>> = match &check.run_for_each {
            Some(rfe) => {
                // The loop variable's values are evaluated with no scope yet, so
                // they must be literals or self-contained — which is all the
                // grammar allows here.
                let mut probe = RunState::new(check, target, session, self.collab.clone());
                rfe.values
                    .iter()
                    .map(|v| Some((rfe.var.clone(), self.eval_template(v, &mut probe))))
                    .collect()
            }
            None => vec![None],
        };

        for binding in iterations {
            self.run_once(check, target, session, binding, &mut findings)
                .await;
        }
        findings
    }

    /// One pass of the whole `given` block (for one `run for each` binding).
    async fn run_once(
        &self,
        check: &BCheck,
        target: &ScanTarget,
        session: SessionId,
        binding: Option<(String, String)>,
        findings: &mut Vec<NewFinding>,
    ) {
        let seed = seed_template(target);

        match &check.given.target {
            GivenTarget::InsertionPoint(filters) => {
                let points = enumerate(&SeedRequest {
                    method: &target.method,
                    target: &target.target,
                    headers: &target.headers,
                    body: &target.body,
                });
                for point in points {
                    if !point_wanted(filters, &point.kind) {
                        continue;
                    }
                    let mut st = RunState::new(check, target, session, self.collab.clone());
                    if let Some((k, v)) = &binding {
                        st.scope.vars.insert(k.clone(), v.clone());
                    }
                    st.point = Some(point.clone());
                    st.scope.ipbv = Some(point.value.clone());
                    self.prepare(&mut st, &seed, target).await;
                    self.define_all(check, &mut st);
                    self.exec_stmts(&check.given.body, &seed, target, &mut st)
                        .await;
                    findings.append(&mut st.findings);
                }
            }
            _ => {
                let mut st = RunState::new(check, target, session, self.collab.clone());
                if let Some((k, v)) = &binding {
                    st.scope.vars.insert(k.clone(), v.clone());
                }
                self.prepare(&mut st, &seed, target).await;
                self.define_all(check, &mut st);
                self.exec_stmts(&check.given.body, &seed, target, &mut st)
                    .await;
                findings.append(&mut st.findings);
            }
        }
    }

    /// Send the seed request once to establish `base` and `latest`.
    async fn prepare(&self, st: &mut RunState, seed: &RequestTemplate, target: &ScanTarget) {
        if let Some(ex) = self.send_raw(seed.render(), target, st.session).await {
            st.scope.exchanges.insert("base".into(), ex.clone());
            st.scope.exchanges.insert("latest".into(), ex);
        }
    }

    /// Evaluate the `define` declarations in order (each may reference earlier
    /// ones and mint collaborator addresses).
    fn define_all(&self, check: &BCheck, st: &mut RunState) {
        for (name, tmpl) in &check.defines {
            let v = self.eval_template(tmpl, st);
            st.scope.vars.insert(name.clone(), v);
        }
    }

    fn exec_stmts<'a>(
        &'a self,
        stmts: &'a [Stmt],
        seed: &'a RequestTemplate,
        target: &'a ScanTarget,
        st: &'a mut RunState,
    ) -> Pin<Box<dyn Future<Output = ()> + 'a>> {
        Box::pin(async move {
            for stmt in stmts {
                if st.stopped {
                    return;
                }
                match stmt {
                    Stmt::SendRequest(sr) => self.do_send_request(sr, seed, target, st).await,
                    Stmt::SendPayload(sp) => self.do_send_payload(sp, seed, target, st).await,
                    Stmt::Report(r) => self.do_report(r, target, st),
                    Stmt::If(if_stmt) => {
                        let mut ran = false;
                        for (cond, body) in &if_stmt.branches {
                            if self.eval_cond(cond, st).await {
                                self.exec_stmts(body, seed, target, st).await;
                                ran = true;
                                break;
                            }
                        }
                        if !ran {
                            if let Some(else_body) = &if_stmt.else_body {
                                self.exec_stmts(else_body, seed, target, st).await;
                            }
                        }
                    }
                }
            }
        })
    }

    async fn do_send_request(
        &self,
        sr: &SendRequest,
        seed: &RequestTemplate,
        target: &ScanTarget,
        st: &mut RunState,
    ) {
        let raw = if let Some(raw_tmpl) = &sr.raw {
            Bytes::from(self.eval_template(raw_tmpl, st))
        } else {
            let mut tmpl = seed.clone();
            for d in &sr.directives {
                self.apply_directive(&mut tmpl, d, st);
            }
            tmpl.render()
        };
        if let Some(ex) = self.send_raw(raw, target, st.session).await {
            st.scope.exchanges.insert("latest".into(), ex.clone());
            if let Some(name) = &sr.name {
                st.scope.exchanges.insert(name.clone(), ex);
            }
        }
    }

    async fn do_send_payload(
        &self,
        sp: &SendPayload,
        seed: &RequestTemplate,
        target: &ScanTarget,
        st: &mut RunState,
    ) {
        let Some(point) = st.point.clone() else {
            tracing::warn!("bcheck: `send payload` outside an insertion-point block");
            return;
        };
        let base = &point.value;
        let value = if let Some(app) = &sp.append {
            format!("{base}{}", self.eval_template(app, st))
        } else if let Some(rep) = &sp.replace {
            self.eval_template(rep, st)
        } else {
            base.clone()
        };
        let mutated = seed.with_mutation(&point, &value);
        if let Some(ex) = self.send_raw(mutated.render(), target, st.session).await {
            st.scope.exchanges.insert("latest".into(), ex.clone());
            if let Some(name) = &sp.name {
                st.scope.exchanges.insert(name.clone(), ex);
            }
        }
    }

    fn do_report(&self, r: &ReportIssue, target: &ScanTarget, st: &mut RunState) {
        let name = r
            .name
            .as_ref()
            .map(|t| self.eval_template(t, st))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| st.check_name.clone());
        let severity = Severity::parse(&self.eval_template(&r.severity, st).to_lowercase())
            .unwrap_or(Severity::Info);
        let confidence = Confidence::parse(&self.eval_template(&r.confidence, st).to_lowercase())
            .unwrap_or(Confidence::Tentative);

        let mut detail = r
            .detail
            .as_ref()
            .map(|t| self.eval_template(t, st))
            .unwrap_or_default();
        if let Some(rem) = &r.remediation {
            let rem = self.eval_template(rem, st);
            if !rem.is_empty() {
                if !detail.is_empty() {
                    detail.push_str("\n\n");
                }
                detail.push_str("Remediation: ");
                detail.push_str(&rem);
            }
        }

        let path = target.target.split('?').next().unwrap_or("/").to_string();
        let mut evidence = Evidence {
            note: format!("BCheck `{}` reported this issue", st.check_name),
            ..Default::default()
        };
        if let Some(ex) = st.scope.exchanges.get("latest") {
            attach_exchange(
                &mut evidence,
                ex.request_raw.as_bytes(),
                ex.response_raw.as_bytes(),
            );
        }
        st.findings.push(NewFinding {
            rule_id: st.rule_id.clone(),
            name,
            severity,
            confidence,
            scheme: target.scheme.clone(),
            host: target.host.clone(),
            port: target.port,
            path,
            insertion_point: st.point.as_ref().map(|p| p.label()),
            detail,
            evidence: vec![evidence],
            source: "bcheck".to_string(),
        });
        if !r.continue_after {
            st.stopped = true;
        }
    }

    // --- request building ---------------------------------------------------

    fn apply_directive(&self, tmpl: &mut RequestTemplate, d: &Directive, st: &mut RunState) {
        match (d.section, d.op) {
            (Section::Method, _) => {
                if let Some(v) = &d.value {
                    tmpl.method = self.eval_template(v, st);
                }
            }
            (Section::Path, op) => {
                if let Some(v) = &d.value {
                    let val = self.eval_template(v, st);
                    let (_, query) = split_target(&tmpl.target);
                    let new_path = if op == OpKind::Append {
                        format!("{}{}", split_target(&tmpl.target).0, val)
                    } else {
                        val
                    };
                    tmpl.target = join_target(&new_path, query);
                } else if d.op == OpKind::Remove {
                    let (_, query) = split_target(&tmpl.target);
                    tmpl.target = join_target("/", query);
                }
            }
            (Section::QueryString, op) => {
                let (path, query) = split_target(&tmpl.target);
                let (path, query) = (path.to_string(), query.map(|q| q.to_string()));
                match op {
                    OpKind::Remove => tmpl.target = path,
                    _ => {
                        let v = d
                            .value
                            .as_ref()
                            .map(|t| self.eval_template(t, st))
                            .unwrap_or_default();
                        let q = if op == OpKind::Append {
                            match query {
                                Some(existing) if !existing.is_empty() => {
                                    format!("{existing}&{v}")
                                }
                                _ => v,
                            }
                        } else {
                            v
                        };
                        tmpl.target = join_target(&path, Some(&q));
                    }
                }
            }
            (Section::Queries, _) => {
                for item in &d.items {
                    let pair = self.eval_template(item, st);
                    let (name, value) = pair.split_once('=').unwrap_or((pair.as_str(), ""));
                    append_query(tmpl, name, value);
                }
            }
            (Section::Headers, OpKind::Remove) => {
                for item in &d.items {
                    let name = self.eval_template(item, st);
                    tmpl.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
                }
            }
            (Section::Headers, op) => {
                for (k, v) in &d.pairs {
                    let name = self.eval_template(k, st);
                    let value = self.eval_template(v, st);
                    if op == OpKind::Replace {
                        if let Some(slot) = tmpl
                            .headers
                            .iter_mut()
                            .find(|(k, _)| k.eq_ignore_ascii_case(&name))
                        {
                            slot.1 = value;
                            continue;
                        }
                    }
                    tmpl.headers.push((name, value));
                }
            }
            (Section::Body, op) => {
                if let Some(v) = &d.value {
                    let val = self.eval_template(v, st);
                    if op == OpKind::Append {
                        let mut b = tmpl.body.to_vec();
                        b.extend_from_slice(val.as_bytes());
                        tmpl.body = Bytes::from(b);
                    } else {
                        tmpl.body = Bytes::from(val);
                    }
                } else if d.op == OpKind::Remove {
                    tmpl.body = Bytes::new();
                }
            }
        }
    }

    async fn send_raw(
        &self,
        raw: Bytes,
        target: &ScanTarget,
        session: SessionId,
    ) -> Option<Exchange> {
        let request_raw = String::from_utf8_lossy(&raw).into_owned();
        let resp = self
            .send
            .send(EngineRequest {
                scheme: target.scheme.clone(),
                host: target.host.clone(),
                port: target.port,
                raw,
                timeout: self.timeout,
                source: ToolSource::Scanner { session },
                session_rule: None,
            })
            .await
            .ok()?;
        Some(Exchange {
            request_raw,
            response_raw: String::from_utf8_lossy(&resp.raw).into_owned(),
            status: resp.status,
        })
    }

    // --- condition evaluation ----------------------------------------------

    fn eval_cond<'a>(
        &'a self,
        cond: &'a Cond,
        st: &'a mut RunState,
    ) -> Pin<Box<dyn Future<Output = bool> + 'a>> {
        Box::pin(async move {
            match cond {
                Cond::In(x, y) => {
                    let (xs, ys) = (self.eval_template(x, st), self.eval_template(y, st));
                    ys.contains(&xs)
                }
                Cond::Is(x, y) => self.eval_template(x, st) == self.eval_template(y, st),
                Cond::Differs(x, y) => self.eval_template(x, st) != self.eval_template(y, st),
                Cond::Matches(x, re) => {
                    let subject = self.eval_template(x, st);
                    let pattern = self.eval_template(re, st);
                    match regex::Regex::new(&pattern) {
                        Ok(r) => r.is_match(&subject),
                        Err(e) => {
                            tracing::warn!(error = %e, pattern, "bcheck: bad regex in `matches`");
                            false
                        }
                    }
                }
                Cond::Not(inner) => !self.eval_cond(inner, st).await,
                Cond::And(a, b) => self.eval_cond(a, st).await && self.eval_cond(b, st).await,
                Cond::Or(a, b) => self.eval_cond(a, st).await || self.eval_cond(b, st).await,
                Cond::Interactions(filter) => self.check_interactions(*filter, st).await,
            }
        })
    }

    async fn check_interactions(&self, filter: InteractionFilter, st: &mut RunState) -> bool {
        let Some(collab) = &st.collab else {
            return false;
        };
        if st.minted.is_empty() {
            return false;
        }
        let interactions = collab.poll().await.unwrap_or_default();
        interactions
            .iter()
            .any(|i| st.minted.contains(&i.cid) && interaction_matches(filter, i.kind))
    }

    // --- template / expression evaluation ----------------------------------

    fn eval_template(&self, tmpl: &Template, st: &mut RunState) -> String {
        let mut out = String::new();
        for seg in &tmpl.0 {
            match seg {
                Seg::Lit(s) => out.push_str(s),
                Seg::Expr(e) => out.push_str(&self.eval_expr(e, st)),
            }
        }
        out
    }

    fn eval_expr(&self, expr: &Expr, st: &mut RunState) -> String {
        match expr {
            Expr::Lit(s) => s.clone(),
            Expr::Var(path) => {
                // A single-component path that names a zero-arg builtin is a
                // call (the spec writes `{generate_collaborator_address}`).
                if path.len() == 1 && is_zero_arg_builtin(&path[0]) {
                    return self.call_builtin(&path[0], &[], st);
                }
                resolve_var(path, st)
            }
            Expr::Call(name, args) => {
                let vals: Vec<String> = args.iter().map(|a| self.eval_expr(a, st)).collect();
                self.call_builtin(name, &vals, st)
            }
        }
    }

    fn call_builtin(&self, name: &str, args: &[String], st: &mut RunState) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        match name {
            "to_lower" => args.first().cloned().unwrap_or_default().to_lowercase(),
            "to_upper" => args.first().cloned().unwrap_or_default().to_uppercase(),
            "base64_encode" => b64.encode(args.first().map(|s| s.as_bytes()).unwrap_or(b"")),
            "base64_decode" => args
                .first()
                .and_then(|s| b64.decode(s).ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default(),
            // `url_encode`/`url_decode` and `hex_encode`/`hex_decode` are
            // Artemis extensions (not in the published reference) — documented
            // as such in the crate docs.
            "url_encode" => url_encode(args.first().map(|s| s.as_str()).unwrap_or("")),
            "url_decode" => url_decode(args.first().map(|s| s.as_str()).unwrap_or("")),
            "hex_encode" => hex::encode(args.first().map(|s| s.as_bytes()).unwrap_or(b"")),
            "hex_decode" => args
                .first()
                .and_then(|s| hex::decode(s).ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default(),
            "sha1" => {
                use sha1::{Digest, Sha1};
                let mut h = Sha1::new();
                h.update(args.first().map(|s| s.as_bytes()).unwrap_or(b""));
                hex::encode(h.finalize())
            }
            "sha256" => {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(args.first().map(|s| s.as_bytes()).unwrap_or(b""));
                hex::encode(h.finalize())
            }
            "md5" => {
                use md5::{Digest, Md5};
                let mut h = Md5::new();
                h.update(args.first().map(|s| s.as_bytes()).unwrap_or(b""));
                hex::encode(h.finalize())
            }
            "regex_replace" => {
                let src = args.first().cloned().unwrap_or_default();
                let pat = args.get(1).cloned().unwrap_or_default();
                let rep = args.get(2).cloned().unwrap_or_default();
                match regex::Regex::new(&pat) {
                    Ok(re) => re.replace_all(&src, rep.as_str()).into_owned(),
                    Err(_) => src,
                }
            }
            "random_str" => {
                let n: usize = args
                    .first()
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(8);
                random_str(n.min(9_999_999))
            }
            "generate_collaborator_address" => self.mint_collab_address(st),
            other => {
                tracing::warn!(func = other, "bcheck: unsupported function; yielding empty");
                String::new()
            }
        }
    }

    fn mint_collab_address(&self, st: &mut RunState) -> String {
        match &st.collab {
            Some(collab) => {
                let hint = FindingHint {
                    rule_id: st.rule_id.clone(),
                    host_target: st.host.clone(),
                    port: st.port,
                    path: st.path.clone(),
                    insertion_point: st.point.as_ref().map(|p| p.label()),
                };
                let payload = collab.generate(hint);
                st.minted.push(payload.cid.clone());
                payload.host
            }
            None => {
                // No OAST path: synthesise an unresolvable address so the
                // payload is still well-formed. Interactions never fire.
                format!("{}.oast-unavailable.invalid", random_str(10))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Run state
// ---------------------------------------------------------------------------

/// A captured request/response pair, addressable from expressions as `base`,
/// `latest`, or a `called` name.
#[derive(Debug, Clone, Default)]
struct Exchange {
    request_raw: String,
    response_raw: String,
    status: u16,
}

/// Variable + exchange bindings for one run.
#[derive(Debug, Default)]
struct Scope {
    vars: HashMap<String, String>,
    exchanges: HashMap<String, Exchange>,
    /// `insertion_point_base_value`, when in an insertion-point block.
    ipbv: Option<String>,
}

/// Mutable state threaded through one execution pass.
struct RunState {
    scope: Scope,
    findings: Vec<NewFinding>,
    stopped: bool,
    collab: Option<Arc<dyn CollabClient>>,
    minted: Vec<String>,
    point: Option<InsertionPoint>,
    session: SessionId,
    // Snapshotted target facts for findings / collaborator hints.
    rule_id: String,
    check_name: String,
    host: String,
    port: u16,
    path: String,
}

impl RunState {
    fn new(
        check: &BCheck,
        target: &ScanTarget,
        session: SessionId,
        collab: Option<Arc<dyn CollabClient>>,
    ) -> Self {
        Self {
            scope: Scope::default(),
            findings: Vec::new(),
            stopped: false,
            collab,
            minted: Vec::new(),
            point: None,
            session,
            rule_id: rule_id_for(&check.metadata),
            check_name: check.metadata.name.clone(),
            host: target.host.clone(),
            port: target.port,
            path: target.target.split('?').next().unwrap_or("/").to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A stable rule id derived from the check name, prefixed so findings from a
/// BCheck are distinguishable in the store (`bcheck.<slug>`).
pub fn rule_id_for(meta: &Metadata) -> String {
    let slug: String = meta
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let slug = slug.trim_matches('_');
    format!("bcheck.{}", if slug.is_empty() { "unnamed" } else { slug })
}

fn seed_template(target: &ScanTarget) -> RequestTemplate {
    RequestTemplate::new(
        target.method.clone(),
        target.target.clone(),
        target.headers.clone(),
        target.body.clone(),
    )
}

fn point_wanted(filters: &[PointFilter], kind: &PointKind) -> bool {
    filters.iter().any(|f| match f {
        PointFilter::Any => true,
        PointFilter::Query => *kind == PointKind::Query,
        PointFilter::Header => *kind == PointKind::Header,
        PointFilter::Cookie => *kind == PointKind::Cookie,
        PointFilter::Body => *kind == PointKind::Form,
    })
}

fn interaction_matches(filter: InteractionFilter, kind: InteractionKind) -> bool {
    match filter {
        InteractionFilter::Any => true,
        InteractionFilter::Dns => kind == InteractionKind::Dns,
        InteractionFilter::Http => matches!(kind, InteractionKind::Http | InteractionKind::Https),
        InteractionFilter::Smtp => kind == InteractionKind::Smtp,
    }
}

fn is_zero_arg_builtin(name: &str) -> bool {
    name == "generate_collaborator_address"
}

/// Resolve a dotted variable path to a string.
fn resolve_var(path: &[String], st: &RunState) -> String {
    let head = path[0].as_str();
    if let Some(ex) = st.scope.exchanges.get(head) {
        return nav_exchange(ex, &path[1..]);
    }
    match head {
        "insertion_point_base_value" => st.scope.ipbv.clone().unwrap_or_default(),
        "user_agent" => "Mozilla/5.0 (Artemis BCheck runner)".to_string(),
        _ => st.scope.vars.get(head).cloned().unwrap_or_default(),
    }
}

fn nav_exchange(ex: &Exchange, rest: &[String]) -> String {
    match rest.first().map(|s| s.as_str()) {
        None | Some("response") => nav_response(ex, rest.get(1..).unwrap_or(&[])),
        Some("request") => nav_request(ex, rest.get(1..).unwrap_or(&[])),
        _ => String::new(),
    }
}

fn nav_response(ex: &Exchange, rest: &[String]) -> String {
    match rest.first().map(|s| s.as_str()) {
        None => ex.response_raw.clone(),
        Some("body") => body_of(&ex.response_raw),
        Some("headers") => header_block(&ex.response_raw),
        Some("status_code") => ex.status.to_string(),
        _ => String::new(),
    }
}

fn nav_request(ex: &Exchange, rest: &[String]) -> String {
    match rest.first().map(|s| s.as_str()) {
        None => ex.request_raw.clone(),
        Some("body") => body_of(&ex.request_raw),
        Some("headers") => header_block(&ex.request_raw),
        _ => String::new(),
    }
}

fn body_of(raw: &str) -> String {
    raw.split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .map(|(_, b)| b.to_string())
        .unwrap_or_default()
}

fn header_block(raw: &str) -> String {
    raw.split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| raw.to_string())
}

fn split_target(target: &str) -> (&str, Option<&str>) {
    match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    }
}

fn join_target(path: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_string(),
    }
}

fn append_query(tmpl: &mut RequestTemplate, name: &str, value: &str) {
    let (path, query) = split_target(&tmpl.target);
    let piece = format!("{}={}", url_encode(name), url_encode(value));
    let new_query = match query {
        Some(q) if !q.is_empty() => format!("{q}&{piece}"),
        _ => piece,
    };
    tmpl.target = join_target(path, Some(&new_query));
}

/// Percent-encode everything outside the RFC 3986 unreserved set.
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(b) => {
                    out.push(b);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A short random alphanumeric string. Not cryptographically strong — it only
/// needs to be unique enough to avoid probe collisions, matching the role of
/// `random_str` in the DSL.
fn random_str(n: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut state = seed_rng()
        ^ COUNTER
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_mul(0x9E37_79B9);
    let mut out = String::with_capacity(n);
    for _ in 0..n {
        // xorshift64
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push(ALPHABET[(state % ALPHABET.len() as u64) as usize] as char);
    }
    out
}

fn seed_rng() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x1234_5678);
    nanos | 1
}
