//! Read side of the project DB: [`HistoryStore`], the read-only companion to
//! [`crate::IngestActor`]. It grabs a pool connection per query — WAL mode lets
//! readers run concurrently with the one writer, so reads need no serialising.
//! Scope rules are stored here too (rather than in `artemis-scope`) so that
//! crate can stay dependency-free and serialisation-agnostic.

use crate::blob::{referenced_blobs, BlobStore};
use anyhow::Result;
use bytes::Bytes;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::params;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Row for the `ratelimit_policies` table; an empty host is the global default.
#[derive(Debug, Clone)]
pub struct RatelimitRow {
    pub host: String,
    pub rate_per_sec: Option<f64>,
    pub concurrency: Option<u32>,
    pub breaker_threshold: Option<u32>,
}

/// Untyped row for the `scope_rules` table, so `artemis-history` stays
/// independent of `artemis-scope`.
#[derive(Debug, Clone)]
pub struct ScopeRuleRow {
    pub include: bool,
    pub host_suffix: Option<String>,
    pub host_regex: Option<String>,
    pub path_prefix: Option<String>,
    pub https_only: bool,
}

/// Untyped row for the `intercept_rules` table. Same reason — keeps
/// history independent of artemis-proxy's `InterceptRule` type and
/// serialises cleanly to SQLite.
#[derive(Debug, Clone, Default)]
pub struct InterceptRuleRow {
    /// `"intercept"` or `"forward"`.
    pub action: String,
    pub method: Option<String>,
    pub host_contains: Option<String>,
    pub path_contains: Option<String>,
    /// `"request"`, `"response"`, or `"both"`.
    pub direction: String,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
}

/// Untyped row for the `rewrite_rules` table.
#[derive(Debug, Clone, Default)]
pub struct RewriteRuleRow {
    pub id: i64,
    pub position: i32,
    pub enabled: bool,
    /// `"request"`, `"response"`, or `"both"`.
    pub direction: String,
    /// `"header_name"`, `"header_value"`, `"first_line"`, `"body"`,
    /// `"query_param"`, `"form_param"`.
    pub target: String,
    /// For header_value / query_param / form_param, the parameter or header name.
    pub target_arg: Option<String>,
    /// `"literal"` or `"regex"`.
    pub match_type: String,
    pub match_text: String,
    pub replace_text: String,
    pub method: Option<String>,
    pub host_glob: Option<String>,
    pub path_glob: Option<String>,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ExchangeFilter {
    /// substring match on host
    pub host_contains: Option<String>,
    /// status code equality
    pub status: Option<u16>,
    /// fetch records with id strictly less than this (cursor pagination)
    pub before_id: Option<String>,
    pub limit: Option<u32>,
    /// Free-text search across host / path / method / response body
    /// (backed by the `http_fts` trigram index). Short terms (<3 chars) are
    /// silently ignored because the trigram tokenizer can't match them.
    pub search: Option<String>,
}

/// What the Proxy grid shows: the basic filter plus its toolbar filters.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct HistoryQuery {
    #[serde(flatten)]
    pub filter: ExchangeFilter,
    /// Case-insensitive substring of the method, host or path. Covers terms
    /// too short for `search`.
    pub url_contains: Option<String>,
    /// First digits of the status codes to keep; 0 keeps rows without one.
    pub status_classes: Option<Vec<u8>>,
    pub endpoint: Option<Endpoint>,
    /// Only these rows. Lets a caller refresh rows it already shows.
    pub ids: Option<Vec<String>>,
}

/// One Site Map endpoint; `path` has no query string.
#[derive(Debug, Clone, Deserialize)]
pub struct Endpoint {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExchangeSummary {
    pub id: String,
    pub ts: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub status_code: Option<u16>,
    pub request_size: u64,
    pub response_size: u64,
    pub latency_ms: Option<u32>,
    pub tool_source: String,
    /// Wire protocol used for this exchange — `"http/1.1"` or `"h2"`. The
    /// Proxy grid surfaces this so users can verify the walkthrough step
    /// that asserts an exchange went out over h2 (separate from the URL
    /// scheme, which is `https` either way).
    pub protocol: String,
    /// For rows that came from a WebSocket `Upgrade` (status 101), the
    /// number of frames captured for the resulting connection. Populated
    /// via a LEFT JOIN on `ws_frames` so non-WS rows just see `0`.
    pub ws_frame_count: u64,
}

/// One entry in the Site Map list: aggregated stats for every exchange
/// that shared this `(scheme, host, port, path)` tuple. The UI builds the
/// visual tree from these.
#[derive(Debug, Clone, Serialize)]
pub struct SiteMapNode {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    /// Distinct HTTP methods observed for this endpoint, sorted.
    pub methods: Vec<String>,
    /// Distinct response status codes observed, sorted.
    pub status_codes: Vec<u16>,
    /// ISO-8601 UTC of the most recent exchange on this endpoint.
    pub last_seen: String,
    /// Total number of captured exchanges on this endpoint.
    pub count: u32,
}

#[derive(Clone)]
pub struct HistoryStore {
    pool: Pool<SqliteConnectionManager>,
    blobs: Arc<BlobStore>,
}

/// One exchange row as read during an FTS rebuild:
/// (rowid, method, host, path, request_inline, request_blob, response_inline, response_blob).
type FtsRebuildRow = (
    i64,
    String,
    String,
    String,
    Option<String>,
    Option<Vec<u8>>,
    Option<String>,
    Option<Vec<u8>>,
);

impl HistoryStore {
    pub fn new(pool: Pool<SqliteConnectionManager>, blobs: Arc<BlobStore>) -> Self {
        Self { pool, blobs }
    }

    /// Compare the `http_fts` row count against `exchanges`. If they disagree
    /// the trigram index has drifted (usually from a partial-migration or a
    /// mid-flush crash on an older build) and searches will return rows that
    /// don't actually contain the query term, or miss rows that do. Rebuild
    /// in place with the same text extraction `IngestActor::flush` uses, so the
    /// refreshed index matches what fresh ingests produce.
    pub fn rebuild_fts_if_stale(&self) -> Result<bool> {
        let conn = self.pool.get()?;
        let ex_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0))
            .unwrap_or(0);
        let fts_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM http_fts", [], |r| r.get(0))
            .unwrap_or(0);
        if ex_count == fts_count {
            return Ok(false);
        }
        drop(conn);
        tracing::warn!(
            exchanges = ex_count,
            http_fts = fts_count,
            "search index out of sync with exchange table; rebuilding",
        );
        self.rebuild_fts()?;
        Ok(true)
    }

    /// Unconditional rebuild. Also used by tests.
    pub fn rebuild_fts(&self) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        // Contentless FTS5 tables reject a plain `DELETE FROM http_fts`; the
        // officially-supported wipe is this `INSERT …('delete-all')` command.
        tx.execute("INSERT INTO http_fts(http_fts) VALUES('delete-all')", [])?;
        // Pull every row first so we can release the prepared statement before
        // doing any potentially-slow blob-store reads.
        let rows: Vec<FtsRebuildRow> = {
            let mut stmt = tx.prepare(
                "SELECT rowid, method, host, path,
                        request_blob, request_inline,
                        response_blob, response_inline
                 FROM exchanges ORDER BY rowid ASC",
            )?;
            let it = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<Vec<u8>>>(7)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in it {
                out.push(r?);
            }
            out
        };
        for (rowid, method, host, path, req_blob, req_inline, resp_blob, resp_inline) in rows {
            let req_raw = resolve_body(&self.blobs, req_blob, req_inline)?;
            let resp_raw = resolve_body(&self.blobs, resp_blob, resp_inline)?;
            let req_text = crate::ingest::fts_text(&req_raw);
            let resp_text = crate::ingest::fts_text(&resp_raw);
            tx.execute(
                "INSERT INTO http_fts (rowid, method, host, path, request_text, response_text)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![rowid, method, host, path, req_text, resp_text],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list(&self, filter: &ExchangeFilter) -> Result<Vec<ExchangeSummary>> {
        self.query(&HistoryQuery {
            filter: filter.clone(),
            ..Default::default()
        })
    }

    /// One page of matching rows, newest first.
    pub fn query(&self, query: &HistoryQuery) -> Result<Vec<ExchangeSummary>> {
        let conn = self.pool.get()?;
        let limit = query.filter.limit.unwrap_or(200).min(2000);
        let (mut conditions, mut args) = conditions(query);
        if let Some(c) = &query.filter.before_id {
            conditions.push_str(" AND e.id < ?");
            args.push(Box::new(c.clone()));
        }
        if let Some(ids) = &query.ids {
            conditions.push_str(" AND e.id IN (SELECT value FROM json_each(?))");
            args.push(Box::new(serde_json::to_string(ids)?));
        }
        args.push(Box::new(limit as i64));
        // Frames are counted for the page only, not for every match.
        let sql = format!(
            "SELECT p.*, (SELECT COUNT(*) FROM ws_frames w WHERE w.exchange_id = p.id)
             FROM (SELECT e.id, e.ts, e.method, e.scheme, e.host, e.port, e.path, e.status_code,
                          e.request_size, e.response_size, e.latency_ms, e.tool_source, e.protocol
                   FROM exchanges e WHERE {conditions}
                   ORDER BY e.id DESC LIMIT ?) p
             ORDER BY p.id DESC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), row_to_summary)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// How many rows match `query` in total, ignoring its paging fields.
    pub fn count_matching(&self, query: &HistoryQuery) -> Result<u64> {
        let conn = self.pool.get()?;
        let (conditions, args) = conditions(query);
        let n: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM exchanges e WHERE {conditions}"),
            rusqlite::params_from_iter(args),
            |r| r.get(0),
        )?;
        Ok(n as u64)
    }

    /// Fetch one exchange's summary metadata (scheme/host/port/method/path/…)
    /// by id. Used by the scanner to turn a captured exchange into a scan
    /// target. Returns `None` when no such row exists.
    pub fn get_summary(&self, id: &str) -> Result<Option<ExchangeSummary>> {
        let conn = self.pool.get()?;
        let row = conn
            .query_row(
                "SELECT e.id, e.ts, e.method, e.scheme, e.host, e.port, e.path, e.status_code,
                        e.request_size, e.response_size, e.latency_ms, e.tool_source, e.protocol,
                        COALESCE(wsf.cnt, 0)
                 FROM exchanges e
                 LEFT JOIN (SELECT exchange_id, COUNT(*) AS cnt FROM ws_frames GROUP BY exchange_id) wsf
                   ON wsf.exchange_id = e.id
                 WHERE e.id = ?1",
                [id],
                |row| {
                    Ok(ExchangeSummary {
                        id: row.get(0)?,
                        ts: row.get(1)?,
                        method: row.get(2)?,
                        scheme: row.get(3)?,
                        host: row.get(4)?,
                        port: row.get::<_, i64>(5)? as u16,
                        path: row.get(6)?,
                        status_code: row.get::<_, Option<i64>>(7)?.map(|v| v as u16),
                        request_size: row.get::<_, i64>(8)? as u64,
                        response_size: row.get::<_, i64>(9)? as u64,
                        latency_ms: row.get::<_, Option<i64>>(10)?.map(|v| v as u32),
                        tool_source: row.get(11)?,
                        protocol: row.get(12)?,
                        ws_frame_count: row.get::<_, i64>(13)? as u64,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Every exchange captured at one exact endpoint (path without query),
    /// newest first. Matches both the bare path and any `?query` variants.
    pub fn site_map_requests(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        path: &str,
    ) -> Result<Vec<ExchangeSummary>> {
        let conn = self.pool.get()?;
        let like = format!("{path}?%");
        let mut stmt = conn.prepare(
            "SELECT e.id, e.ts, e.method, e.scheme, e.host, e.port, e.path, e.status_code,
                    e.request_size, e.response_size, e.latency_ms, e.tool_source, e.protocol,
                    COALESCE(wsf.cnt, 0)
             FROM exchanges e
             LEFT JOIN (SELECT exchange_id, COUNT(*) AS cnt FROM ws_frames GROUP BY exchange_id) wsf
               ON wsf.exchange_id = e.id
             WHERE e.scheme = ?1 AND e.host = ?2 AND e.port = ?3
               AND (e.path = ?4 OR e.path LIKE ?5)
             ORDER BY e.id DESC",
        )?;
        let rows = stmt.query_map(
            params![scheme, host, port as i64, path, like],
            row_to_summary,
        )?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Summarise a host's attack surface from captured history: distinct
    /// endpoints (with methods + static/dynamic classification) and the query
    /// parameters seen per name (with an example value), plus heuristic auth
    /// surfaces. Header-level detection (Cookie / Authorization) is deferred;
    /// auth surfaces here are path-name heuristics.
    pub fn analyze_target(&self, host: &str) -> Result<TargetReport> {
        self.analyze_origin(host, None, None)
    }

    /// [`Self::analyze_target`] limited to one scheme and port of the host.
    pub fn analyze_origin(
        &self,
        host: &str,
        scheme: Option<&str>,
        port: Option<u16>,
    ) -> Result<TargetReport> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT method, path FROM exchanges
             WHERE host = ?1 AND scheme = COALESCE(?2, scheme) AND port = COALESCE(?3, port)",
        )?;
        let rows = stmt
            .query_map(params![host, scheme, port], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        use std::collections::{BTreeMap, BTreeSet};
        // endpoint path (no query) -> (methods, query-strings seen, count)
        let mut paths: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, u64)> =
            BTreeMap::new();
        // param name -> (locations, distinct values, example)
        let mut params_map: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)> =
            BTreeMap::new();

        for (method, full_path) in &rows {
            let (endpoint, query) = match full_path.split_once('?') {
                Some((p, q)) => (p.to_string(), Some(q)),
                None => (full_path.clone(), None),
            };
            let entry = paths.entry(endpoint).or_default();
            entry.0.insert(method.to_ascii_uppercase());
            if let Some(q) = query {
                entry.1.insert(q.to_string());
                for (name, value) in parse_query_pairs(q) {
                    let p = params_map
                        .entry(name)
                        .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), String::new()));
                    p.0.insert("query".to_string());
                    if p.2.is_empty() && !value.is_empty() {
                        p.2 = value.clone();
                    }
                    p.1.insert(value);
                }
            }
            entry.2 += 1;
        }

        let path_stats: Vec<PathStat> = paths
            .into_iter()
            .map(|(path, (methods, queries, count))| PathStat {
                path,
                methods: methods.into_iter().collect(),
                // Dynamic when the endpoint was seen with more than one
                // distinct query string (i.e. it takes parameters).
                dynamic: queries.len() > 1,
                count,
            })
            .collect();

        let param_stats = params_map
            .into_iter()
            .map(|(name, (locations, values, example))| ParamStat {
                name,
                locations: locations.into_iter().collect(),
                distinct_values: values.len() as u64,
                example,
            })
            .collect::<Vec<_>>();

        // Heuristic auth surfaces from path names.
        let mut auth = BTreeSet::new();
        for stat in &path_stats {
            let lp = stat.path.to_ascii_lowercase();
            for kw in [
                "login", "logout", "signin", "signout", "auth", "token", "session", "oauth",
            ] {
                if lp.contains(kw) {
                    auth.insert(stat.path.clone());
                    break;
                }
            }
        }

        Ok(TargetReport {
            host: host.to_string(),
            paths: path_stats,
            params: param_stats,
            auth_surfaces: auth.into_iter().collect(),
        })
    }

    pub fn get_request(&self, id: &str) -> Result<Option<Bytes>> {
        self.fetch_body(id, "request_blob", "request_inline")
    }

    /// The stored request, undecoded, and whether part of it is missing.
    pub fn raw_request(&self, id: &str) -> Result<Option<RawRequest>> {
        let Some(bytes) = self.get_request(id)? else {
            return Ok(None);
        };
        let truncated = request_is_incomplete(&bytes);
        Ok(Some(RawRequest { bytes, truncated }))
    }

    pub fn get_response(&self, id: &str) -> Result<Option<Bytes>> {
        self.fetch_body(id, "response_blob", "response_inline")
    }

    /// Aggregate every captured exchange into a flat list of per-endpoint
    /// nodes, suitable for feeding the Site Map UI. Groups by
    /// `(scheme, host, port, path)` — where `path` is the request target with
    /// any `?query` stripped off — and collapses method / status columns into
    /// distinct lists plus a count + last-seen timestamp. Sorted by host then
    /// path for deterministic UI rendering.
    ///
    /// Stripping the query string is what turns this into an actual *site map*:
    /// the proxy records the full request target (`/items?page=1`,
    /// `/items?page=2`, …), so grouping on the raw path would emit a separate
    /// leaf per query variant — a flat pile of `?…`-suffixed rows the tree
    /// builder can't collapse. Keying on the base path folds every hit on an
    /// endpoint into one node regardless of its parameters.
    pub fn site_map(&self) -> Result<Vec<SiteMapNode>> {
        let conn = self.pool.get()?;
        // `instr(path,'?')` is 1-based and 0 when absent, so the CASE keeps the
        // whole path when there's no query and otherwise takes everything before
        // the `?`. The same expression has to appear in GROUP BY because SQLite
        // groups on the pre-alias expression.
        let mut stmt = conn.prepare(
            "SELECT scheme, host, port,
                    CASE WHEN instr(path, '?') > 0
                         THEN substr(path, 1, instr(path, '?') - 1)
                         ELSE path END AS base_path,
                    GROUP_CONCAT(DISTINCT method) AS methods,
                    GROUP_CONCAT(DISTINCT status_code) AS statuses,
                    MAX(ts) AS last_seen,
                    COUNT(*) AS n
             FROM exchanges
             GROUP BY scheme, host, port, base_path
             ORDER BY host ASC, base_path ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let methods_csv: Option<String> = r.get(4)?;
            let statuses_csv: Option<String> = r.get(5)?;
            Ok(SiteMapNode {
                scheme: r.get(0)?,
                host: r.get(1)?,
                port: r.get::<_, i64>(2)? as u16,
                path: r.get(3)?,
                methods: split_csv_sorted(methods_csv.as_deref().unwrap_or("")),
                status_codes: split_csv_statuses(statuses_csv.as_deref().unwrap_or("")),
                last_seen: r.get(6)?,
                count: r.get::<_, i64>(7)? as u32,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn load_scope_rules(&self) -> Result<Vec<ScopeRuleRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT include, host_suffix, host_regex, path_prefix, https_only
             FROM scope_rules ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ScopeRuleRow {
                include: r.get::<_, i64>(0)? != 0,
                host_suffix: r.get(1)?,
                host_regex: r.get(2)?,
                path_prefix: r.get(3)?,
                https_only: r.get::<_, i64>(4)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Total number of rows in the `exchanges` table. Cheap (uses the
    /// built-in SQLite COUNT optimisation).
    pub fn count(&self) -> Result<u64> {
        let conn = self.pool.get()?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0))?;
        Ok(n as u64)
    }

    /// Delete every exchange and WebSocket frame, the search index, and the
    /// body files nothing refers to any more. Slow on a large history, so call
    /// it off the UI thread.
    pub fn clear_all(&self) -> Result<usize> {
        let mut conn = self.pool.get()?;
        // Overwrite deleted rows instead of leaving them in free pages.
        conn.pragma_update(None, "secure_delete", true)?;
        // Holding the write lock means no row for an already stored body is
        // half way through being inserted.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let cleared_at = std::time::SystemTime::now();
        let cleared = referenced_blobs(&tx)?;
        let deleted: i64 = tx.query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0))?;
        tx.execute("DELETE FROM exchanges", [])?;
        tx.execute("DELETE FROM ws_frames", [])?;
        // Contentless FTS5 tables need the special wipe command.
        tx.execute("INSERT INTO http_fts(http_fts) VALUES('delete-all')", [])?;
        tx.execute("DELETE FROM bodies", [])?;
        tx.commit()?;
        // The write-ahead log still holds the old pages until it is truncated.
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;

        let live = referenced_blobs(&conn)?;
        let failed = self
            .blobs
            .remove_unreferenced(&live, &cleared, cleared_at)?;
        anyhow::ensure!(
            failed == 0,
            "history cleared, but {failed} body files could not be deleted from {}",
            self.blobs.root().display()
        );
        Ok(deleted as usize)
    }

    /// Read every intercept rule in user-ordered (`position ASC`) order.
    pub fn load_intercept_rules(&self) -> Result<Vec<InterceptRuleRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT action, method, host_contains, path_contains, direction, status_min, status_max
             FROM intercept_rules ORDER BY position ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(InterceptRuleRow {
                action: r.get(0)?,
                method: r.get(1)?,
                host_contains: r.get(2)?,
                path_contains: r.get(3)?,
                direction: r
                    .get::<_, Option<String>>(4)?
                    .unwrap_or_else(|| "request".into()),
                status_min: r.get::<_, Option<i64>>(5)?.map(|v| v as u16),
                status_max: r.get::<_, Option<i64>>(6)?.map(|v| v as u16),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Replace every intercept rule. `rows` order is the persisted order.
    pub fn save_intercept_rules(&self, rows: &[InterceptRuleRow]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM intercept_rules", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO intercept_rules (position, action, method, host_contains, path_contains, direction, status_min, status_max)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (i, r) in rows.iter().enumerate() {
                stmt.execute(params![
                    i as i64,
                    r.action,
                    r.method,
                    r.host_contains,
                    r.path_contains,
                    if r.direction.is_empty() {
                        "request".to_string()
                    } else {
                        r.direction.clone()
                    },
                    r.status_min.map(|v| v as i64),
                    r.status_max.map(|v| v as i64),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Read every rewrite rule (match-and-replace) in user-ordered fashion.
    pub fn load_rewrite_rules(&self) -> Result<Vec<RewriteRuleRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, position, enabled, direction, target, target_arg,
                    match_type, match_text, replace_text,
                    method, host_glob, path_glob, status_min, status_max
             FROM rewrite_rules ORDER BY position ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(RewriteRuleRow {
                id: r.get(0)?,
                position: r.get(1)?,
                enabled: r.get::<_, i64>(2)? != 0,
                direction: r.get(3)?,
                target: r.get(4)?,
                target_arg: r.get(5)?,
                match_type: r.get(6)?,
                match_text: r.get(7)?,
                replace_text: r.get(8)?,
                method: r.get(9)?,
                host_glob: r.get(10)?,
                path_glob: r.get(11)?,
                status_min: r.get::<_, Option<i64>>(12)?.map(|v| v as u16),
                status_max: r.get::<_, Option<i64>>(13)?.map(|v| v as u16),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Replace the entire rewrite-rules list.
    pub fn save_rewrite_rules(&self, rows: &[RewriteRuleRow]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM rewrite_rules", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO rewrite_rules (
                    position, enabled, direction, target, target_arg,
                    match_type, match_text, replace_text,
                    method, host_glob, path_glob, status_min, status_max
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?;
            for (i, r) in rows.iter().enumerate() {
                stmt.execute(params![
                    i as i64,
                    if r.enabled { 1i64 } else { 0i64 },
                    r.direction,
                    r.target,
                    r.target_arg,
                    r.match_type,
                    r.match_text,
                    r.replace_text,
                    r.method,
                    r.host_glob,
                    r.path_glob,
                    r.status_min.map(|v| v as i64),
                    r.status_max.map(|v| v as i64),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Default action when no rule matches. Stored as a single-row settings
    /// table; `"intercept"` or `"forward"`.
    pub fn load_intercept_default(&self) -> Result<String> {
        let conn = self.pool.get()?;
        let s: String = conn
            .query_row(
                "SELECT default_action FROM intercept_config WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "intercept".into());
        Ok(s)
    }

    pub fn save_intercept_default(&self, action: &str) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT INTO intercept_config (id, default_action) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET default_action = excluded.default_action",
            params![action],
        )?;
        Ok(())
    }

    /// Stored rate-limit policies; an empty host is the global default.
    pub fn load_ratelimits(&self) -> Result<Vec<RatelimitRow>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT host, rate_per_sec, concurrency, breaker_threshold
             FROM ratelimit_policies ORDER BY host",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(RatelimitRow {
                    host: r.get(0)?,
                    rate_per_sec: r.get(1)?,
                    concurrency: r.get(2)?,
                    breaker_threshold: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn save_ratelimit(&self, row: &RatelimitRow) -> Result<()> {
        self.pool.get()?.execute(
            "INSERT INTO ratelimit_policies (host, rate_per_sec, concurrency, breaker_threshold)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(host) DO UPDATE SET
                rate_per_sec = excluded.rate_per_sec,
                concurrency = excluded.concurrency,
                breaker_threshold = excluded.breaker_threshold",
            params![
                row.host,
                row.rate_per_sec,
                row.concurrency,
                row.breaker_threshold
            ],
        )?;
        Ok(())
    }

    pub fn delete_ratelimit(&self, host: &str) -> Result<()> {
        self.pool.get()?.execute(
            "DELETE FROM ratelimit_policies WHERE host = ?1",
            params![host],
        )?;
        Ok(())
    }

    pub fn save_scope_rules(&self, rows: &[ScopeRuleRow]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM scope_rules", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO scope_rules (include, host_suffix, host_regex, path_prefix, https_only, created_by)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'user')",
            )?;
            for r in rows {
                stmt.execute(params![
                    r.include as i64,
                    r.host_suffix,
                    r.host_regex,
                    r.path_prefix,
                    r.https_only as i64,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn fetch_body(&self, id: &str, blob_col: &str, inline_col: &str) -> Result<Option<Bytes>> {
        let conn = self.pool.get()?;
        let sql = format!("SELECT {blob_col}, {inline_col} FROM exchanges WHERE id = ?1");
        let mut stmt = conn.prepare(&sql)?;
        let row = stmt.query_row(params![id], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, Option<Vec<u8>>>(1)?,
            ))
        });
        match row {
            Ok((hash, inline)) => Ok(Some(resolve_body(&self.blobs, hash, inline)?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// The `WHERE` conditions over `exchanges e` for `query`, and their arguments.
fn conditions(query: &HistoryQuery) -> (String, Vec<Box<dyn rusqlite::ToSql>>) {
    let mut sql = String::from("1=1");
    let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    // `build_fts_query` accepts lower-case `and / or / not`, bare words like
    // `/login`, and parenthesised groups. A structural error (unbalanced
    // parens, dangling operator) means "no filter", so the list stays populated
    // while the user is still typing.
    if let Some(phrase) = query
        .filter
        .search
        .as_deref()
        .and_then(|raw| crate::search::build_fts_query(raw).ok().flatten())
    {
        sql.push_str(" AND e.rowid IN (SELECT rowid FROM http_fts WHERE http_fts MATCH ?)");
        args.push(Box::new(phrase));
    }
    if let Some(h) = &query.filter.host_contains {
        // Escape LIKE metacharacters so the substring matches literally.
        sql.push_str(" AND e.host LIKE ? ESCAPE '\\'");
        args.push(Box::new(format!("%{}%", escape_like(h))));
    }
    if let Some(s) = query.filter.status {
        sql.push_str(" AND e.status_code = ?");
        args.push(Box::new(s as i64));
    }
    if let Some(text) = &query.url_contains {
        sql.push_str(
            " AND (e.host LIKE ? ESCAPE '\\' OR e.path LIKE ? ESCAPE '\\'
                   OR e.method LIKE ? ESCAPE '\\')",
        );
        for _ in 0..3 {
            args.push(Box::new(format!("%{}%", escape_like(text))));
        }
    }
    if let Some(classes) = &query.status_classes {
        let list: Vec<String> = classes.iter().map(u8::to_string).collect();
        sql.push_str(&format!(
            " AND (CASE WHEN e.status_code BETWEEN 100 AND 599
                        THEN e.status_code / 100 ELSE 0 END) IN ({})",
            list.join(",")
        ));
    }
    if let Some(ep) = &query.endpoint {
        sql.push_str(
            " AND e.scheme = ? AND e.host = ? AND e.port = ?
              AND (e.path = ? OR substr(e.path, 1, length(?) + 1) = ? || '?')",
        );
        args.push(Box::new(ep.scheme.clone()));
        args.push(Box::new(ep.host.clone()));
        args.push(Box::new(ep.port as i64));
        for _ in 0..3 {
            args.push(Box::new(ep.path.clone()));
        }
    }
    (sql, args)
}

/// A request as stored, for replaying it byte for byte.
#[derive(Debug, Clone)]
pub struct RawRequest {
    pub bytes: Bytes,
    /// The body is shorter than its headers declare (the upload failed part
    /// way), or the stored file is gone.
    pub truncated: bool,
}

fn request_is_incomplete(raw: &[u8]) -> bool {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return true;
    };
    let head = String::from_utf8_lossy(&raw[..split]);
    let body_len = (raw.len() - split - 4) as u64;
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| {
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                value.parse::<u64>().is_ok_and(|n| n > body_len)
            } else {
                name.eq_ignore_ascii_case("transfer-encoding")
                    && value.to_ascii_lowercase().contains("chunked")
                    && body_len == 0
            }
        })
}

/// Escape SQL `LIKE` metacharacters (`\`, `%`, `_`) so a user-supplied
/// substring matches literally. Pair with `ESCAPE '\\'` in the query.
/// Mirrors the escaping `AgentStore::memory_recall` already does.
fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

fn split_csv_sorted(s: &str) -> Vec<String> {
    let mut v: Vec<String> = s
        .split(',')
        .filter(|p| !p.is_empty())
        .map(|p| p.to_string())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn split_csv_statuses(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s
        .split(',')
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse::<u16>().ok())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn resolve_body(
    blobs: &BlobStore,
    blob_hash: Option<String>,
    inline: Option<Vec<u8>>,
) -> Result<Bytes> {
    if let Some(h) = blob_hash {
        return Ok(blobs.get(&h)?.unwrap_or_default());
    }
    if let Some(v) = inline {
        return Ok(Bytes::from(v));
    }
    Ok(Bytes::new())
}

/// Map a row with the standard 14-column summary projection to a summary.
fn row_to_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<ExchangeSummary> {
    Ok(ExchangeSummary {
        id: row.get(0)?,
        ts: row.get(1)?,
        method: row.get(2)?,
        scheme: row.get(3)?,
        host: row.get(4)?,
        port: row.get::<_, i64>(5)? as u16,
        path: row.get(6)?,
        status_code: row.get::<_, Option<i64>>(7)?.map(|v| v as u16),
        request_size: row.get::<_, i64>(8)? as u64,
        response_size: row.get::<_, i64>(9)? as u64,
        latency_ms: row.get::<_, Option<i64>>(10)?.map(|v| v as u32),
        tool_source: row.get(11)?,
        protocol: row.get(12)?,
        ws_frame_count: row.get::<_, i64>(13)? as u64,
    })
}

/// Decode an `a=1&b=2` query string into `(name, value)` pairs.
fn parse_query_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (pct_decode(k), pct_decode(v))
        })
        .collect()
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hi = (b[i + 1] as char).to_digit(16);
                let lo = (b[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h * 16 + l) as u8);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A host attack-surface summary (Burp's "Analyze target").
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetReport {
    pub host: String,
    pub paths: Vec<PathStat>,
    pub params: Vec<ParamStat>,
    /// Heuristic auth-related endpoints (path-name based).
    pub auth_surfaces: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathStat {
    pub path: String,
    pub methods: Vec<String>,
    /// True when the endpoint was seen with more than one distinct query
    /// string (it takes parameters).
    pub dynamic: bool,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParamStat {
    pub name: String,
    /// Where the param appears, e.g. `["query"]`.
    pub locations: Vec<String>,
    pub distinct_values: u64,
    pub example: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::migrate;

    fn mem_store() -> HistoryStore {
        let manager = SqliteConnectionManager::file(":memory:");
        let pool = Pool::builder().max_size(1).build(manager).unwrap();
        {
            let conn = pool.get().unwrap();
            migrate(&conn).unwrap();
        }
        let tmp = tempdir_path();
        let blobs = Arc::new(BlobStore::open(tmp).unwrap());
        HistoryStore::new(pool, blobs)
    }

    fn tempdir_path() -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("artemis-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scope_rules_roundtrip() {
        let store = mem_store();
        assert!(store.load_scope_rules().unwrap().is_empty());
        let rows = vec![
            ScopeRuleRow {
                include: true,
                host_suffix: Some("example.com".into()),
                host_regex: None,
                path_prefix: None,
                https_only: false,
            },
            ScopeRuleRow {
                include: false,
                host_suffix: Some("admin.example.com".into()),
                host_regex: None,
                path_prefix: Some("/".into()),
                https_only: true,
            },
        ];
        store.save_scope_rules(&rows).unwrap();
        let got = store.load_scope_rules().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].host_suffix.as_deref(), Some("example.com"));
        assert!(got[0].include);
        assert!(!got[1].include);
        assert!(got[1].https_only);
        assert_eq!(got[1].path_prefix.as_deref(), Some("/"));
    }

    #[test]
    fn search_matches_host_and_path_and_response_text() {
        let store = mem_store();
        let conn = store.pool.get().unwrap();
        // Seed 3 rows directly, then mirror into FTS as the ingest actor
        // would.
        for (i, (host, path, body)) in [
            ("api.example.com", "/users/42", "secret=abc"),
            ("cdn.example.com", "/logo.png", "png-bytes"),
            ("other.invalid", "/", "no match here"),
        ]
        .iter()
        .enumerate()
        {
            conn.execute(
                "INSERT INTO exchanges (id, ts, method, scheme, host, port, path,
                                        request_size, response_size, tool_source)
                 VALUES (?, '2024-01-01T00:00:00Z', 'GET', 'https', ?, 443, ?, 0, 0, 'proxy')",
                params![format!("id-{i}"), host, path],
            )
            .unwrap();
            let rowid = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO http_fts (rowid, method, host, path, request_text, response_text)
                 VALUES (?, 'GET', ?, ?, '', ?)",
                params![rowid, host, path, body],
            )
            .unwrap();
        }
        drop(conn);

        // host match
        let mut f = ExchangeFilter {
            search: Some("example".into()),
            ..Default::default()
        };
        let hits = store.list(&f).unwrap();
        assert_eq!(hits.len(), 2, "host search hits: {hits:?}");

        // body match
        f.search = Some("secret".into());
        let hits = store.list(&f).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].host, "api.example.com");

        // path match
        f.search = Some("logo".into());
        let hits = store.list(&f).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].host, "cdn.example.com");

        // Short terms run through FTS like everything else. The trigram
        // tokenizer can't match <3-char phrases, so the hit count is zero
        // — this differs from the pre-boolean behaviour where the filter
        // was silently discarded. The frontend still gates on length >= 3
        // before firing, so users don't see this in practice.
        f.search = Some("ab".into());
        let hits = store.list(&f).unwrap();
        assert_eq!(hits.len(), 0);

        // Boolean query: `/users AND secret` should match only the first
        // row (host has "/users/42", body has "secret=abc").
        f.search = Some("/users and secret".into());
        let hits = store.list(&f).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].host, "api.example.com");

        // `example NOT logo` excludes the CDN row.
        f.search = Some("example not logo".into());
        let hits = store.list(&f).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].host, "api.example.com");

        // Grouped OR + AND.
        f.search = Some("(secret or png) and example".into());
        let hits = store.list(&f).unwrap();
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn host_filter_escapes_like_wildcards() {
        let store = mem_store();
        let conn = store.pool.get().unwrap();
        // "a_b" has a literal underscore; "axb" would match an unescaped `_`.
        for (i, host) in ["a_b.example.com", "axb.example.com"].iter().enumerate() {
            conn.execute(
                "INSERT INTO exchanges (id, ts, method, scheme, host, port, path,
                                        request_size, response_size, tool_source)
                 VALUES (?, '2024-01-01T00:00:00Z', 'GET', 'https', ?, 443, '/', 0, 0, 'proxy')",
                params![format!("id-{i}"), host],
            )
            .unwrap();
        }
        drop(conn);

        // The `_` must be treated literally: only "a_b..." matches.
        let f = ExchangeFilter {
            host_contains: Some("a_b".into()),
            ..Default::default()
        };
        let hits = store.list(&f).unwrap();
        assert_eq!(hits.len(), 1, "underscore must be literal: {hits:?}");
        assert_eq!(hits[0].host, "a_b.example.com");

        // A `%` is also literal — matches nothing here.
        let f = ExchangeFilter {
            host_contains: Some("a%b".into()),
            ..Default::default()
        };
        assert_eq!(store.list(&f).unwrap().len(), 0);
    }

    #[test]
    fn clear_all_deletes_exchanges() {
        let store = mem_store();
        // Seed two rows.
        let conn = store.pool.get().unwrap();
        for i in 0..2 {
            conn.execute(
                "INSERT INTO exchanges (id, ts, method, scheme, host, port, path, request_size, response_size, tool_source)
                 VALUES (?, '2024-01-01T00:00:00Z', 'GET', 'http', 'example.com', 80, '/', 0, 0, 'proxy')",
                params![format!("id-{i}")],
            )
            .unwrap();
        }
        drop(conn);
        assert_eq!(store.list(&ExchangeFilter::default()).unwrap().len(), 2);
        let n = store.clear_all().unwrap();
        assert_eq!(n, 2);
        assert!(store.list(&ExchangeFilter::default()).unwrap().is_empty());
    }

    #[test]
    fn rebuild_fts_if_stale_detects_and_repairs_drift() {
        let store = mem_store();
        let conn = store.pool.get().unwrap();

        // Row A has body "unique-marker-a"; row B has body "unique-marker-b".
        // Ingest-style insert for row A (with correct FTS mirror).
        conn.execute(
            "INSERT INTO exchanges (id, ts, method, scheme, host, port, path,
                                    request_inline, request_size,
                                    response_inline, response_size, tool_source)
             VALUES (?, '2024-01-01T00:00:00Z', 'GET', 'https', 'a.example', 443, '/a',
                     ?, ?, ?, ?, 'proxy')",
            params![
                "id-a",
                b"GET /a HTTP/1.1\r\n\r\n".to_vec(),
                18_i64,
                b"HTTP/1.1 200 OK\r\n\r\nunique-marker-a".to_vec(),
                33_i64,
            ],
        )
        .unwrap();
        let rowid_a = conn.last_insert_rowid();

        // Row B — exchange row only, NO FTS mirror. This is the "drifted"
        // state: http_fts count < exchanges count.
        conn.execute(
            "INSERT INTO exchanges (id, ts, method, scheme, host, port, path,
                                    request_inline, request_size,
                                    response_inline, response_size, tool_source)
             VALUES (?, '2024-01-01T00:00:01Z', 'GET', 'https', 'b.example', 443, '/b',
                     ?, ?, ?, ?, 'proxy')",
            params![
                "id-b",
                b"GET /b HTTP/1.1\r\n\r\n".to_vec(),
                18_i64,
                b"HTTP/1.1 200 OK\r\n\r\nunique-marker-b".to_vec(),
                33_i64,
            ],
        )
        .unwrap();

        // Mirror only row A into FTS but with row B's rowid+1 so the index is
        // populated with nonsense — this simulates the real-world drift that
        // was causing "404" searches to light up unrelated rows.
        conn.execute(
            "INSERT INTO http_fts (rowid, method, host, path, request_text, response_text)
             VALUES (?, 'GET', 'a.example', '/a', '', 'unique-marker-a')",
            params![rowid_a],
        )
        .unwrap();
        drop(conn);

        // Before heal: searching for marker-b returns nothing (correct for
        // the broken state) or the wrong row (fake FTS content).
        let mut f = ExchangeFilter {
            search: Some("unique-marker-b".into()),
            ..Default::default()
        };
        let pre_hits = store.list(&f).unwrap();
        assert!(
            pre_hits.iter().all(|h| h.host != "b.example"),
            "stale FTS should not surface marker-b yet"
        );

        // Run the heal — it should detect the count mismatch and rebuild.
        let rebuilt = store.rebuild_fts_if_stale().unwrap();
        assert!(rebuilt, "heal should run when counts differ");

        // After heal: both rows are searchable from their actual body text.
        f.search = Some("unique-marker-a".into());
        let a_hits = store.list(&f).unwrap();
        assert_eq!(a_hits.len(), 1);
        assert_eq!(a_hits[0].host, "a.example");

        f.search = Some("unique-marker-b".into());
        let b_hits = store.list(&f).unwrap();
        assert_eq!(b_hits.len(), 1);
        assert_eq!(b_hits[0].host, "b.example");

        // A second call is a no-op.
        assert!(!store.rebuild_fts_if_stale().unwrap());
    }

    #[test]
    fn site_map_aggregates_hosts_and_paths() {
        let store = mem_store();
        let conn = store.pool.get().unwrap();
        for (i, (method, host, path, status)) in [
            ("GET", "api.example.com", "/users", 200i64),
            ("GET", "api.example.com", "/users", 200),
            ("POST", "api.example.com", "/users", 201),
            ("GET", "api.example.com", "/orders/7", 404),
            ("GET", "cdn.example.com", "/logo.png", 200),
        ]
        .iter()
        .enumerate()
        {
            conn.execute(
                "INSERT INTO exchanges (id, ts, method, scheme, host, port, path,
                                        status_code, request_size, response_size, tool_source)
                 VALUES (?, ?, ?, 'https', ?, 443, ?, ?, 0, 0, 'proxy')",
                params![
                    format!("id-{i}"),
                    format!("2024-01-01T00:00:0{i}Z"),
                    method,
                    host,
                    path,
                    status,
                ],
            )
            .unwrap();
        }
        drop(conn);

        let nodes = store.site_map().unwrap();
        assert_eq!(nodes.len(), 3, "nodes: {nodes:?}");
        let users = nodes
            .iter()
            .find(|n| n.host == "api.example.com" && n.path == "/users")
            .expect("users node");
        assert_eq!(users.methods, vec!["GET".to_string(), "POST".to_string()]);
        assert_eq!(users.status_codes, vec![200, 201]);
        assert_eq!(users.count, 3);
    }

    #[test]
    fn site_map_folds_query_variants_into_one_path_node() {
        let store = mem_store();
        let conn = store.pool.get().unwrap();
        // Three hits on the same endpoint differing only by query string, plus
        // one on the bare path. All four must collapse to a single `/items`
        // node — otherwise the tree builder gets a flat pile of `/items?…`
        // leaves it can't group (the "site map doesn't render a tree" bug).
        for (i, (method, path, status)) in [
            ("GET", "/items?page=1", 200i64),
            ("GET", "/items?page=2", 200),
            ("POST", "/items?page=2", 201),
            ("GET", "/items", 200),
        ]
        .iter()
        .enumerate()
        {
            conn.execute(
                "INSERT INTO exchanges (id, ts, method, scheme, host, port, path,
                                        status_code, request_size, response_size, tool_source)
                 VALUES (?, ?, ?, 'https', 'api.example.com', 443, ?, ?, 0, 0, 'proxy')",
                params![
                    format!("id-{i}"),
                    format!("2024-01-01T00:00:0{i}Z"),
                    method,
                    path,
                    status,
                ],
            )
            .unwrap();
        }
        drop(conn);

        let nodes = store.site_map().unwrap();
        assert_eq!(nodes.len(), 1, "query variants must collapse: {nodes:?}");
        let n = &nodes[0];
        assert_eq!(n.path, "/items");
        assert_eq!(n.count, 4);
        assert_eq!(n.methods, vec!["GET".to_string(), "POST".to_string()]);
        assert_eq!(n.status_codes, vec![200, 201]);
    }

    #[test]
    fn site_map_picks_latest_timestamp() {
        let store = mem_store();
        let conn = store.pool.get().unwrap();
        conn.execute(
            "INSERT INTO exchanges (id, ts, method, scheme, host, port, path,
                                    status_code, request_size, response_size, tool_source)
             VALUES ('a', '2024-01-01T00:00:00Z', 'GET', 'http', 'h', 80, '/p', 200, 0, 0, 'proxy')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO exchanges (id, ts, method, scheme, host, port, path,
                                    status_code, request_size, response_size, tool_source)
             VALUES ('b', '2024-06-30T12:34:56Z', 'GET', 'http', 'h', 80, '/p', 200, 0, 0, 'proxy')",
            [],
        )
        .unwrap();
        drop(conn);

        let nodes = store.site_map().unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].last_seen, "2024-06-30T12:34:56Z");
        assert_eq!(nodes[0].count, 2);
    }

    #[test]
    fn scope_rules_save_replaces_all() {
        let store = mem_store();
        let first = vec![ScopeRuleRow {
            include: true,
            host_suffix: Some("a".into()),
            host_regex: None,
            path_prefix: None,
            https_only: false,
        }];
        store.save_scope_rules(&first).unwrap();
        let second = vec![ScopeRuleRow {
            include: true,
            host_suffix: Some("b".into()),
            host_regex: None,
            path_prefix: None,
            https_only: false,
        }];
        store.save_scope_rules(&second).unwrap();
        let got = store.load_scope_rules().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].host_suffix.as_deref(), Some("b"));
    }
}
