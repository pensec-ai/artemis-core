//! Persistence for security findings (schema v7). Dedup/consolidation:
//! `upsert` merges on fingerprint — a repeat finding updates `last_seen`,
//! keeps the highest confidence, and appends (capped) evidence instead of
//! creating a duplicate row. Mirrors the `AgentStore` pattern.

use anyhow::Result;
use artemis_findings::{Confidence, Evidence, Finding, FindingStatus, Severity};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::params;

/// Max evidence rows kept per finding (newest wins once over the cap).
const MAX_EVIDENCE: usize = 20;

/// Summary row for lists (no evidence bodies).
#[derive(Debug, Clone, serde::Serialize)]
pub struct FindingRow {
    pub id: String,
    pub rule_id: String,
    pub name: String,
    pub severity: String,
    pub confidence: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub insertion_point: Option<String>,
    pub status: String,
    pub last_seen: String,
    pub source: String,
}

/// Filter for [`FindingStore::list`].
#[derive(Debug, Clone, Default)]
pub struct FindingFilter {
    pub min_severity: Option<Severity>,
    pub host_contains: Option<String>,
    pub status: Option<FindingStatus>,
    pub limit: Option<u32>,
}

#[derive(Clone)]
pub struct FindingStore {
    pool: Pool<SqliteConnectionManager>,
}

impl FindingStore {
    pub fn new(pool: Pool<SqliteConnectionManager>) -> Self {
        FindingStore { pool }
    }

    /// Insert a finding, or consolidate into an existing one with the same
    /// fingerprint. Returns the stored finding's id (new or existing).
    pub fn upsert(&self, f: &Finding) -> Result<String> {
        let conn = self.pool.get()?;
        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT id, confidence FROM findings WHERE fingerprint = ?1",
                params![f.fingerprint],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();

        if let Some((id, cur_conf)) = existing {
            // Keep the strongest confidence seen.
            let best = max_confidence(&cur_conf, f.confidence);
            conn.execute(
                "UPDATE findings SET last_seen = ?2, confidence = ?3 WHERE id = ?1",
                params![id, f.last_seen, best.as_str()],
            )?;
            for e in &f.evidence {
                insert_evidence(&conn, &id, e)?;
            }
            trim_evidence(&conn, &id)?;
            return Ok(id);
        }

        conn.execute(
            "INSERT INTO findings
             (id, rule_id, name, severity, confidence, scheme, host, port, path,
              insertion_point, detail, fingerprint, status, first_seen, last_seen, source)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            params![
                f.id,
                f.rule_id,
                f.name,
                f.severity.as_str(),
                f.confidence.as_str(),
                f.scheme,
                f.host,
                f.port,
                f.path,
                f.insertion_point,
                f.detail,
                f.fingerprint,
                f.status.as_str(),
                f.first_seen,
                f.last_seen,
                f.source,
            ],
        )?;
        for e in &f.evidence {
            insert_evidence(&conn, &f.id, e)?;
        }
        trim_evidence(&conn, &f.id)?;
        Ok(f.id.clone())
    }

    pub fn list(&self, filter: &FindingFilter) -> Result<Vec<FindingRow>> {
        use rusqlite::types::ToSql;

        let conn = self.pool.get()?;
        // Build a dynamic WHERE with positional params bound in lockstep, so
        // only the clauses we actually add get a parameter (named params would
        // error on the ones left unused). Severity is ordered by an explicit
        // rank so min_severity works on the TEXT column.
        let mut sql = String::from(
            "SELECT id, rule_id, name, severity, confidence, host, port, path,
                    insertion_point, status, last_seen, source,
                    CASE severity WHEN 'info' THEN 0 WHEN 'low' THEN 1 WHEN 'medium' THEN 2
                                  WHEN 'high' THEN 3 WHEN 'critical' THEN 4 ELSE 0 END AS sev_rank
             FROM findings WHERE 1=1",
        );
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();

        if let Some(sev) = filter.min_severity {
            sql.push_str(" AND sev_rank >= ?");
            args.push(Box::new(severity_rank(sev)));
        }
        if let Some(host) = &filter.host_contains {
            // Escape LIKE metacharacters so the substring matches literally.
            sql.push_str(" AND host LIKE ? ESCAPE '\\'");
            args.push(Box::new(format!("%{}%", escape_like(host))));
        }
        if let Some(status) = filter.status {
            sql.push_str(" AND status = ?");
            args.push(Box::new(status.as_str().to_string()));
        }
        sql.push_str(" ORDER BY sev_rank DESC, last_seen DESC LIMIT ?");
        args.push(Box::new(filter.limit.unwrap_or(500) as i64));

        let param_refs: Vec<&dyn ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(param_refs.as_slice(), |r| {
            Ok(FindingRow {
                id: r.get(0)?,
                rule_id: r.get(1)?,
                name: r.get(2)?,
                severity: r.get(3)?,
                confidence: r.get(4)?,
                host: r.get(5)?,
                port: r.get::<_, i64>(6)? as u16,
                path: r.get(7)?,
                insertion_point: r.get(8)?,
                status: r.get(9)?,
                last_seen: r.get(10)?,
                source: r.get(11)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Full finding (with evidence) by id.
    pub fn get(&self, id: &str) -> Result<Option<Finding>> {
        let conn = self.pool.get()?;
        let base: Option<Finding> = conn
            .query_row(
                "SELECT id, rule_id, name, severity, confidence, scheme, host, port, path,
                        insertion_point, detail, fingerprint, status, first_seen, last_seen, source
                 FROM findings WHERE id = ?1",
                params![id],
                |r| {
                    Ok(Finding {
                        id: r.get(0)?,
                        rule_id: r.get(1)?,
                        name: r.get(2)?,
                        severity: Severity::parse(&r.get::<_, String>(3)?)
                            .unwrap_or(Severity::Info),
                        confidence: Confidence::parse(&r.get::<_, String>(4)?)
                            .unwrap_or(Confidence::Tentative),
                        scheme: r.get(5)?,
                        host: r.get(6)?,
                        port: r.get::<_, i64>(7)? as u16,
                        path: r.get(8)?,
                        insertion_point: r.get(9)?,
                        detail: r.get(10)?,
                        fingerprint: r.get(11)?,
                        status: FindingStatus::parse(&r.get::<_, String>(12)?)
                            .unwrap_or(FindingStatus::Open),
                        first_seen: r.get(13)?,
                        last_seen: r.get(14)?,
                        source: r.get(15)?,
                        evidence: Vec::new(),
                    })
                },
            )
            .ok();

        let Some(mut f) = base else { return Ok(None) };
        let mut stmt = conn.prepare(
            "SELECT exchange_id, request_b64, response_b64, highlights, note
             FROM finding_evidence WHERE finding_id = ?1 ORDER BY created_at ASC",
        )?;
        let evs = stmt.query_map(params![id], |r| {
            let highlights: Option<String> = r.get(3)?;
            Ok(Evidence {
                exchange_id: r.get(0)?,
                request_b64: r.get(1)?,
                response_b64: r.get(2)?,
                highlights: highlights
                    .and_then(|h| serde_json::from_str(&h).ok())
                    .unwrap_or_default(),
                note: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            })
        })?;
        f.evidence = evs.collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(Some(f))
    }

    pub fn set_status(&self, id: &str, status: FindingStatus) -> Result<bool> {
        let conn = self.pool.get()?;
        let n = conn.execute(
            "UPDATE findings SET status = ?2 WHERE id = ?1",
            params![id, status.as_str()],
        )?;
        Ok(n > 0)
    }

    /// Count of findings per severity (for dashboards/summaries).
    pub fn count_by_severity(&self) -> Result<Vec<(String, u64)>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare("SELECT severity, COUNT(*) FROM findings GROUP BY severity")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
}

/// Escape SQL `LIKE` metacharacters (`\`, `%`, `_`) so a user-supplied
/// substring matches literally. Pair with `ESCAPE '\\'` in the query.
fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

fn insert_evidence(conn: &rusqlite::Connection, finding_id: &str, e: &Evidence) -> Result<()> {
    conn.execute(
        "INSERT INTO finding_evidence
         (id, finding_id, exchange_id, request_b64, response_b64, highlights, note, created_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            uuid::Uuid::now_v7().to_string(),
            finding_id,
            e.exchange_id,
            e.request_b64,
            e.response_b64,
            serde_json::to_string(&e.highlights).unwrap_or_else(|_| "[]".into()),
            e.note,
            now(),
        ],
    )?;
    Ok(())
}

/// Keep only the newest `MAX_EVIDENCE` rows for a finding.
fn trim_evidence(conn: &rusqlite::Connection, finding_id: &str) -> Result<()> {
    conn.execute(
        "DELETE FROM finding_evidence WHERE finding_id = ?1 AND id NOT IN (
            SELECT id FROM finding_evidence WHERE finding_id = ?1
            ORDER BY created_at DESC LIMIT ?2
         )",
        params![finding_id, MAX_EVIDENCE as i64],
    )?;
    Ok(())
}

fn severity_rank(s: Severity) -> i64 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

fn max_confidence(cur: &str, incoming: Confidence) -> Confidence {
    let rank = |c: Confidence| match c {
        Confidence::Tentative => 0,
        Confidence::Firm => 1,
        Confidence::Certain => 2,
    };
    let cur = Confidence::parse(cur).unwrap_or(Confidence::Tentative);
    if rank(incoming) > rank(cur) {
        incoming
    } else {
        cur
    }
}

fn now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::migrate;
    use artemis_findings::{Confidence, NewFinding, Severity};

    fn mem_store() -> FindingStore {
        let manager = SqliteConnectionManager::file(":memory:");
        let pool = Pool::builder().max_size(1).build(manager).unwrap();
        {
            let conn = pool.get().unwrap();
            migrate(&conn).unwrap();
        }
        FindingStore::new(pool)
    }

    fn seed(store: &FindingStore, host: &str) {
        let f = Finding::new(
            NewFinding {
                rule_id: "r1".into(),
                name: "n".into(),
                severity: Severity::High,
                confidence: Confidence::Firm,
                scheme: "https".into(),
                host: host.into(),
                port: 443,
                path: "/".into(),
                insertion_point: None,
                detail: "d".into(),
                evidence: Vec::new(),
                source: "test".into(),
            },
            "1.000".into(),
        );
        store.upsert(&f).unwrap();
    }

    #[test]
    fn host_filter_escapes_like_wildcards() {
        let store = mem_store();
        seed(&store, "a_b.example.com");
        seed(&store, "axb.example.com");

        // Underscore must match literally — only the "a_b..." host.
        let got = store
            .list(&FindingFilter {
                host_contains: Some("a_b".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(got.len(), 1, "underscore must be literal: {got:?}");
        assert_eq!(got[0].host, "a_b.example.com");

        // Percent is literal too — matches nothing here.
        let got = store
            .list(&FindingFilter {
                host_contains: Some("a%b".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(got.len(), 0);
    }
}
