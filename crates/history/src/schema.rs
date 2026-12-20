//! SQLite schema + migration ledger.
//!
//! `http_fts` is a contentless FTS5 trigram virtual table whose rowids we
//! manage ourselves so they match the exchange rowid (cheap JOIN). Migrations
//! are appended to `MIGRATIONS` and applied in order; existing installs replay
//! the missing versions at startup, so adding one never wipes user data.

use rusqlite::Connection;

/// Pragmas: WAL + NORMAL sync, mmap, larger temp_store, busy_timeout.
pub fn apply_pragmas(conn: &Connection) -> rusqlite::Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "wal_autocheckpoint", 1000)?;
    conn.pragma_update(None, "mmap_size", 268_435_456_i64)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    Ok(())
}

pub const MIGRATIONS: &[&str] = &[
    // 0001_init.sql
    r#"
    CREATE TABLE IF NOT EXISTS bodies (
        hash         TEXT PRIMARY KEY,
        size         INTEGER NOT NULL,
        compressed   INTEGER NOT NULL DEFAULT 0,
        created_at   TEXT NOT NULL,
        refcount     INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS exchanges (
        id              TEXT PRIMARY KEY,
        ts              TEXT NOT NULL,
        method          TEXT NOT NULL,
        scheme          TEXT NOT NULL,
        host            TEXT NOT NULL,
        port            INTEGER NOT NULL,
        path            TEXT NOT NULL,
        request_blob    TEXT,    -- hash into bodies, OR NULL if inline
        request_inline  BLOB,
        request_size    INTEGER NOT NULL DEFAULT 0,
        status_code     INTEGER,
        response_blob   TEXT,
        response_inline BLOB,
        response_size   INTEGER NOT NULL DEFAULT 0,
        latency_ms      INTEGER,
        tool_source     TEXT NOT NULL DEFAULT 'proxy',
        tags            TEXT,    -- comma-joined; superseded later by tags table
        notes           TEXT,
        FOREIGN KEY (request_blob)  REFERENCES bodies(hash),
        FOREIGN KEY (response_blob) REFERENCES bodies(hash)
    );

    CREATE INDEX IF NOT EXISTS idx_exchanges_ts        ON exchanges(ts);
    CREATE INDEX IF NOT EXISTS idx_exchanges_host_ts   ON exchanges(host, ts);
    CREATE INDEX IF NOT EXISTS idx_exchanges_status_ts ON exchanges(status_code, ts);
    CREATE INDEX IF NOT EXISTS idx_exchanges_tool      ON exchanges(tool_source);

    CREATE VIRTUAL TABLE IF NOT EXISTS http_fts USING fts5(
        method, host, path, response_text,
        content='', tokenize='trigram'
    );

    CREATE TABLE IF NOT EXISTS scope_rules (
        id          INTEGER PRIMARY KEY,
        include     INTEGER NOT NULL,
        host_suffix TEXT,
        host_regex  TEXT,
        path_prefix TEXT,
        https_only  INTEGER NOT NULL DEFAULT 0,
        created_by  TEXT NOT NULL DEFAULT 'user',
        confirmed_at TEXT
    );

    CREATE TABLE IF NOT EXISTS schema_version (
        version INTEGER PRIMARY KEY
    );
    "#,
    // 0002 — backfill the FTS index for rows that existed before search was
    // wired in. Response text is left empty (requires body lookups we don't
    // want to block migration on); URL / method searches work, body search
    // only matches rows captured after the upgrade. Safe to re-run: INSERT
    // OR IGNORE on the rowid primary key.
    r#"
    INSERT INTO http_fts (rowid, method, host, path, response_text)
        SELECT rowid, method, host, path, ''
        FROM exchanges
        WHERE rowid NOT IN (SELECT rowid FROM http_fts);
    "#,
    // 0003 — add request_text to FTS so searches also match request bodies
    // (auth tokens, JSON parameters, etc.) Recreating the table is the
    // simplest way to change FTS5 columns; this wipes previously-indexed
    // body text but immediately re-seeds the URL / method columns so the
    // first search after upgrade still returns host-level results. New
    // traffic gets full request + response indexing.
    r#"
    DROP TABLE IF EXISTS http_fts;
    CREATE VIRTUAL TABLE http_fts USING fts5(
        method, host, path, request_text, response_text,
        content='', tokenize='trigram'
    );
    INSERT INTO http_fts (rowid, method, host, path, request_text, response_text)
        SELECT rowid, method, host, path, '', ''
        FROM exchanges;
    "#,
    // 0004 — rule storage for the interceptor's auto-forward / auto-
    // intercept logic. `position` preserves user-controlled ordering; the
    // single-row `intercept_config` table holds the fallback action when
    // no rule matches (CHECK (id = 1) keeps it single-row by construction).
    r#"
    CREATE TABLE IF NOT EXISTS intercept_rules (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        position      INTEGER NOT NULL,
        action        TEXT NOT NULL,
        method        TEXT,
        host_contains TEXT,
        path_contains TEXT
    );

    CREATE TABLE IF NOT EXISTS intercept_config (
        id             INTEGER PRIMARY KEY CHECK (id = 1),
        default_action TEXT NOT NULL DEFAULT 'intercept'
    );

    INSERT OR IGNORE INTO intercept_config (id, default_action) VALUES (1, 'intercept');
    "#,
    // 0005 — cross-cutting additions: protocol/alpn columns on
    // exchanges, response-direction + status-range columns on
    // intercept_rules, the rewrite_rules table for match-and-replace, and
    // ws_frames for WebSocket capture.
    r#"
    ALTER TABLE exchanges ADD COLUMN protocol TEXT NOT NULL DEFAULT 'http/1.1';
    ALTER TABLE exchanges ADD COLUMN alpn TEXT;

    ALTER TABLE intercept_rules ADD COLUMN direction TEXT NOT NULL DEFAULT 'request';
    ALTER TABLE intercept_rules ADD COLUMN status_min INTEGER;
    ALTER TABLE intercept_rules ADD COLUMN status_max INTEGER;

    CREATE TABLE IF NOT EXISTS rewrite_rules (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        position     INTEGER NOT NULL,
        enabled      INTEGER NOT NULL DEFAULT 1,
        direction    TEXT NOT NULL,
        target       TEXT NOT NULL,
        target_arg   TEXT,
        match_type   TEXT NOT NULL,
        match_text   TEXT NOT NULL,
        replace_text TEXT NOT NULL,
        method       TEXT,
        host_glob    TEXT,
        path_glob    TEXT,
        status_min   INTEGER,
        status_max   INTEGER
    );

    CREATE TABLE IF NOT EXISTS ws_frames (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        exchange_id    TEXT NOT NULL,
        seq            INTEGER NOT NULL,
        ts             INTEGER NOT NULL,
        direction      TEXT NOT NULL,
        opcode         INTEGER NOT NULL,
        fin            INTEGER NOT NULL,
        payload_blob   TEXT,
        payload_inline BLOB,
        UNIQUE(exchange_id, seq)
    );
    CREATE INDEX IF NOT EXISTS ws_frames_by_exchange ON ws_frames(exchange_id, seq);
    "#,
    // v6 — agent tables (Copilot mode).
    r#"
    CREATE TABLE IF NOT EXISTS agent_sessions (
        id            TEXT PRIMARY KEY,
        created_at    TEXT NOT NULL,
        model         TEXT NOT NULL,
        provider      TEXT NOT NULL,
        system_prompt TEXT NOT NULL,
        tip_hash      TEXT NOT NULL,
        title         TEXT,
        tokens_in     INTEGER NOT NULL DEFAULT 0,
        tokens_out    INTEGER NOT NULL DEFAULT 0,
        cost_usd      REAL NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS agent_messages (
        id         TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        seq        INTEGER NOT NULL,
        role       TEXT NOT NULL,
        content    TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(session_id, seq)
    );
    CREATE INDEX IF NOT EXISTS agent_messages_by_session ON agent_messages(session_id, seq);
    CREATE TABLE IF NOT EXISTS agent_actions (
        id          TEXT PRIMARY KEY,
        session_id  TEXT NOT NULL,
        seq         INTEGER NOT NULL,
        tool        TEXT NOT NULL,
        args_digest TEXT NOT NULL,
        outcome     TEXT NOT NULL,
        prev_hash   TEXT NOT NULL,
        this_hash   TEXT NOT NULL,
        created_at  TEXT NOT NULL,
        UNIQUE(session_id, seq)
    );
    CREATE INDEX IF NOT EXISTS agent_actions_by_session ON agent_actions(session_id, seq);
    CREATE TABLE IF NOT EXISTS agent_memory (
        id         TEXT PRIMARY KEY,
        session_id TEXT,
        key        TEXT,
        note       TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS agent_memory_by_session ON agent_memory(session_id);
    "#,
    // v7 — findings model.
    r#"
    CREATE TABLE IF NOT EXISTS findings (
        id              TEXT PRIMARY KEY,
        rule_id         TEXT NOT NULL,
        name            TEXT NOT NULL,
        severity        TEXT NOT NULL,
        confidence      TEXT NOT NULL,
        scheme          TEXT NOT NULL,
        host            TEXT NOT NULL,
        port            INTEGER NOT NULL,
        path            TEXT NOT NULL,
        insertion_point TEXT,
        detail          TEXT NOT NULL,
        fingerprint     TEXT NOT NULL UNIQUE,
        status          TEXT NOT NULL,
        first_seen      TEXT NOT NULL,
        last_seen       TEXT NOT NULL,
        source          TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS findings_by_sev ON findings(severity);
    CREATE INDEX IF NOT EXISTS findings_by_host ON findings(host);
    CREATE TABLE IF NOT EXISTS finding_evidence (
        id           TEXT PRIMARY KEY,
        finding_id   TEXT NOT NULL,
        exchange_id  TEXT,
        request_b64  TEXT,
        response_b64 TEXT,
        highlights   TEXT,
        note         TEXT,
        created_at   TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS evidence_by_finding ON finding_evidence(finding_id);
    "#,
    // v8 — crawler + content discovery.
    r#"
    CREATE TABLE IF NOT EXISTS crawls (
        id            TEXT PRIMARY KEY,
        started_at    TEXT NOT NULL,
        finished_at   TEXT,
        mode          TEXT NOT NULL,          -- http | browser
        status        TEXT NOT NULL,          -- running | done | aborted
        seeds         TEXT NOT NULL,          -- JSON array of seed URLs
        budget_json   TEXT NOT NULL,
        requests_sent INTEGER NOT NULL DEFAULT 0,
        pages_seen    INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS crawl_nodes (
        id          TEXT PRIMARY KEY,
        crawl_id    TEXT NOT NULL,
        url         TEXT NOT NULL,
        method      TEXT NOT NULL,
        via         TEXT NOT NULL,            -- link | form | asset | xhr | wordlist
        depth       INTEGER NOT NULL,
        params      TEXT,                     -- JSON array of param names
        exchange_id TEXT,
        created_at  TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS crawl_nodes_by_crawl ON crawl_nodes(crawl_id);
    "#,
    // v9 — OAST / Collaborator. v8 is the crawler; collaborator takes v9.
    r#"
    CREATE TABLE IF NOT EXISTS collab_payloads (
        cid             TEXT PRIMARY KEY,
        host            TEXT NOT NULL,
        http_url        TEXT NOT NULL,
        smtp_addr       TEXT NOT NULL,
        rule_id         TEXT,
        host_target     TEXT,
        port            INTEGER,
        path            TEXT,
        insertion_point TEXT,
        issued_at       TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS collab_interactions (
        id          TEXT PRIMARY KEY,
        cid         TEXT NOT NULL,
        kind        TEXT NOT NULL,            -- dns | http | https | smtp
        remote_addr TEXT NOT NULL,
        received_at TEXT NOT NULL,
        query       TEXT,
        raw_blob    TEXT,
        finding_id  TEXT
    );
    CREATE INDEX IF NOT EXISTS collab_ix_cid ON collab_interactions(cid);
    "#,
    // v10 — manual tools: Organizer shelf.
    r#"
    CREATE TABLE IF NOT EXISTS organizer_items (
        id          TEXT PRIMARY KEY,
        created_at  TEXT NOT NULL,
        kind        TEXT NOT NULL,          -- 'exchange' | 'finding'
        ref_id      TEXT NOT NULL,
        title       TEXT NOT NULL,
        note        TEXT,
        label       TEXT,
        status      TEXT NOT NULL DEFAULT 'todo'
    );
    CREATE INDEX IF NOT EXISTS organizer_by_created ON organizer_items(created_at DESC);
    "#,
    // v11 reserved for the plugin host (loaded from a directory; no tables).
    // Keep an index position so the version allocation stays aligned.
    r#"
    -- v11: plugin host is directory-loaded; no schema. (Reserved slot.)
    CREATE TABLE IF NOT EXISTS plugin_host_reserved (id INTEGER PRIMARY KEY);
    "#,
    // v12 — sessions / macros / cookie jars.
    r#"
    CREATE TABLE IF NOT EXISTS macros (
        id         TEXT PRIMARY KEY,
        name       TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS macro_steps (
        id           TEXT PRIMARY KEY,
        macro_id     TEXT NOT NULL,
        seq          INTEGER NOT NULL,
        scheme       TEXT NOT NULL,
        host         TEXT NOT NULL,
        port         INTEGER NOT NULL,
        request_blob TEXT NOT NULL,       -- CAS hash of raw request bytes
        extract      TEXT,                -- JSON [{from,name,into}]
        inject       TEXT,                -- JSON [{var,location}]
        UNIQUE(macro_id, seq)
    );
    CREATE TABLE IF NOT EXISTS cookie_jars (
        id         TEXT PRIMARY KEY,
        rule_id    TEXT,
        cookies    TEXT NOT NULL DEFAULT '[]',
        updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS session_rules (
        id              TEXT PRIMARY KEY,
        name            TEXT NOT NULL,
        enabled         INTEGER NOT NULL DEFAULT 1,
        position        INTEGER NOT NULL,
        host_suffix     TEXT,
        path_prefix     TEXT,
        tools           TEXT NOT NULL,     -- JSON ["scanner","intruder",...]
        macro_id        TEXT,
        logout_detector TEXT               -- JSON {status,redirect_to,body_regex}
    );
    "#,
    // v13 — scheduling + rate-limit policies.
    r#"
    CREATE TABLE IF NOT EXISTS schedules (
        id         TEXT PRIMARY KEY,
        name       TEXT NOT NULL,
        enabled    INTEGER NOT NULL DEFAULT 1,
        cron       TEXT NOT NULL,          -- 5-field cron (UTC)
        action     TEXT NOT NULL,          -- JSON {kind,target,profile,session_rule}
        last_run   TEXT,
        next_run   TEXT,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS ratelimit_policies (
        host        TEXT PRIMARY KEY,      -- "" = global default
        rate_per_sec REAL,
        concurrency  INTEGER,
        breaker_threshold INTEGER
    );
    "#,
    // v14 — Phase B multi-provider agent backend. Persists NON-SECRET
    // provider CONFIG only; the API key is held in memory by the IPC-layer
    // AgentManager and is NEVER written here (see SECURITY.md: "key is
    // memory-only, never persisted"). The three agent_sessions columns are
    // additive and nullable so every pre-existing session row migrates to
    // NULL (provider inferred from the legacy `provider` column at runtime).
    r#"
    CREATE TABLE IF NOT EXISTS llm_providers (
        id            TEXT PRIMARY KEY,
        kind          TEXT NOT NULL,
        name          TEXT NOT NULL,
        base_url      TEXT,
        default_model TEXT NOT NULL,
        flags         TEXT NOT NULL DEFAULT '{}',   -- JSON CompatFlags; NO key field
        created_at    TEXT NOT NULL
    );
    ALTER TABLE agent_sessions ADD COLUMN provider_id TEXT;
    ALTER TABLE agent_sessions ADD COLUMN label TEXT;
    ALTER TABLE agent_sessions ADD COLUMN system_prompt_override TEXT;
    "#,
    // v15 — Phase C agent working memory. The v6 `agent_memory` table already
    // exists, holding freeform pinboard notes in its `key` / `note` columns
    // (see `AgentStore::remember` / `recall`). Phase C adds a TYPED
    // working-memory surface (`notes.remember` / `notes.recall`): each row is
    // classified by `kind` (fact|hypothesis|plan|note) and carries its text in
    // `content`. The two new columns are additive + nullable, so every
    // pre-existing v6 note row migrates untouched (NULL kind/content) and the
    // legacy remember/recall API keeps working. The new `memory_*` methods only
    // read rows where `kind IS NOT NULL`, keeping the two note kinds disjoint.
    // (`delete_session` already cascades `agent_memory`, so Phase C rows are
    // cleaned up with their session automatically.)
    r#"
    ALTER TABLE agent_memory ADD COLUMN kind TEXT;
    ALTER TABLE agent_memory ADD COLUMN content TEXT;
    CREATE INDEX IF NOT EXISTS agent_memory_by_session_kind
        ON agent_memory(session_id, kind);
    "#,
    // v16 — Phase F governance: the engagement authorization envelope. Every
    // agent session MAY be bound to an `engagements` row (the legal auth
    // document + its blake3 hash + an airgap flag). The binding is ADDITIVE:
    // the new `agent_sessions.engagement_id` column is nullable, so every
    // pre-existing session migrates to NULL and is treated as the seeded
    // `ad-hoc` default (resolved at runtime by
    // `AgentStore::current_or_default_engagement`). A durable default row is
    // seeded in the same batch with `INSERT OR IGNORE`, so re-running (or
    // installing fresh) never duplicates or clobbers it. `created_at` uses a
    // fixed sentinel ('0') because migrations are static SQL with no clock;
    // real engagements created via `create_engagement` carry a live timestamp.
    r#"
    CREATE TABLE IF NOT EXISTS engagements (
        id             TEXT PRIMARY KEY,
        name           TEXT NOT NULL,
        auth_doc_hash  TEXT,
        auth_doc_text  TEXT,
        airgap         INTEGER NOT NULL DEFAULT 0,
        created_at     TEXT NOT NULL,
        confirmed_at   TEXT,
        reconfirmed_at TEXT
    );
    ALTER TABLE agent_sessions ADD COLUMN engagement_id TEXT;
    INSERT OR IGNORE INTO engagements
        (id, name, auth_doc_hash, auth_doc_text, airgap, created_at, confirmed_at, reconfirmed_at)
        VALUES ('ad-hoc', 'Ad-hoc (no authorization document)', NULL, NULL, 0, '0', '0', NULL);
    "#,
    // v17 — operator preference memory. User-authored preference text layered
    // into the agent's system prompt each turn, like a global + per-project
    // CLAUDE.md. `scope` is the primary key: the literal "user" holds the
    // global preferences, and any other value is an engagement id holding that
    // project's preferences. Additive (a brand-new table); nothing pre-dating
    // v17 is touched.
    r#"
    CREATE TABLE IF NOT EXISTS preferences (
        scope      TEXT PRIMARY KEY,
        content    TEXT NOT NULL,
        updated_at TEXT
    );
    "#,
    // v18 — per-session limits, so a chat resumed after a restart keeps its
    // airgap and budget. NULL caps mean unlimited.
    r#"
    ALTER TABLE agent_sessions ADD COLUMN airgap INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE agent_sessions ADD COLUMN max_output INTEGER;
    ALTER TABLE agent_sessions ADD COLUMN max_cost_usd REAL;
    "#,
];

pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    apply_pragmas(conn)?;
    let current: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    for (i, sql) in MIGRATIONS.iter().enumerate() {
        let v = (i + 1) as i64;
        if v > current {
            // Apply each migration's statements and record its version in a
            // single transaction, so a crash (or a mid-batch failure) can never
            // leave the DB half-migrated with no recorded version.
            //
            // Statements run one at a time, and an `ADD COLUMN` / `CREATE` that
            // is already present is tolerated: a DB whose recorded version has
            // drifted behind its real schema (e.g. the app was built once at an
            // intermediate commit, then upgraded) must not crash on a column it
            // already has — `ALTER TABLE ... ADD COLUMN` has no `IF NOT EXISTS`.
            // On a fresh DB nothing is skipped, so the outcome is identical.
            let tx = conn.unchecked_transaction()?;
            for stmt in split_statements(sql) {
                match tx.execute_batch(&stmt) {
                    Ok(()) => {}
                    Err(e) if is_already_applied(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            tx.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![v],
            )?;
            tx.commit()?;
        }
    }
    Ok(())
}

/// Split a migration's SQL into individual statements, so each can be run on
/// its own and a single already-applied `ADD COLUMN`/`CREATE` can be skipped
/// without aborting the rest of the migration.
///
/// A plain `sql.split(';')` is wrong: the migrations carry `--` comments that
/// themselves contain `;` (e.g. "comma-joined; superseded later"), and a split
/// there cuts a `CREATE TABLE` mid-comment into an unclosed, "incomplete input"
/// fragment. So the terminator is recognised only outside single-quoted string
/// literals, `--` line comments, and `/* */` block comments. Comments are kept
/// attached to their statement (harmless to SQLite).
fn split_statements(sql: &str) -> Vec<String> {
    #[derive(PartialEq)]
    enum S {
        Normal,
        Str,
        Line,
        Block,
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut state = S::Normal;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        match state {
            S::Normal => match c {
                '\'' => {
                    cur.push(c);
                    state = S::Str;
                }
                '-' if chars.peek() == Some(&'-') => {
                    cur.push(c);
                    cur.push(chars.next().unwrap());
                    state = S::Line;
                }
                '/' if chars.peek() == Some(&'*') => {
                    cur.push(c);
                    cur.push(chars.next().unwrap());
                    state = S::Block;
                }
                ';' => {
                    let t = cur.trim();
                    if !t.is_empty() {
                        out.push(format!("{t};"));
                    }
                    cur.clear();
                }
                _ => cur.push(c),
            },
            S::Str => {
                cur.push(c);
                if c == '\'' {
                    // '' is an escaped quote and stays inside the literal.
                    if chars.peek() == Some(&'\'') {
                        cur.push(chars.next().unwrap());
                    } else {
                        state = S::Normal;
                    }
                }
            }
            S::Line => {
                cur.push(c);
                if c == '\n' {
                    state = S::Normal;
                }
            }
            S::Block => {
                cur.push(c);
                if c == '*' && chars.peek() == Some(&'/') {
                    cur.push(chars.next().unwrap());
                    state = S::Normal;
                }
            }
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(format!("{t};"));
    }
    out
}

/// True for errors that mean "this DDL is already applied" — a column that
/// already exists, or a table/index/trigger that already exists. Safe to skip:
/// the migration's net effect is still achieved and the version is recorded.
fn is_already_applied(e: &rusqlite::Error) -> bool {
    let m = e.to_string().to_ascii_lowercase();
    m.contains("duplicate column name") || m.contains("already exists")
}

/// True for a migration error that means the on-disk schema is structurally
/// incompatible with this build's migration set — a legacy DB created before a
/// migration's definition changed, so a column or table that a later migration
/// references is simply absent (e.g. an old `agent_memory` with no `session_id`
/// that a later `CREATE INDEX ... (session_id, ...)` then needs). Such a file
/// cannot be migrated forward safely, so the caller should move it aside and
/// start fresh instead of crashing on startup.
///
/// Deliberately narrow: transient failures (locked, busy, disk I/O, out of
/// space) carry different messages and must NOT match, so a healthy database is
/// never discarded over a temporary error. During a normal forward migration on
/// a healthy DB these conditions cannot occur — every referenced column/table
/// was created by an earlier statement in the same sequence.
pub fn is_incompatible_schema(e: &rusqlite::Error) -> bool {
    let m = e.to_string().to_ascii_lowercase();
    m.contains("no such column") || m.contains("no such table") || m.contains("has no column named")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_migrate_records_all_versions() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        let v: i64 = conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v as usize, MIGRATIONS.len());
    }

    #[test]
    fn migrate_tolerates_schema_ahead_of_recorded_version() {
        // Reproduces the startup crash "duplicate column name:
        // system_prompt_override": a DB whose columns already exist but whose
        // recorded version drifted behind (app built once at an intermediate
        // commit, then upgraded). Re-running the agent-era migrations over the
        // existing schema must not crash, and must restore the version.
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        conn.execute("DELETE FROM schema_version WHERE version > 13", [])
            .unwrap();
        migrate(&conn).expect("re-migrate over an existing schema must not crash");
        let v: i64 = conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            v as usize,
            MIGRATIONS.len(),
            "version restored to full count"
        );
    }

    #[test]
    fn already_applied_detects_duplicate_column_and_table() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (a INTEGER);").unwrap();
        let dup = conn
            .execute_batch("ALTER TABLE t ADD COLUMN a INTEGER;")
            .unwrap_err();
        assert!(
            is_already_applied(&dup),
            "duplicate column should be tolerated"
        );
        let exists = conn
            .execute_batch("CREATE TABLE t (b INTEGER);")
            .unwrap_err();
        assert!(
            is_already_applied(&exists),
            "existing table should be tolerated"
        );
    }
}
