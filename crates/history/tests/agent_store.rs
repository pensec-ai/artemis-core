//! Persistence + hash-chain tests for AgentStore.

use artemis_history::schema::{self, MIGRATIONS};
use artemis_history::{AgentStore, IngestActor};
use r2d2_sqlite::SqliteConnectionManager;
use std::path::PathBuf;
use tempfile::TempDir;

struct Fixture {
    store: AgentStore,
    db: PathBuf,
    _dir: TempDir,
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("project.sqlite");
    // Open through IngestActor so the schema migration runs.
    let (_actor, _ingest, _pool) = IngestActor::open(db.clone(), dir.path().join("blobs")).unwrap();
    let mgr = SqliteConnectionManager::file(&db);
    let pool = r2d2::Pool::builder().max_size(4).build(mgr).unwrap();
    Fixture {
        store: AgentStore::new(pool),
        db,
        _dir: dir,
    }
}

#[test]
fn session_and_messages_round_trip() {
    let f = fixture();
    let s = &f.store;
    let sid = uuid::Uuid::now_v7().to_string();
    s.create_session(&sid, "claude-opus-4-8", "anthropic", "sys prompt")
        .unwrap();

    s.append_message(&sid, "user", r#"[{"kind":"text"}]"#)
        .unwrap();
    s.append_message(&sid, "assistant", r#"[{"kind":"text"}]"#)
        .unwrap();

    let msgs = s.load_messages(&sid).unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!((msgs[0].seq, msgs[0].role.as_str()), (0, "user"));
    assert_eq!((msgs[1].seq, msgs[1].role.as_str()), (1, "assistant"));

    let sessions = s.list_sessions(10).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, sid);
    assert_eq!(sessions[0].model, "claude-opus-4-8");
}

#[test]
fn usage_and_title_accumulate() {
    let f = fixture();
    let s = &f.store;
    let sid = uuid::Uuid::now_v7().to_string();
    s.create_session(&sid, "m", "anthropic", "sys").unwrap();
    s.add_usage(&sid, 100, 20, 0.01).unwrap();
    s.add_usage(&sid, 50, 10, 0.005).unwrap();
    s.set_title(&sid, "first title").unwrap();
    s.set_title(&sid, "ignored — title already set").unwrap();

    let row = s.get_session(&sid).unwrap().unwrap();
    assert_eq!(row.tokens_in, 150);
    assert_eq!(row.tokens_out, 30);
    assert!((row.cost_usd - 0.015).abs() < 1e-9);
    assert_eq!(row.title.as_deref(), Some("first title"));
}

#[test]
fn action_chain_builds_and_verifies() {
    let f = fixture();
    let s = &f.store;
    let sid = uuid::Uuid::now_v7().to_string();
    s.create_session(&sid, "m", "anthropic", "sys").unwrap();

    let t1 = s
        .append_action(&sid, "decoder.transform", "b3:aaa", "ok")
        .unwrap();
    let t2 = s
        .append_action(&sid, "repeater.send", "b3:bbb", "ok")
        .unwrap();
    let t3 = s
        .append_action(&sid, "intruder.launch", "b3:ccc", "denied")
        .unwrap();
    assert_ne!(t1, t2);
    assert_ne!(t2, t3);

    let row = s.get_session(&sid).unwrap().unwrap();
    assert_eq!(row.tip_hash, t3, "session tip tracks the last action hash");

    assert!(s.verify_chain(&sid).unwrap(), "intact chain verifies");
}

#[test]
fn tampered_chain_fails_verification() {
    let f = fixture();
    let s = &f.store;
    let sid = uuid::Uuid::now_v7().to_string();
    s.create_session(&sid, "m", "anthropic", "sys").unwrap();
    s.append_action(&sid, "decoder.transform", "b3:aaa", "ok")
        .unwrap();
    s.append_action(&sid, "repeater.send", "b3:bbb", "ok")
        .unwrap();
    assert!(s.verify_chain(&sid).unwrap());

    // Tamper with the first row's recorded outcome via a direct connection
    // to the same DB file. The stored this_hash now won't match a recompute.
    let conn = rusqlite::Connection::open(&f.db).unwrap();
    conn.execute(
        "UPDATE agent_actions SET outcome = 'tampered' WHERE seq = 0 AND session_id = ?1",
        rusqlite::params![sid],
    )
    .unwrap();

    assert!(
        !s.verify_chain(&sid).unwrap(),
        "tampered chain must fail verification"
    );
}

#[test]
fn provider_upsert_list_remove_roundtrip() {
    let f = fixture();
    let s = &f.store;

    s.upsert_provider(
        "p-anthropic",
        "anthropic",
        "Anthropic",
        None,
        "claude-opus-4-8",
        "{}",
    )
    .unwrap();
    s.upsert_provider(
        "p-local",
        "openai_compat",
        "Local LM",
        Some("http://localhost:1234/v1"),
        "llama-3",
        r#"{"native_tool_use":false,"streaming":true,"prompt_caching":false}"#,
    )
    .unwrap();

    let rows = s.list_providers().unwrap();
    assert_eq!(rows.len(), 2);
    let local = rows.iter().find(|r| r.id == "p-local").unwrap();
    assert_eq!(local.kind, "openai_compat");
    assert_eq!(local.base_url.as_deref(), Some("http://localhost:1234/v1"));
    assert_eq!(local.default_model, "llama-3");

    // Update-in-place (same id): default_model changes, row count stays 2.
    s.upsert_provider(
        "p-local",
        "openai_compat",
        "Local LM",
        Some("http://localhost:1234/v1"),
        "llama-3.1-70b",
        "{}",
    )
    .unwrap();
    let rows = s.list_providers().unwrap();
    assert_eq!(rows.len(), 2, "upsert on existing id must not duplicate");
    assert_eq!(
        rows.iter()
            .find(|r| r.id == "p-local")
            .unwrap()
            .default_model,
        "llama-3.1-70b"
    );

    s.remove_provider("p-local").unwrap();
    let rows = s.list_providers().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "p-anthropic");
}

#[test]
fn llm_providers_table_has_no_key_column() {
    let f = fixture();
    // The security invariant: the provider table stores no secret. Assert at
    // the schema level that there is no key/secret/token/api_key column.
    let conn = rusqlite::Connection::open(&f.db).unwrap();
    let mut stmt = conn.prepare("PRAGMA table_info(llm_providers)").unwrap();
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!cols.is_empty(), "llm_providers table should exist");
    for c in &cols {
        let lc = c.to_lowercase();
        assert!(
            !lc.contains("key") && !lc.contains("secret") && !lc.contains("token"),
            "llm_providers must not have a secret-bearing column, found: {c}"
        );
    }

    // And after writing a config with a plausible key-ish value nowhere in
    // the API, the stored bytes contain no secret column by construction.
    f.store
        .upsert_provider("x", "openai", "OAI", None, "gpt-4o", "{}")
        .unwrap();
    let flags: String = conn
        .query_row("SELECT flags FROM llm_providers WHERE id='x'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(flags, "{}");
}

#[test]
fn session_provider_label_and_override_persist() {
    let f = fixture();
    let s = &f.store;
    let sid = uuid::Uuid::now_v7().to_string();
    s.create_session(&sid, "claude-opus-4-8", "anthropic", "sys")
        .unwrap();

    // New columns start NULL.
    let row = s.get_session(&sid).unwrap().unwrap();
    assert_eq!(row.provider_id, None);
    assert_eq!(row.label, None);
    assert_eq!(row.system_prompt_override, None);

    s.set_session_provider(&sid, Some("p-anthropic")).unwrap();
    s.set_session_label(&sid, Some("auth fuzz")).unwrap();
    s.set_session_system_prompt(&sid, Some("be terse")).unwrap();
    let row = s.get_session(&sid).unwrap().unwrap();
    assert_eq!(row.provider_id.as_deref(), Some("p-anthropic"));
    assert_eq!(row.label.as_deref(), Some("auth fuzz"));
    assert_eq!(row.system_prompt_override.as_deref(), Some("be terse"));
    assert_eq!(
        s.get_session_system_prompt(&sid).unwrap().as_deref(),
        Some("be terse")
    );

    // Reset the override.
    s.set_session_system_prompt(&sid, None).unwrap();
    assert_eq!(s.get_session_system_prompt(&sid).unwrap(), None);

    // Model swap + provider repoint.
    s.set_session_model(&sid, "gpt-4o", Some("p-openai"))
        .unwrap();
    let row = s.get_session(&sid).unwrap().unwrap();
    assert_eq!(row.model, "gpt-4o");
    assert_eq!(row.provider_id.as_deref(), Some("p-openai"));
}

#[test]
fn session_delete_removes_everything() {
    let f = fixture();
    let s = &f.store;
    let sid = uuid::Uuid::now_v7().to_string();
    s.create_session(&sid, "m", "anthropic", "sys").unwrap();
    s.append_message(&sid, "user", "[]").unwrap();
    s.append_action(&sid, "decoder.transform", "b3:a", "ok")
        .unwrap();
    s.remember(Some(&sid), None, "note").unwrap();

    s.delete_session(&sid).unwrap();
    assert!(s.get_session(&sid).unwrap().is_none());
    assert_eq!(s.load_messages(&sid).unwrap().len(), 0);
    assert_eq!(s.recall(Some(&sid), 10).unwrap().len(), 0);
}

/// Migrate an "old" DB (every migration except the Phase B one) and assert
/// the new table + columns appear and existing rows survive with NULLs.
#[test]
fn phase_b_migration_is_additive_and_preserves_rows() {
    assert!(
        MIGRATIONS.len() >= 14,
        "expected the Phase B migration (v14) to be present"
    );
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("project.sqlite");
    let conn = rusqlite::Connection::open(&db).unwrap();
    schema::apply_pragmas(&conn).unwrap();

    // Apply every migration up to v13, recording versions — this reproduces
    // a pre-Phase-B install (the Phase B migration is v14; Phase C added v15
    // after it, so "len - 1" is no longer the right cutoff).
    let pre = 13;
    for (i, sql) in MIGRATIONS.iter().take(pre).enumerate() {
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute_batch(sql).unwrap();
        tx.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![(i + 1) as i64],
        )
        .unwrap();
        tx.commit().unwrap();
    }

    // The new columns/table must NOT exist yet.
    assert!(
        conn.prepare("SELECT provider_id FROM agent_sessions")
            .is_err(),
        "provider_id should not exist before the Phase B migration"
    );

    // Seed a legacy session row (old column set only).
    let sid = uuid::Uuid::now_v7().to_string();
    conn.execute(
        "INSERT INTO agent_sessions (id, created_at, model, provider, system_prompt, tip_hash)
         VALUES (?1, '1', 'claude-opus-4-8', 'anthropic', 'sys', '0')",
        rusqlite::params![sid],
    )
    .unwrap();

    // Run the real migrator — it applies only the missing v14.
    schema::migrate(&conn).unwrap();

    // New table exists.
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM llm_providers", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0, "llm_providers exists and is empty");

    // New columns exist and the legacy row kept its data with NULL extras.
    let (model, pid, label, ov): (String, Option<String>, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT model, provider_id, label, system_prompt_override
             FROM agent_sessions WHERE id = ?1",
            rusqlite::params![sid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(model, "claude-opus-4-8", "existing row preserved");
    assert_eq!(pid, None);
    assert_eq!(label, None);
    assert_eq!(ov, None);
}

#[test]
fn memory_remember_and_recall() {
    let f = fixture();
    let s = &f.store;
    let sid = uuid::Uuid::now_v7().to_string();
    s.create_session(&sid, "m", "anthropic", "sys").unwrap();

    s.remember(Some(&sid), Some("finding"), "login lacks rate limiting")
        .unwrap();
    s.remember(None, None, "project-wide: target uses JWT")
        .unwrap();

    let notes = s.recall(Some(&sid), 10).unwrap();
    assert_eq!(notes.len(), 2, "session notes + project-wide notes");
    assert!(notes.iter().any(|n| n.note.contains("rate limiting")));
    assert!(notes.iter().any(|n| n.note.contains("JWT")));

    // A different session sees only the project-wide note.
    let other = uuid::Uuid::now_v7().to_string();
    s.create_session(&other, "m", "anthropic", "sys").unwrap();
    let other_notes = s.recall(Some(&other), 10).unwrap();
    assert_eq!(other_notes.len(), 1);
    assert!(other_notes[0].note.contains("JWT"));
}

#[test]
fn working_memory_round_trip_and_query_filter() {
    let f = fixture();
    let s = &f.store;
    let sid = uuid::Uuid::now_v7().to_string();

    let id1 = s
        .memory_add(&sid, "fact", "login endpoint lacks rate limiting")
        .unwrap();
    s.memory_add(&sid, "hypothesis", "the id param may be IDOR-able")
        .unwrap();
    s.memory_add(&sid, "plan", "fuzz the search endpoint next")
        .unwrap();
    assert!(!id1.is_empty());

    // Unfiltered query returns all three, newest-first.
    let all = s.memory_query(&sid, None, 10).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].kind, "plan", "newest-first ordering");

    // Kind filter narrows to one.
    let facts = s.memory_query(&sid, Some("fact"), 10).unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].id, id1);
    assert_eq!(facts[0].content, "login endpoint lacks rate limiting");

    // Substring recall over content.
    let hits = s.memory_recall(&sid, "rate limiting", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].content.contains("rate limiting"));
    assert!(s
        .memory_recall(&sid, "nonexistent-token", 10)
        .unwrap()
        .is_empty());

    // A different session shares none of it.
    let other = uuid::Uuid::now_v7().to_string();
    assert!(s.memory_query(&other, None, 10).unwrap().is_empty());
}

#[test]
fn working_memory_is_disjoint_from_v6_pinboard() {
    let f = fixture();
    let s = &f.store;
    let sid = uuid::Uuid::now_v7().to_string();

    // A legacy pinboard note (key/note) and a Phase C note (kind/content) in
    // the SAME session must not leak into each other's API.
    s.remember(Some(&sid), Some("legacy"), "old pinboard note")
        .unwrap();
    s.memory_add(&sid, "fact", "new working-memory fact")
        .unwrap();

    // memory_query only sees the Phase C row.
    let mem = s.memory_query(&sid, None, 10).unwrap();
    assert_eq!(mem.len(), 1);
    assert_eq!(mem[0].content, "new working-memory fact");

    // recall (v6) still sees its pinboard note.
    let notes = s.recall(Some(&sid), 10).unwrap();
    assert!(notes.iter().any(|n| n.note == "old pinboard note"));
}

/// The v15 migration must be additive: applying it over a pre-v15 DB adds the
/// `kind`/`content` columns while existing `agent_memory` rows survive.
#[test]
fn v15_migration_is_additive() {
    assert!(
        MIGRATIONS.len() >= 15,
        "expected the Phase C migration (v15)"
    );
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("project.sqlite");
    let conn = rusqlite::Connection::open(&db).unwrap();
    schema::apply_pragmas(&conn).unwrap();

    // Apply migrations up to v14 only (a pre-Phase-C install). Pinned to a
    // fixed version so adding later migrations (v16+) doesn't change what this
    // test considers "pre-v15".
    let pre = 14;
    for (i, sql) in MIGRATIONS.iter().take(pre).enumerate() {
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute_batch(sql).unwrap();
        tx.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![(i + 1) as i64],
        )
        .unwrap();
        tx.commit().unwrap();
    }

    // The new columns must NOT exist yet.
    assert!(
        conn.prepare("SELECT kind FROM agent_memory").is_err(),
        "kind should not exist before v15"
    );
    // Seed a legacy pinboard row (old column set only).
    conn.execute(
        "INSERT INTO agent_memory (id, session_id, key, note, created_at)
         VALUES ('m1', 's1', 'k', 'legacy note', '1')",
        [],
    )
    .unwrap();

    // Run the real migrator — applies only the missing v15.
    schema::migrate(&conn).unwrap();

    // New columns exist and the legacy row kept its data with NULL extras.
    let (note, kind, content): (String, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT note, kind, content FROM agent_memory WHERE id = 'm1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(note, "legacy note", "existing row preserved");
    assert_eq!(kind, None);
    assert_eq!(content, None);
}

/// The v16 (Phase F engagements) migration must be additive: applying it over
/// a pre-v16 DB adds the `engagements` table + `agent_sessions.engagement_id`
/// while existing session rows survive with a NULL engagement, and it seeds
/// the durable `ad-hoc` default.
#[test]
fn v16_migration_is_additive() {
    assert!(
        MIGRATIONS.len() >= 16,
        "expected the Phase F migration (v16)"
    );
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("project.sqlite");
    let conn = rusqlite::Connection::open(&db).unwrap();
    schema::apply_pragmas(&conn).unwrap();

    // Apply migrations up to v15 only — a pre-Phase-F install.
    let pre = 15;
    for (i, sql) in MIGRATIONS.iter().take(pre).enumerate() {
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute_batch(sql).unwrap();
        tx.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![(i + 1) as i64],
        )
        .unwrap();
        tx.commit().unwrap();
    }

    // Neither the table nor the column exists yet.
    assert!(
        conn.prepare("SELECT id FROM engagements").is_err(),
        "engagements should not exist before v16"
    );
    assert!(
        conn.prepare("SELECT engagement_id FROM agent_sessions")
            .is_err(),
        "engagement_id should not exist before v16"
    );
    // Seed a legacy session row (pre-v16 column set, no engagement_id).
    conn.execute(
        "INSERT INTO agent_sessions (id, created_at, model, provider, system_prompt, tip_hash)
         VALUES ('s-legacy', '1', 'm', 'anthropic', 'sys', 'tip')",
        [],
    )
    .unwrap();

    // Run the real migrator — applies only the missing v16.
    schema::migrate(&conn).unwrap();

    // The legacy session kept its data with a NULL engagement.
    let (model, eng): (String, Option<String>) = conn
        .query_row(
            "SELECT model, engagement_id FROM agent_sessions WHERE id = 's-legacy'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(model, "m", "existing session preserved");
    assert_eq!(eng, None, "existing session migrates to NULL engagement");

    // The durable ad-hoc default is seeded.
    let name: String = conn
        .query_row(
            "SELECT name FROM engagements WHERE id = 'ad-hoc'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(name.starts_with("Ad-hoc"));
}
