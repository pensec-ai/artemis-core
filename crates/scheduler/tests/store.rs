//! Round-trips schedules through `Scheduler` / `ScheduleStore` against a
//! real (temp) migrated SQLite pool — the same pool the rest of Artemis
//! uses, opened via `artemis_history::IngestActor::open` exactly as the
//! collaborator store test fixture does. Exercises create/list, the `due`
//! query (past/future/disabled), `mark_fired`, and cron validation.

use artemis_scheduler::{Schedule, ScheduleAction, ScheduleStore, Scheduler};
use chrono::{Duration, TimeZone, Utc};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use tempfile::TempDir;

fn open_pool() -> (TempDir, Pool<SqliteConnectionManager>) {
    let temp = TempDir::new().expect("tempdir");
    let db = temp.path().join("project.sqlite");
    let blobs = temp.path().join("blobs");
    // We only need the pool (migrated to v13); the actor/handle are dropped.
    let (_actor, _ingest, pool) = artemis_history::IngestActor::open(db, blobs).expect("open");
    (temp, pool)
}

fn scan_action() -> ScheduleAction {
    ScheduleAction {
        kind: "active_scan".into(),
        target: "https://victim.test/".into(),
        profile: Some("thorough".into()),
        session_rule: Some("rule-1".into()),
    }
}

#[test]
fn create_list_roundtrip_preserves_action_json() {
    let (_temp, pool) = open_pool();
    let sched = Scheduler::new(pool);

    let created = sched
        .create("nightly scan", "0 2 * * *", scan_action())
        .expect("create");
    assert!(created.enabled);
    assert!(created.last_run.is_none());
    assert!(created.next_run.is_some(), "next_run computed from now");

    let listed = sched.list().expect("list");
    assert_eq!(listed.len(), 1);
    let got = &listed[0];
    assert_eq!(got.id, created.id);
    assert_eq!(got.name, "nightly scan");
    assert_eq!(got.cron, "0 2 * * *");
    // The action JSON survived the round-trip intact.
    assert_eq!(got.action, scan_action());
    assert_eq!(got, &created);
}

#[test]
fn create_rejects_bad_cron() {
    let (_temp, pool) = open_pool();
    let sched = Scheduler::new(pool);

    assert!(sched.create("bad", "not a cron", scan_action()).is_err());
    assert!(sched.create("too few", "0 2 * *", scan_action()).is_err());
    // Nothing was persisted.
    assert!(sched.list().expect("list").is_empty());
}

#[test]
fn due_respects_time_and_enabled() {
    let (_temp, pool) = open_pool();
    let store = ScheduleStore::new(pool.clone());
    let sched = Scheduler::new(pool);

    let now = Utc.with_ymd_and_hms(2026, 3, 15, 12, 0, 0).unwrap();

    // A schedule whose next_run is in the past: due.
    store
        .insert(&Schedule {
            id: "past".into(),
            name: "past".into(),
            enabled: true,
            cron: "0 2 * * *".into(),
            action: scan_action(),
            last_run: None,
            next_run: Some((now - Duration::minutes(5)).to_rfc3339()),
            created_at: now.to_rfc3339(),
        })
        .expect("insert past");

    // A schedule whose next_run is in the future: not due.
    store
        .insert(&Schedule {
            id: "future".into(),
            name: "future".into(),
            enabled: true,
            cron: "0 2 * * *".into(),
            action: scan_action(),
            last_run: None,
            next_run: Some((now + Duration::hours(1)).to_rfc3339()),
            created_at: now.to_rfc3339(),
        })
        .expect("insert future");

    // A disabled schedule whose next_run is in the past: never due.
    store
        .insert(&Schedule {
            id: "disabled".into(),
            name: "disabled".into(),
            enabled: false,
            cron: "0 2 * * *".into(),
            action: scan_action(),
            last_run: None,
            next_run: Some((now - Duration::hours(2)).to_rfc3339()),
            created_at: now.to_rfc3339(),
        })
        .expect("insert disabled");

    let due = sched.due(now).expect("due");
    let ids: Vec<&str> = due.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, vec!["past"], "only the past, enabled schedule is due");
}

#[test]
fn set_enabled_toggles_due() {
    let (_temp, pool) = open_pool();
    let sched = Scheduler::new(pool);
    let now = Utc::now();

    let created = sched
        .create("s", "*/1 * * * *", scan_action())
        .expect("create");

    // Force next_run into the past so it is due.
    sched
        .store()
        .update_runs(
            &created.id,
            None,
            Some(&(now - Duration::minutes(1)).to_rfc3339()),
        )
        .expect("update");
    assert_eq!(sched.due(now).expect("due").len(), 1);

    sched.set_enabled(&created.id, false).expect("disable");
    assert!(sched.due(now).expect("due").is_empty());

    // The slot missed while it was paused does not run.
    sched.set_enabled(&created.id, true).expect("enable");
    assert!(sched.due(now).expect("due").is_empty());
    let next = sched.get(&created.id).expect("get").expect("exists");
    assert!(next.next_run.is_some());
}

#[test]
fn skip_missed_moves_overdue_schedules_forward() {
    let (_temp, pool) = open_pool();
    let sched = Scheduler::new(pool);
    let created = sched
        .create("daily", "0 2 * * *", scan_action())
        .expect("create");
    sched
        .store()
        .update_runs(
            &created.id,
            Some("2026-03-10T02:00:00Z"),
            Some("2026-03-11T02:00:00Z"),
        )
        .expect("update");

    let now = Utc.with_ymd_and_hms(2026, 3, 15, 12, 0, 0).unwrap();
    sched.skip_missed(now).expect("skip");
    assert!(sched.due(now).expect("due").is_empty());
    let got = sched.get(&created.id).expect("get").expect("exists");
    assert_eq!(got.next_run.as_deref(), Some("2026-03-16T02:00:00Z"));
    assert_eq!(got.last_run.as_deref(), Some("2026-03-10T02:00:00Z"));
}

#[test]
fn mark_fired_advances_next_run_and_sets_last_run() {
    let (_temp, pool) = open_pool();
    let sched = Scheduler::new(pool);

    let created = sched
        .create("daily", "0 2 * * *", scan_action())
        .expect("create");

    // Fire at 03:00 — the 02:00 slot has passed today, so the recomputed
    // next_run must be tomorrow at 02:00 (misfires are NOT backfilled).
    let fired_at = Utc.with_ymd_and_hms(2026, 3, 15, 3, 0, 0).unwrap();
    let updated = sched
        .mark_fired(&created.id, fired_at)
        .expect("mark_fired")
        .expect("exists");

    assert_eq!(
        updated.last_run.as_deref(),
        Some(
            fired_at
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                .as_str()
        )
    );
    let next = updated.next_run.as_deref().expect("next_run");
    let next_dt = chrono::DateTime::parse_from_rfc3339(next)
        .expect("parse")
        .with_timezone(&Utc);
    assert!(next_dt > fired_at, "next_run advances beyond now");
    assert_eq!(next_dt, Utc.with_ymd_and_hms(2026, 3, 16, 2, 0, 0).unwrap());

    // Persisted, not just returned.
    let reloaded = sched.get(&created.id).expect("get").expect("exists");
    assert_eq!(reloaded.last_run, updated.last_run);
    assert_eq!(reloaded.next_run, updated.next_run);
}

#[test]
fn mark_fired_unknown_id_is_none() {
    let (_temp, pool) = open_pool();
    let sched = Scheduler::new(pool);
    assert!(sched
        .mark_fired("nope", Utc::now())
        .expect("mark_fired")
        .is_none());
}

#[test]
fn delete_removes_schedule() {
    let (_temp, pool) = open_pool();
    let sched = Scheduler::new(pool);
    let created = sched
        .create("s", "0 2 * * *", scan_action())
        .expect("create");
    assert!(sched.delete(&created.id).expect("delete"));
    assert!(sched.list().expect("list").is_empty());
    assert!(!sched.delete(&created.id).expect("delete again"));
}
