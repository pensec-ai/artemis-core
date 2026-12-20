//! Tests for the manual-tools history additions: the Organizer
//! shelf, `analyze_target`, and `site_map_requests`.

use artemis_history::{BlobStore, HistoryStore, IngestActor, NewOrganizerItem, Organizer};
use r2d2_sqlite::SqliteConnectionManager;
use std::sync::Arc;
use tempfile::TempDir;

struct Fx {
    pool: r2d2::Pool<SqliteConnectionManager>,
    _dir: TempDir,
}

fn fixture() -> Fx {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("project.sqlite");
    // Run migrations via IngestActor::open.
    let (_actor, _ingest, _pool) = IngestActor::open(db.clone(), dir.path().join("blobs")).unwrap();
    let mgr = SqliteConnectionManager::file(&db);
    let pool = r2d2::Pool::builder().max_size(4).build(mgr).unwrap();
    Fx { pool, _dir: dir }
}

fn insert_exchange(
    pool: &r2d2::Pool<SqliteConnectionManager>,
    id: &str,
    method: &str,
    host: &str,
    path: &str,
) {
    let conn = pool.get().unwrap();
    conn.execute(
        "INSERT INTO exchanges (id, ts, method, scheme, host, port, path, status_code)
         VALUES (?1, ?2, ?3, 'https', ?4, 443, ?5, 200)",
        rusqlite::params![id, "1700000000.000", method, host, path],
    )
    .unwrap();
}

#[test]
fn organizer_round_trip() {
    let fx = fixture();
    let org = Organizer::new(fx.pool.clone());

    let a = org
        .add(NewOrganizerItem {
            kind: "exchange".into(),
            ref_id: "ex-1".into(),
            title: "Interesting login".into(),
            note: Some("check for IDOR".into()),
            label: "high".to_string().into(),
        })
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let b = org
        .add(NewOrganizerItem {
            kind: "finding".into(),
            ref_id: "f-1".into(),
            title: "XSS".into(),
            note: None,
            label: None,
        })
        .unwrap();

    let list = org.list().unwrap();
    assert_eq!(list.len(), 2);
    // Newest first.
    assert_eq!(list[0].id, b);
    assert_eq!(list[1].id, a);
    assert_eq!(list[1].status, "todo");

    assert!(org.set_status(&a, "done").unwrap());
    assert_eq!(org.get(&a).unwrap().unwrap().status, "done");

    assert!(org.remove(&b).unwrap());
    assert_eq!(org.list().unwrap().len(), 1);
    assert!(!org.remove("nope").unwrap());
}

#[test]
fn analyze_target_aggregates_paths_params_and_auth() {
    let fx = fixture();
    let blobs = Arc::new(BlobStore::open(fx._dir.path().join("blobs")).unwrap());
    let store = HistoryStore::new(fx.pool.clone(), blobs);

    insert_exchange(&fx.pool, "e1", "GET", "t.example", "/search?q=hello");
    insert_exchange(&fx.pool, "e2", "GET", "t.example", "/search?q=world");
    insert_exchange(&fx.pool, "e3", "GET", "t.example", "/about");
    insert_exchange(&fx.pool, "e4", "POST", "t.example", "/login");
    insert_exchange(&fx.pool, "e5", "GET", "other.example", "/x");

    let report = store.analyze_target("t.example").unwrap();
    assert_eq!(report.host, "t.example");
    // Only t.example endpoints: /search, /about, /login.
    assert_eq!(report.paths.len(), 3);

    let search = report.paths.iter().find(|p| p.path == "/search").unwrap();
    assert!(search.dynamic, "/search has two distinct query strings");
    let about = report.paths.iter().find(|p| p.path == "/about").unwrap();
    assert!(!about.dynamic);

    // `q` param aggregated with two distinct values + an example.
    let q = report.params.iter().find(|p| p.name == "q").unwrap();
    assert_eq!(q.distinct_values, 2);
    assert!(q.locations.contains(&"query".to_string()));
    assert!(!q.example.is_empty());

    // /login detected as an auth surface.
    assert!(report.auth_surfaces.iter().any(|s| s == "/login"));
}

#[test]
fn site_map_requests_returns_only_matching_endpoint() {
    let fx = fixture();
    let blobs = Arc::new(BlobStore::open(fx._dir.path().join("blobs")).unwrap());
    let store = HistoryStore::new(fx.pool.clone(), blobs);

    insert_exchange(&fx.pool, "a1", "GET", "t.example", "/api/items");
    insert_exchange(&fx.pool, "a2", "GET", "t.example", "/api/items?page=2");
    insert_exchange(&fx.pool, "a3", "GET", "t.example", "/api/other");

    let rows = store
        .site_map_requests("https", "t.example", 443, "/api/items")
        .unwrap();
    // Matches the bare path and the ?query variant, not /api/other.
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.path.starts_with("/api/items")));
}
