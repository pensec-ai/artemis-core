//! The queries behind the Proxy grid and the Site Map report.

use artemis_history::{
    BlobStore, Endpoint, ExchangeFilter, HistoryQuery, HistoryStore, IngestActor,
};
use rusqlite::params;
use std::sync::Arc;
use tempfile::TempDir;

struct Row<'a> {
    id: &'a str,
    port: u16,
    path: &'a str,
    status: Option<u16>,
    request: &'a [u8],
}

impl<'a> Row<'a> {
    fn new(id: &'a str, port: u16, path: &'a str) -> Self {
        Row {
            id,
            port,
            path,
            status: Some(200),
            request: b"GET / HTTP/1.1\r\nHost: t\r\n\r\n",
        }
    }

    fn status(self, status: Option<u16>) -> Self {
        Row { status, ..self }
    }

    fn request(self, request: &'a [u8]) -> Self {
        Row { request, ..self }
    }
}

fn store(rows: &[Row]) -> (HistoryStore, TempDir) {
    let dir = TempDir::new().unwrap();
    let blobs = dir.path().join("blobs");
    let (_actor, _ingest, pool) =
        IngestActor::open(dir.path().join("p.sqlite"), blobs.clone()).unwrap();
    let mut conn = pool.get().unwrap();
    let tx = conn.transaction().unwrap();
    for r in rows {
        tx.execute(
            "INSERT INTO exchanges
                (id, ts, method, scheme, host, port, path, status_code, request_inline)
             VALUES (?1, '2026-01-01T00:00:00Z', 'GET', 'http', 'localhost', ?2, ?3, ?4, ?5)",
            params![r.id, r.port, r.path, r.status, r.request],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    drop(conn);
    let store = HistoryStore::new(pool, Arc::new(BlobStore::open(blobs).unwrap()));
    store.rebuild_fts().unwrap();
    (store, dir)
}

fn ids(store: &HistoryStore, query: &HistoryQuery) -> Vec<String> {
    let rows = store.query(query).unwrap();
    rows.into_iter().map(|r| r.id).collect()
}

#[test]
fn pages_reach_every_row_and_the_count_ignores_paging() {
    let names: Vec<String> = (0..25).map(|i| format!("e{i:02}")).collect();
    let rows: Vec<Row> = names.iter().map(|id| Row::new(id, 80, "/")).collect();
    let (store, _dir) = store(&rows);

    let mut query = HistoryQuery {
        filter: ExchangeFilter {
            limit: Some(10),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut seen = Vec::new();
    loop {
        let page = ids(&store, &query);
        if page.is_empty() {
            break;
        }
        query.filter.before_id = page.last().cloned();
        seen.extend(page);
    }
    let newest_first: Vec<String> = names.into_iter().rev().collect();
    assert_eq!(seen, newest_first);
    assert_eq!(store.count_matching(&query).unwrap(), 25);
}

#[test]
fn filters_by_status_class_short_text_endpoint_and_id() {
    let (store, _dir) = store(&[
        Row::new("a", 3000, "/api"),
        Row::new("b", 3000, "/api?q=1").status(Some(404)),
        Row::new("c", 8080, "/api").status(None),
        Row::new("d", 3000, "/api/x_y").status(Some(500)),
        Row::new("e", 3000, "/API"),
    ]);
    let check = |query: HistoryQuery, expected: &[&str]| {
        assert_eq!(ids(&store, &query), expected, "{query:?}");
        assert_eq!(store.count_matching(&query).unwrap(), expected.len() as u64);
    };
    check(
        HistoryQuery {
            status_classes: Some(vec![0, 4]),
            ..Default::default()
        },
        &["c", "b"],
    );
    check(
        HistoryQuery {
            url_contains: Some("_Y".into()),
            ..Default::default()
        },
        &["d"],
    );
    check(
        HistoryQuery {
            endpoint: Some(Endpoint {
                scheme: "http".into(),
                host: "localhost".into(),
                port: 3000,
                path: "/api".into(),
            }),
            ..Default::default()
        },
        &["b", "a"],
    );
    check(
        HistoryQuery {
            filter: ExchangeFilter {
                search: Some("localhost not x_y".into()),
                ..Default::default()
            },
            status_classes: Some(vec![2, 5]),
            ..Default::default()
        },
        &["e", "a"],
    );
    let some = HistoryQuery {
        ids: Some(vec!["a".into(), "d".into(), "gone".into()]),
        ..Default::default()
    };
    assert_eq!(ids(&store, &some), ["d", "a"]);
}

#[test]
fn analysis_of_one_origin_leaves_out_other_ports() {
    let (store, _dir) = store(&[Row::new("a", 3000, "/one"), Row::new("b", 8080, "/login")]);
    let report = store
        .analyze_origin("localhost", Some("http"), Some(8080))
        .unwrap();
    assert_eq!(report.paths.len(), 1);
    assert_eq!(report.paths[0].path, "/login");
    assert_eq!(store.analyze_target("localhost").unwrap().paths.len(), 2);
    // The UI reads the camelCase names.
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["authSurfaces"][0], "/login");
}

#[test]
fn raw_request_keeps_the_bytes_and_flags_a_missing_body() {
    let whole = b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n\x00\xff\n";
    let (store, _dir) = store(&[
        Row::new("a", 80, "/").request(whole),
        Row::new("b", 80, "/").request(b"POST / HTTP/1.1\r\ncontent-length: 9\r\n\r\n"),
        Row::new("c", 80, "/").request(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
    ]);
    let a = store.raw_request("a").unwrap().unwrap();
    assert_eq!(&a.bytes[..], whole);
    assert!(!a.truncated);
    assert!(store.raw_request("b").unwrap().unwrap().truncated);
    assert!(store.raw_request("c").unwrap().unwrap().truncated);
    assert!(store.raw_request("gone").unwrap().is_none());
}
