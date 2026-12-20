//! Round-trips payloads and interactions through `CollabStore` against a
//! real (temp) migrated SQLite pool — the same pool the rest of Artemis
//! uses, opened via `artemis_history::IngestActor::open` exactly as the
//! tool integration-test fixture does.

use artemis_collaborator::{CollabStore, FindingHint, Interaction, InteractionKind, Payload};
use artemis_history::IngestActor;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use tempfile::TempDir;

fn open_pool() -> (TempDir, Pool<SqliteConnectionManager>) {
    let temp = TempDir::new().expect("tempdir");
    let db = temp.path().join("project.sqlite");
    let blobs = temp.path().join("blobs");
    // We only need the pool (migrated to v9); the actor/handle are dropped.
    let (_actor, _ingest, pool) = IngestActor::open(db, blobs).expect("open");
    (temp, pool)
}

#[test]
fn payload_and_interaction_roundtrip() {
    let (_temp, pool) = open_pool();
    let store = CollabStore::new(pool);

    let payload = Payload::for_cid("abc123xyz", "oast.example.net");
    let hint = FindingHint {
        rule_id: "ssrf-oob".into(),
        host_target: "victim.test".into(),
        port: 443,
        path: "/fetch".into(),
        insertion_point: Some("url".into()),
    };
    store.save_payload(&payload, &hint).expect("save payload");

    let got = store.get_payload("abc123xyz").expect("get").expect("some");
    assert_eq!(got.payload, payload);
    assert_eq!(got.hint, hint);
    assert_eq!(store.list_payloads().expect("list").len(), 1);
    assert!(store.get_payload("missing").expect("get").is_none());

    let interaction = Interaction {
        id: "00000000000000000001".into(),
        cid: "abc123xyz".into(),
        kind: InteractionKind::Http,
        remote_addr: "203.0.113.9".into(),
        received_at: "1.000".into(),
        query: None,
        raw_request_b64: Some("R0VU".into()),
    };
    store
        .save_interaction(&interaction)
        .expect("save interaction");

    let by_cid = store
        .list_interactions_by_cid("abc123xyz")
        .expect("list by cid");
    assert_eq!(by_cid, vec![interaction.clone()]);
    assert_eq!(
        store.get_interaction("00000000000000000001").expect("get"),
        Some(interaction.clone())
    );
    assert_eq!(store.list_interactions_since("").expect("since").len(), 1);
    assert_eq!(
        store
            .list_interactions_since("00000000000000000001")
            .expect("since")
            .len(),
        0
    );

    // Correlate to a finding and read the link back. Re-saving the
    // interaction must not clobber the correlation.
    assert!(store
        .mark_correlated("00000000000000000001", "finding-7")
        .expect("mark"));
    assert_eq!(
        store
            .correlated_finding("00000000000000000001")
            .expect("fid"),
        Some("finding-7".into())
    );
    store.save_interaction(&interaction).expect("re-save");
    assert_eq!(
        store
            .correlated_finding("00000000000000000001")
            .expect("fid"),
        Some("finding-7".into()),
        "re-saving preserves the correlation"
    );

    assert!(!store
        .mark_correlated("does-not-exist", "f")
        .expect("mark missing"));
}
