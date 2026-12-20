//! Round-trip: append N records, read file, parse each line, assert order.

use artemis_audit::{AuditRecord, AuditWriter, Outcome};
use tempfile::tempdir;

#[tokio::test]
async fn appends_round_trip_one_line_per_record() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("artemis.audit.jsonl");
    let w = AuditWriter::open(&path).await.unwrap();

    for i in 0..25 {
        let rec = AuditRecord::new(
            "mcp",
            "cursor/0.42",
            format!("tool.{i}"),
            &serde_json::json!({"i": i}),
            Outcome::Ok,
            i as u64,
            None,
        );
        w.append(&rec).await.unwrap();
    }

    let text = tokio::fs::read_to_string(&path).await.unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 25, "one line per record");

    for (i, line) in lines.iter().enumerate() {
        let r: AuditRecord = serde_json::from_str(line).expect("each line parses");
        assert_eq!(r.tool, format!("tool.{i}"));
        assert_eq!(r.outcome, Outcome::Ok);
        assert_eq!(r.duration_ms, i as u64);
        assert!(r.args_digest.starts_with("b3:"));
        assert!(r.ts.ends_with('Z'));
    }
}

#[tokio::test]
async fn detail_is_omitted_when_none_and_included_when_some() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let w = AuditWriter::open(&path).await.unwrap();

    let ok = AuditRecord::new("mcp", "test", "x.ok", &(), Outcome::Ok, 0, None);
    let err = AuditRecord::new(
        "mcp",
        "test",
        "x.err",
        &(),
        Outcome::Internal,
        0,
        Some("boom".into()),
    );
    w.append(&ok).await.unwrap();
    w.append(&err).await.unwrap();

    let text = tokio::fs::read_to_string(&path).await.unwrap();
    let [l0, l1]: [&str; 2] = text.lines().collect::<Vec<_>>().try_into().unwrap();
    assert!(!l0.contains("detail"), "ok row has no detail");
    assert!(l1.contains("\"detail\":\"boom\""));
}
