//! Many concurrent appenders must produce N untorn lines in the file.

use artemis_audit::{AuditRecord, AuditWriter, Outcome};
use tempfile::tempdir;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appends_do_not_tear_lines() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let w = AuditWriter::open(&path).await.unwrap();

    let n = 200usize;
    let mut handles = Vec::new();
    for i in 0..n {
        let w = w.clone();
        handles.push(tokio::spawn(async move {
            let rec = AuditRecord::new(
                "mcp",
                "stress",
                "stress.tool",
                &serde_json::json!({"i": i, "pad": "x".repeat(200)}),
                Outcome::Ok,
                i as u64,
                None,
            );
            w.append(&rec).await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let text = tokio::fs::read_to_string(&path).await.unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), n, "no lines lost or merged");

    for line in &lines {
        let r: AuditRecord = serde_json::from_str(line).expect("every line parses");
        assert_eq!(r.outcome, Outcome::Ok);
        assert_eq!(r.tool, "stress.tool");
    }
}
