//! Integration tests for the Workspaces export/import feature.
//!
//! Mirrors the manual walkthrough: build a workspace on disk, export it to a
//! bundle, import it into a fresh directory, and assert the project is
//! preserved. Also covers the passphrase/encryption path (encrypt on export,
//! decrypt on import, wrong/missing passphrase fails), the "no secrets bundled"
//! contract, and the format-version refusal.

use std::path::{Path, PathBuf};

use artemis_history::BlobStore;
use artemis_project::{
    export, import, read_manifest, ExportOptions, ExportSpec, Manifest, FORMAT_VERSION,
};

const BODIES: [&[u8]; 2] = [b"GET / HTTP/1.1\r\n", &[7u8; 128]];

/// Lay down a realistic workspace directory and return its ExportSpec. The dir
/// also contains files that are NOT part of the spec (a CA private key and an
/// LLM API key) to exercise the "secrets are never bundled" contract.
fn make_workspace(dir: &Path) -> ExportSpec {
    let db = rusqlite::Connection::open(dir.join("project.sqlite")).unwrap();
    artemis_history::schema::migrate(&db).unwrap();
    db.pragma_update(None, "journal_mode", "DELETE").unwrap();
    let store = BlobStore::open(dir.join("blobs")).unwrap();
    for (seq, body) in BODIES.into_iter().enumerate() {
        let hash = store.put(&body.into()).unwrap().hash;
        db.execute(
            "INSERT INTO ws_frames (exchange_id, seq, ts, direction, opcode, fin, payload_blob)
             VALUES ('x', ?1, 0, 's2c', 2, 1, ?2)",
            rusqlite::params![seq as i64, hash],
        )
        .unwrap();
    }
    std::fs::write(
        dir.join("audit.jsonl"),
        b"{\"tool\":\"http\",\"ok\":true}\n",
    )
    .unwrap();

    // Sensitive material that lives in the engagement dir but is never part of
    // an ExportSpec — the export API has no field that would pull these in.
    std::fs::write(
        dir.join("proxy-ca.key"),
        b"-----BEGIN PRIVATE KEY-----secret",
    )
    .unwrap();
    std::fs::write(dir.join("openrouter.key"), b"sk-super-secret-llm-key").unwrap();

    ExportSpec {
        db_path: dir.join("project.sqlite"),
        blobs_dir: dir.join("blobs"),
        audit_path: Some(dir.join("audit.jsonl")),
        schema_version: 13,
        label: "engagement-acme".into(),
    }
}

fn export_to(spec: &ExportSpec, out: &Path, opts: &ExportOptions) -> Manifest {
    export(spec, out, opts).unwrap()
}

// ---------------------------------------------------------------------------
// Plain roundtrip
// ---------------------------------------------------------------------------

#[test]
fn plain_export_import_preserves_project() {
    let src = tempfile::tempdir().unwrap();
    let spec = make_workspace(src.path());
    let out = src.path().join("acme.artemis");

    let m = export_to(
        &spec,
        &out,
        &ExportOptions {
            include_audit: true,
            passphrase: None,
        },
    );
    assert!(!m.encrypted);
    assert_eq!(m.format_version, FORMAT_VERSION);
    assert_eq!(m.schema_version, 13);
    assert_eq!(m.label, "engagement-acme");
    assert_eq!(m.blob_count, 2);
    let db_bytes = std::fs::read(&spec.db_path).unwrap();
    assert_eq!(m.db_bytes, db_bytes.len() as u64);
    assert!(m.included_audit);

    // The manifest is readable straight off disk without importing.
    let peek = read_manifest(&out).unwrap();
    assert_eq!(peek.blob_count, 2);
    assert_eq!(peek.label, "engagement-acme");

    let dest = tempfile::tempdir().unwrap();
    let ws = dest.path().join("imported");
    let im = import(&out, &ws, None).unwrap();
    assert_eq!(im.schema_version, m.schema_version);

    // The DB and every blob come back byte-for-byte.
    assert_eq!(std::fs::read(ws.join("project.sqlite")).unwrap(), db_bytes);
    let store = BlobStore::open(ws.join("blobs")).unwrap();
    for body in BODIES {
        let hash = blake3::hash(body).to_hex().to_string();
        assert_eq!(store.get(&hash).unwrap().as_deref(), Some(body));
    }
    assert!(ws.join("artemis.audit.jsonl").exists());
}

#[test]
fn audit_excluded_unless_requested() {
    let src = tempfile::tempdir().unwrap();
    let spec = make_workspace(src.path());
    let out = src.path().join("noaudit.artemis");
    let m = export_to(&spec, &out, &ExportOptions::default());
    assert!(!m.included_audit);

    let dest = tempfile::tempdir().unwrap();
    let ws = dest.path().join("imp");
    import(&out, &ws, None).unwrap();
    assert!(!ws.join("artemis.audit.jsonl").exists());
}

// ---------------------------------------------------------------------------
// "No secrets bundled" contract
// ---------------------------------------------------------------------------

#[test]
fn secrets_in_the_workspace_dir_are_never_bundled() {
    let src = tempfile::tempdir().unwrap();
    let spec = make_workspace(src.path());
    let out = src.path().join("acme.artemis");
    export_to(
        &spec,
        &out,
        &ExportOptions {
            include_audit: true,
            passphrase: None,
        },
    );

    // The import reconstructs ONLY the declared payload: the db, the blobs dir,
    // and (because requested) the audit log. The CA private key and LLM API key
    // that sat next to the db in the source dir are absent by construction —
    // the export API has no field that would pull them in.
    let dest = tempfile::tempdir().unwrap();
    let ws = dest.path().join("imp");
    import(&out, &ws, None).unwrap();

    assert!(
        !ws.join("proxy-ca.key").exists(),
        "CA key must not be bundled"
    );
    assert!(
        !ws.join("openrouter.key").exists(),
        "LLM key must not be bundled"
    );

    let mut top: Vec<String> = std::fs::read_dir(&ws)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    top.sort();
    assert_eq!(
        top,
        vec![
            "artemis.audit.jsonl".to_string(),
            "blobs".into(),
            "project.sqlite".into()
        ],
        "imported workspace holds only the declared payload",
    );
}

// ---------------------------------------------------------------------------
// Encryption path
// ---------------------------------------------------------------------------

#[test]
fn encrypted_roundtrip_with_correct_passphrase() {
    let src = tempfile::tempdir().unwrap();
    let spec = make_workspace(src.path());
    let out = src.path().join("enc.artemis");
    let m = export_to(
        &spec,
        &out,
        &ExportOptions {
            include_audit: false,
            passphrase: Some("correct horse".into()),
        },
    );
    assert!(m.encrypted);

    // Metadata is plaintext and readable without the passphrase ...
    let peek = read_manifest(&out).unwrap();
    assert!(peek.encrypted);
    assert_eq!(peek.schema_version, 13);
    assert_eq!(peek.blob_count, 2);

    // ... but the gzip payload of a plaintext export (magic 0x1f 0x8b right
    // after the manifest header) is NOT present in an encrypted bundle: the
    // encrypted payload is a random-looking salt||nonce||ciphertext blob, so an
    // import without the passphrase cannot even be decompressed.
    let dest = tempfile::tempdir().unwrap();
    assert!(import(&out, &dest.path().join("nokey"), None).is_err());
    let ws = dest.path().join("imp");
    import(&out, &ws, Some("correct horse")).unwrap();
    assert_eq!(
        std::fs::read(ws.join("project.sqlite")).unwrap(),
        std::fs::read(&spec.db_path).unwrap()
    );
}

#[test]
fn encrypted_import_requires_the_right_passphrase() {
    let src = tempfile::tempdir().unwrap();
    let spec = make_workspace(src.path());
    let out = src.path().join("enc.artemis");
    export_to(
        &spec,
        &out,
        &ExportOptions {
            include_audit: false,
            passphrase: Some("s3cret".into()),
        },
    );

    let dest = tempfile::tempdir().unwrap();
    // Missing passphrase on an encrypted bundle: refused.
    assert!(import(&out, &dest.path().join("a"), None).is_err());
    // Wrong passphrase: refused (AEAD tag check).
    assert!(import(&out, &dest.path().join("b"), Some("nope")).is_err());
    // Correct: succeeds.
    import(&out, &dest.path().join("c"), Some("s3cret")).unwrap();
    assert!(dest.path().join("c").join("project.sqlite").exists());
}

#[test]
fn empty_passphrase_is_treated_as_no_encryption() {
    // export() filters an empty passphrase, so `Some("")` produces a plaintext
    // bundle that imports with no passphrase.
    let src = tempfile::tempdir().unwrap();
    let spec = make_workspace(src.path());
    let out = src.path().join("b.artemis");
    let m = export_to(
        &spec,
        &out,
        &ExportOptions {
            include_audit: false,
            passphrase: Some(String::new()),
        },
    );
    assert!(!m.encrypted);
    let dest = tempfile::tempdir().unwrap();
    import(&out, &dest.path().join("imp"), None).unwrap();
}

#[test]
fn encryption_uses_fresh_salt_nonce_each_export() {
    // Two encrypted exports of the same workspace under the same passphrase
    // must not produce identical ciphertext (random per-bundle salt + nonce).
    let src = tempfile::tempdir().unwrap();
    let spec = make_workspace(src.path());
    let a = src.path().join("a.artemis");
    let b = src.path().join("b.artemis");
    let opts = ExportOptions {
        include_audit: false,
        passphrase: Some("pw".into()),
    };
    export_to(&spec, &a, &opts);
    export_to(&spec, &b, &opts);
    assert_ne!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
}

// ---------------------------------------------------------------------------
// Import guardrails
// ---------------------------------------------------------------------------

#[test]
fn import_refuses_a_non_empty_destination() {
    let src = tempfile::tempdir().unwrap();
    let spec = make_workspace(src.path());
    let out = src.path().join("b.artemis");
    export_to(&spec, &out, &ExportOptions::default());

    let dest = tempfile::tempdir().unwrap();
    import(&out, dest.path(), None).unwrap();
    // A second import into the same dir (now holding project.sqlite) is refused.
    assert!(import(&out, dest.path(), None).is_err());
}

#[test]
fn read_manifest_rejects_non_bundle_files() {
    let src = tempfile::tempdir().unwrap();
    let bogus = src.path().join("x.artemis");
    std::fs::write(&bogus, b"definitely not a bundle").unwrap();
    assert!(read_manifest(&bogus).is_err());
    assert!(import(&bogus, &src.path().join("imp"), None).is_err());
}

#[test]
fn import_refuses_a_future_format_version() {
    // Hand-build a well-formed bundle header whose manifest declares a
    // format_version newer than this build supports; import must refuse it
    // rather than attempt to read an unknown layout.
    let src = tempfile::tempdir().unwrap();
    let out = src.path().join("future.artemis");

    let manifest = Manifest {
        format_version: FORMAT_VERSION + 1,
        artemis_version: "99.0.0".into(),
        schema_version: 1,
        created_unix: 0,
        label: "from-the-future".into(),
        encrypted: false,
        included_audit: false,
        db_bytes: 0,
        blob_count: 0,
        blob_bytes: 0,
        payload_bytes: 0,
    };
    write_raw_bundle(&out, &manifest, b"ignored-payload");

    // The manifest itself still reads (metadata is plaintext) ...
    assert_eq!(
        read_manifest(&out).unwrap().format_version,
        FORMAT_VERSION + 1
    );
    // ... but import rejects the newer container.
    let err = import(&out, &src.path().join("imp"), None).unwrap_err();
    assert!(
        err.to_string().contains("newer than supported"),
        "expected a version-refusal error, got: {err}",
    );
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// Replicate the on-disk bundle framing (MAGIC + LE manifest length + manifest
/// TOML + payload) so a test can forge a header the public export() would not
/// produce.
fn write_raw_bundle(out: &PathBuf, manifest: &Manifest, payload: &[u8]) {
    const MAGIC: &[u8; 7] = b"ARTMWS\x01";
    let toml = toml::to_string(manifest).unwrap();
    let mut buf = Vec::new();
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&(toml.len() as u32).to_le_bytes());
    buf.extend_from_slice(toml.as_bytes());
    buf.extend_from_slice(payload);
    std::fs::write(out, &buf).unwrap();
}
