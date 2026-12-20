//! Secrets are never bundled: the proxy CA private key and the (in-memory-only)
//! LLM API key are excluded by construction — a bundle holds captured
//! engagement data, not credentials.

pub mod crypto;
pub mod format;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use artemis_history::{referenced_blobs, BlobStore};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};

/// Magic + format byte at the head of every bundle.
const MAGIC: &[u8; 7] = b"ARTMWS\x01";
/// Current bundle format version (the `MAGIC` trailing byte tracks breaking
/// container changes; this tracks manifest/layout semantics).
pub const FORMAT_VERSION: u32 = 1;

const DB_ENTRY: &str = "project.sqlite";
const AUDIT_ENTRY: &str = "audit.jsonl";
/// The audit log's name in a project directory.
const AUDIT_FILE: &str = "artemis.audit.jsonl";
const BLOB_PREFIX: &str = "blobs/";

/// Slack added over the sizes declared by a manifest without `payload_bytes`,
/// for container framing and the audit log.
const DECOMPRESS_MARGIN: u64 = 128 * 1024 * 1024;
/// Largest uncompressed payload a bundle may hold. Export refuses to write
/// more; import enforces it whatever the manifest says, so a bundle that lies
/// about its sizes cannot drive an unbounded allocation.
const MAX_PAYLOAD: u64 = 4 * 1024 * 1024 * 1024;

/// Metadata describing a bundle, stored in plaintext at its head.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format_version: u32,
    pub artemis_version: String,
    /// SQLite `schema_version` of the DB inside (so import can refuse a
    /// newer-than-supported DB).
    pub schema_version: u32,
    /// Seconds since the Unix epoch when the bundle was written.
    pub created_unix: u64,
    #[serde(default)]
    pub label: String,
    pub encrypted: bool,
    pub included_audit: bool,
    pub db_bytes: u64,
    pub blob_count: u64,
    pub blob_bytes: u64,
    /// Exact uncompressed payload size. Zero in older bundles.
    #[serde(default)]
    pub payload_bytes: u64,
}

/// What to put in a bundle. The caller supplies a *consistent* DB snapshot path
/// (e.g. produced by SQLite `VACUUM INTO`) — do not point `db_path` at a live
/// WAL database.
#[derive(Debug, Clone)]
pub struct ExportSpec {
    pub db_path: PathBuf,
    pub blobs_dir: PathBuf,
    pub audit_path: Option<PathBuf>,
    pub schema_version: u32,
    pub label: String,
}

/// Export options.
#[derive(Debug, Clone, Default)]
pub struct ExportOptions {
    /// Include the agent-audit log in the bundle.
    pub include_audit: bool,
    /// When set, the payload is encrypted with this passphrase.
    pub passphrase: Option<String>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Build a bundle and write it to `out_path`. Returns the manifest written.
pub fn export(spec: &ExportSpec, out_path: &Path, opts: &ExportOptions) -> Result<Manifest> {
    let db_bytes = std::fs::metadata(&spec.db_path)
        .with_context(|| format!("reading DB snapshot {}", spec.db_path.display()))?
        .len();
    let mut files = vec![(DB_ENTRY.to_string(), spec.db_path.clone(), db_bytes)];

    let blobs = blob_files(spec)?;
    let blob_count = blobs.len() as u64;
    let blob_bytes = blobs.iter().map(|(_, _, len)| len).sum();
    files.extend(blobs);

    let mut included_audit = false;
    if let Some(audit) = spec.audit_path.as_ref().filter(|_| opts.include_audit) {
        if audit.is_file() {
            let len = std::fs::metadata(audit)?.len();
            files.push((AUDIT_ENTRY.to_string(), audit.clone(), len));
            included_audit = true;
        }
    }

    check_payload_size(
        files
            .iter()
            .map(|(name, _, len)| format::entry_size(name, *len))
            .sum(),
    )?;

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut payload_bytes = 0;
    for (name, path, _) in &files {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        payload_bytes += format::entry_size(name, data.len() as u64);
        format::write_entry(&mut gz, name, &data)?;
    }
    // The audit log can grow while the export runs.
    check_payload_size(payload_bytes)?;
    let compressed = gz.finish()?;

    let passphrase = opts.passphrase.as_deref().filter(|p| !p.is_empty());

    // Build the manifest BEFORE encrypting so, for an encrypted bundle, its
    // exact serialised bytes can be bound into the AEAD as associated data.
    // Any later tampering with the plaintext manifest header then fails the
    // AEAD tag check at import. (For an unencrypted bundle there is no key, so
    // the manifest is necessarily unverified — same as before this change.)
    let manifest = Manifest {
        format_version: FORMAT_VERSION,
        artemis_version: env!("CARGO_PKG_VERSION").to_string(),
        schema_version: spec.schema_version,
        created_unix: now_unix(),
        label: spec.label.clone(),
        encrypted: passphrase.is_some(),
        included_audit,
        db_bytes,
        blob_count,
        blob_bytes,
        payload_bytes,
    };
    let manifest_toml =
        toml::to_string(&manifest).map_err(|e| anyhow!("serialise manifest: {e}"))?;

    let payload = match passphrase {
        Some(p) => crypto::encrypt(p, &compressed, manifest_toml.as_bytes())?,
        None => compressed,
    };

    write_bundle(out_path, &manifest_toml, &payload)
        .with_context(|| format!("writing bundle {}", out_path.display()))?;
    Ok(manifest)
}

/// The stored bodies the snapshot refers to, as (entry name, file, size).
fn blob_files(spec: &ExportSpec) -> Result<Vec<(String, PathBuf, u64)>> {
    let db = rusqlite::Connection::open_with_flags(
        &spec.db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let hashes = referenced_blobs(&db).context("listing stored bodies")?;
    if hashes.is_empty() {
        return Ok(Vec::new());
    }
    let store = BlobStore::open(&spec.blobs_dir)?;
    let mut out = Vec::with_capacity(hashes.len());
    for hash in hashes {
        let found = store
            .path_for(&hash)
            .and_then(|p| Some((std::fs::metadata(&p).ok()?.len(), p)));
        let Some((len, path)) = found else {
            tracing::warn!(%hash, "stored body is missing; exporting without it");
            continue;
        };
        let parts: Vec<_> = path
            .strip_prefix(store.root())?
            .iter()
            .map(|c| c.to_string_lossy())
            .collect();
        out.push((format!("{BLOB_PREFIX}{}", parts.join("/")), path, len));
    }
    out.sort();
    Ok(out)
}

fn check_payload_size(bytes: u64) -> Result<()> {
    if bytes > MAX_PAYLOAD {
        bail!(
            "this project holds {:.1} GiB of data; exports are limited to {} GiB",
            bytes as f64 / (1u64 << 30) as f64,
            MAX_PAYLOAD >> 30
        );
    }
    Ok(())
}

fn write_bundle(out_path: &Path, manifest_toml: &str, payload: &[u8]) -> Result<()> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(manifest_toml.len() as u32).to_le_bytes());
    out.extend_from_slice(manifest_toml.as_bytes());
    out.extend_from_slice(payload);
    // Write to a temp file then rename, so a crash mid-write can't leave a
    // half-written bundle at the target path.
    let tmp = out_path.with_extension("artemis.tmp");
    std::fs::write(&tmp, &out)?;
    std::fs::rename(&tmp, out_path)?;
    Ok(())
}

/// Gzip-decompress `compressed`, refusing to inflate past `limit` bytes.
///
/// Guards against a decompression bomb: without a bound, `read_to_end` on a
/// `GzDecoder` will happily expand a few-KB bundle into many GB and OOM the
/// process. We read at most one byte past the limit so "exactly at the limit"
/// and "over the limit" are distinguishable, then error if it overflowed.
fn inflate_bounded(compressed: &[u8], limit: u64) -> Result<Vec<u8>> {
    let mut packed = Vec::new();
    GzDecoder::new(compressed)
        .take(limit.saturating_add(1))
        .read_to_end(&mut packed)
        .context("decompressing bundle payload")?;
    if packed.len() as u64 > limit {
        bail!(
            "bundle payload inflated past the {limit}-byte limit; refusing to \
             import (possible decompression bomb)"
        );
    }
    Ok(packed)
}

/// Read a bundle's manifest, the raw manifest bytes (needed as AEAD
/// associated data for an encrypted bundle), and the (still-compressed /
/// encrypted) payload bytes.
fn read_bundle(bundle_path: &Path) -> Result<(Manifest, Vec<u8>, Vec<u8>)> {
    let raw = std::fs::read(bundle_path)
        .with_context(|| format!("reading bundle {}", bundle_path.display()))?;
    if raw.len() < MAGIC.len() + 4 {
        bail!("not an Artemis workspace bundle (too short)");
    }
    if &raw[..MAGIC.len()] != MAGIC {
        bail!("not an Artemis workspace bundle (bad magic)");
    }
    let mut off = MAGIC.len();
    let mlen = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    if off + mlen > raw.len() {
        bail!("corrupt bundle: manifest length exceeds file");
    }
    let manifest_bytes = raw[off..off + mlen].to_vec();
    let manifest: Manifest = toml::from_str(std::str::from_utf8(&manifest_bytes)?)
        .map_err(|e| anyhow!("parse manifest: {e}"))?;
    off += mlen;
    Ok((manifest, manifest_bytes, raw[off..].to_vec()))
}

/// Read just the manifest from a bundle (no payload decryption).
pub fn read_manifest(bundle_path: &Path) -> Result<Manifest> {
    Ok(read_bundle(bundle_path)?.0)
}

/// Import a bundle into `dest_dir` (created if missing; must not already contain
/// a `project.sqlite`). Returns the bundle manifest. `passphrase` is required
/// iff the bundle is encrypted.
pub fn import(bundle_path: &Path, dest_dir: &Path, passphrase: Option<&str>) -> Result<Manifest> {
    let (manifest, manifest_bytes, payload) = read_bundle(bundle_path)?;
    if manifest.format_version > FORMAT_VERSION {
        bail!(
            "bundle format version {} is newer than supported ({FORMAT_VERSION}); upgrade Artemis",
            manifest.format_version
        );
    }
    if manifest.schema_version > artemis_history::current_schema_version() {
        bail!(
            "this workspace was exported by a newer version of Artemis ({}); \
             update Artemis to import it",
            manifest.artemis_version
        );
    }

    let compressed = if manifest.encrypted {
        let pass =
            passphrase.ok_or_else(|| anyhow!("bundle is encrypted; a passphrase is required"))?;
        // The manifest bytes are the AEAD associated data: a tampered manifest
        // on an encrypted bundle fails this decrypt.
        crypto::decrypt(pass, &payload, &manifest_bytes)?
    } else {
        payload
    };

    // Decompression-bomb guard: a tiny bundle can inflate to many GB and OOM
    // the importer, so stop at the size the manifest declares.
    let limit = match manifest.payload_bytes {
        0 => manifest
            .db_bytes
            .saturating_add(manifest.blob_bytes)
            .saturating_add(DECOMPRESS_MARGIN),
        n => n,
    }
    .min(MAX_PAYLOAD);
    let packed = inflate_bounded(&compressed, limit)?;
    let entries = format::unpack(&packed)?;
    for (name, _) in &entries {
        import_path(name)?;
    }

    let dest_db = dest_dir.join(DB_ENTRY);
    if dest_db.exists() {
        bail!(
            "destination {} already contains a workspace; import into an empty directory",
            dest_dir.display()
        );
    }
    std::fs::create_dir_all(dest_dir)?;
    std::fs::create_dir_all(dest_dir.join("blobs"))?;

    for (name, data) in entries {
        let target = dest_dir.join(import_path(&name)?);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, &data)?;
    }

    Ok(manifest)
}

/// Where a bundle entry goes in the project directory. Only project data is
/// accepted, so a bundle cannot plant a CA key or a plugin. `format::unpack`
/// has already rejected paths that leave the directory.
fn import_path(entry: &str) -> Result<&str> {
    match entry {
        DB_ENTRY => Ok(DB_ENTRY),
        AUDIT_ENTRY => Ok(AUDIT_FILE),
        _ if entry.starts_with(BLOB_PREFIX) => Ok(entry),
        _ => bail!("unexpected entry in bundle: `{entry}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_workspace(dir: &Path) -> ExportSpec {
        let db = rusqlite::Connection::open(dir.join("project.sqlite")).unwrap();
        artemis_history::schema::migrate(&db).unwrap();
        db.pragma_update(None, "journal_mode", "DELETE").unwrap();
        let store = BlobStore::open(dir.join("blobs")).unwrap();
        for (seq, body) in [vec![1u8, 2, 3, 4], vec![9u8; 50]].into_iter().enumerate() {
            let hash = store.put(&body.into()).unwrap().hash;
            db.execute(
                "INSERT INTO ws_frames (exchange_id, seq, ts, direction, opcode, fin, payload_blob)
                 VALUES ('x', ?1, 0, 's2c', 2, 1, ?2)",
                rusqlite::params![seq as i64, hash],
            )
            .unwrap();
        }
        std::fs::write(dir.join("artemis.audit.jsonl"), b"{\"tool\":\"x\"}\n").unwrap();
        ExportSpec {
            db_path: dir.join("project.sqlite"),
            blobs_dir: dir.join("blobs"),
            audit_path: Some(dir.join("artemis.audit.jsonl")),
            schema_version: 13,
            label: "engagement-x".into(),
        }
    }

    #[test]
    fn export_import_roundtrip_plain() {
        let src = tempfile::tempdir().unwrap();
        let spec = make_workspace(src.path());
        let out = src.path().join("bundle.artemis");
        let m = export(
            &spec,
            &out,
            &ExportOptions {
                include_audit: true,
                passphrase: None,
            },
        )
        .unwrap();
        assert!(!m.encrypted);
        assert_eq!(m.blob_count, 2);
        assert!(m.included_audit);

        let peek = read_manifest(&out).unwrap();
        assert_eq!(peek.schema_version, 13);
        assert_eq!(peek.label, "engagement-x");

        let dest = tempfile::tempdir().unwrap();
        let dpath = dest.path().join("ws");
        import(&out, &dpath, None).unwrap();
        assert_eq!(
            std::fs::read(dpath.join("project.sqlite")).unwrap(),
            std::fs::read(&spec.db_path).unwrap()
        );
        let hash = blake3::hash(&[1, 2, 3, 4]).to_hex().to_string();
        let restored = BlobStore::open(dpath.join("blobs")).unwrap();
        assert_eq!(
            restored.get(&hash).unwrap().as_deref(),
            Some(&[1, 2, 3, 4][..])
        );
        assert!(dpath.join(AUDIT_FILE).exists());
    }

    #[test]
    fn audit_excluded_when_not_requested() {
        let src = tempfile::tempdir().unwrap();
        let spec = make_workspace(src.path());
        let out = src.path().join("b.artemis");
        let m = export(&spec, &out, &ExportOptions::default()).unwrap();
        assert!(!m.included_audit);
        let dest = tempfile::tempdir().unwrap();
        import(&out, &dest.path().join("ws"), None).unwrap();
        assert!(!dest.path().join("ws").join(AUDIT_FILE).exists());
    }

    #[test]
    fn encrypted_roundtrip_and_wrong_passphrase() {
        let src = tempfile::tempdir().unwrap();
        let spec = make_workspace(src.path());
        let out = src.path().join("enc.artemis");
        let m = export(
            &spec,
            &out,
            &ExportOptions {
                include_audit: false,
                passphrase: Some("s3cret".into()),
            },
        )
        .unwrap();
        assert!(m.encrypted);
        // Manifest is still readable without the passphrase.
        assert_eq!(read_manifest(&out).unwrap().schema_version, 13);

        let dest = tempfile::tempdir().unwrap();
        assert!(
            import(&out, &dest.path().join("a"), None).is_err(),
            "needs passphrase"
        );
        assert!(import(&out, &dest.path().join("b"), Some("wrong")).is_err());
        import(&out, &dest.path().join("c"), Some("s3cret")).unwrap();
        assert!(dest.path().join("c").join("project.sqlite").exists());
    }

    #[test]
    fn encrypted_bundle_detects_manifest_tampering() {
        let src = tempfile::tempdir().unwrap();
        let spec = make_workspace(src.path());
        let out = src.path().join("enc.artemis");
        export(
            &spec,
            &out,
            &ExportOptions {
                include_audit: false,
                passphrase: Some("pw".into()),
            },
        )
        .unwrap();

        // Tamper a manifest field (the label) in place — the bundle stays a
        // valid file whose plaintext manifest still parses.
        let mut raw = std::fs::read(&out).unwrap();
        let needle = b"engagement-x";
        let pos = raw
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("label present in plaintext manifest");
        raw[pos] = b'X'; // "engagement-x" -> "Xngagement-x"
        std::fs::write(&out, &raw).unwrap();

        // The manifest still parses with the altered label ...
        let m = read_manifest(&out).unwrap();
        assert!(m.label.starts_with('X'), "label was tampered: {}", m.label);

        // ... but import fails: the manifest is bound as AEAD associated data,
        // so the tag check rejects the tampered header even with the right
        // passphrase.
        let dest = src.path().join("imp");
        let err = import(&out, &dest, Some("pw")).unwrap_err();
        assert!(
            err.to_string().contains("decryption failed"),
            "expected AEAD failure, got: {err}"
        );
    }

    #[test]
    fn refuses_import_over_existing_workspace() {
        let src = tempfile::tempdir().unwrap();
        let spec = make_workspace(src.path());
        let out = src.path().join("b.artemis");
        export(&spec, &out, &ExportOptions::default()).unwrap();
        let dest = tempfile::tempdir().unwrap();
        import(&out, dest.path(), None).unwrap();
        // Second import into the same dir must fail.
        assert!(import(&out, dest.path(), None).is_err());
    }

    #[test]
    fn rejects_non_bundle() {
        let src = tempfile::tempdir().unwrap();
        let bogus = src.path().join("x.artemis");
        std::fs::write(&bogus, b"not a bundle").unwrap();
        assert!(read_manifest(&bogus).is_err());
    }

    #[test]
    fn inflate_bounded_rejects_decompression_bomb() {
        // A highly compressible payload that inflates far past a tiny limit.
        let big = vec![0u8; 1024 * 1024]; // 1 MiB of zeros
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&big).unwrap();
        let compressed = gz.finish().unwrap();
        assert!(
            compressed.len() < big.len(),
            "sanity: the bomb payload must actually compress"
        );

        // Under a 64 KiB cap the 1 MiB inflate must error rather than OOM.
        let err = inflate_bounded(&compressed, 64 * 1024).unwrap_err();
        assert!(
            err.to_string().contains("inflated past"),
            "expected a bomb error, got: {err}"
        );

        // With a generous cap it inflates fully and faithfully.
        let out = inflate_bounded(&compressed, 4 * 1024 * 1024).unwrap();
        assert_eq!(out, big);
    }

    /// Write a bundle holding `entries`, with a manifest as written before
    /// `payload_bytes` existed plus `extra`.
    fn raw_bundle(path: &Path, extra: &str, entries: &[(&str, &[u8])]) {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        for (name, data) in entries {
            format::write_entry(&mut gz, name, data).unwrap();
        }
        let manifest = format!(
            "format_version = 1\nartemis_version = \"0.1.0\"\nschema_version = 13\n\
             created_unix = 1\nlabel = \"\"\nencrypted = false\nincluded_audit = true\n\
             db_bytes = 2\nblob_count = 0\nblob_bytes = 0\n{extra}"
        );
        write_bundle(path, &manifest, &gz.finish().unwrap()).unwrap();
    }

    #[test]
    fn import_rejects_bomb_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bomb.artemis");
        let ws = dir.path().join("ws");
        let big = vec![0u8; 8 * 1024 * 1024];
        raw_bundle(&bundle, "payload_bytes = 1024\n", &[(DB_ENTRY, &big)]);
        let err = import(&bundle, &ws, None).unwrap_err();
        assert!(err.to_string().contains("inflated past"), "got: {err}");
        assert!(!ws.exists());
    }

    #[test]
    fn imports_old_bundles() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("old.artemis");
        raw_bundle(
            &bundle,
            "",
            &[(DB_ENTRY, b"db"), ("blobs/flat", b"b"), (AUDIT_ENTRY, b"a")],
        );
        let ws = dir.path().join("ws");
        import(&bundle, &ws, None).unwrap();
        assert_eq!(std::fs::read(ws.join(DB_ENTRY)).unwrap(), b"db");
        assert_eq!(std::fs::read(ws.join("blobs/flat")).unwrap(), b"b");
        assert_eq!(std::fs::read(ws.join(AUDIT_FILE)).unwrap(), b"a");
    }

    #[test]
    fn refuses_entries_that_are_not_project_data() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bad.artemis");
        let ws = dir.path().join("ws");
        for name in [
            "artemis-ca.key.pem",
            "plugins/x/plugin.toml",
            "blobs/../../evil",
            "blobs/ab/cd/../../../../evil",
        ] {
            raw_bundle(&bundle, "", &[(DB_ENTRY, b"db"), (name, b"x")]);
            assert!(import(&bundle, &ws, None).is_err(), "{name} accepted");
            assert!(!ws.exists(), "{name}: nothing may be written");
        }
    }

    #[test]
    fn export_refuses_what_import_would_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let spec = make_workspace(dir.path());
        // Sparse: takes no disk space, and is never read.
        std::fs::File::create(spec.audit_path.as_ref().unwrap())
            .unwrap()
            .set_len(MAX_PAYLOAD)
            .unwrap();
        let out = dir.path().join("big.artemis");
        let opts = ExportOptions {
            include_audit: true,
            passphrase: None,
        };
        let err = export(&spec, &out, &opts).unwrap_err().to_string();
        assert!(err.contains("limited to 4 GiB"), "{err}");
        assert!(!out.exists());
    }
}
