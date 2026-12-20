//! On-disk container layout, a flat list of `(path, bytes)` entries:
//!
//! ```text
//! repeat until EOF:
//!   u32  path_len        (little-endian)
//!   u8[] path            (UTF-8, relative, forward slashes)
//!   u64  data_len        (little-endian)
//!   u8[] data
//! ```

use anyhow::{anyhow, bail, Result};
use std::io::Write;

/// Append one entry to a container.
pub fn write_entry(out: &mut impl Write, path: &str, data: &[u8]) -> std::io::Result<()> {
    out.write_all(&(path.len() as u32).to_le_bytes())?;
    out.write_all(path.as_bytes())?;
    out.write_all(&(data.len() as u64).to_le_bytes())?;
    out.write_all(data)
}

/// Bytes an entry with `data_len` bytes of data takes up in a container.
pub fn entry_size(path: &str, data_len: u64) -> u64 {
    4 + path.len() as u64 + 8 + data_len
}

/// Parse the flat container form back into entries. Rejects malformed/truncated
/// input and absolute or `..`-containing paths (path-traversal guard for
/// import).
pub fn unpack(mut buf: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut entries = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 4 {
            bail!("truncated container: missing path length");
        }
        let path_len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
        buf = &buf[4..];
        if path_len > buf.len() {
            bail!("truncated container: path length {path_len} exceeds remaining bytes");
        }
        let path = std::str::from_utf8(&buf[..path_len])
            .map_err(|_| anyhow!("non-UTF8 path in container"))?
            .to_string();
        buf = &buf[path_len..];
        if buf.len() < 8 {
            bail!("truncated container: missing data length for `{path}`");
        }
        let data_len = u64::from_le_bytes(buf[..8].try_into().unwrap()) as usize;
        buf = &buf[8..];
        if data_len > buf.len() {
            bail!(
                "truncated container: data length {data_len} exceeds remaining bytes for `{path}`"
            );
        }
        let data = buf[..data_len].to_vec();
        buf = &buf[data_len..];

        validate_entry_path(&path)?;
        entries.push((path, data));
    }
    Ok(entries)
}

/// Accept only plain relative paths with forward slashes, at any depth, so a
/// malicious bundle cannot write outside the destination directory.
pub fn validate_entry_path(path: &str) -> Result<()> {
    if path.is_empty() {
        bail!("empty entry path");
    }
    if path.starts_with('/') || path.starts_with('\\') {
        bail!("absolute entry path not allowed: `{path}`");
    }
    if path.contains(':') {
        bail!("drive/prefix in entry path not allowed: `{path}`");
    }
    if path.contains(['\\', '\0']) {
        bail!("invalid character in entry path: `{path}`");
    }
    if path.split('/').any(|seg| matches!(seg, "" | "." | "..")) {
        bail!("empty, `.` or `..` segment in entry path not allowed: `{path}`");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, data) in entries {
            let before = out.len() as u64;
            write_entry(&mut out, path, data).unwrap();
            let written = out.len() as u64 - before;
            assert_eq!(written, entry_size(path, data.len() as u64));
        }
        out
    }

    #[test]
    fn pack_unpack_roundtrip() {
        let entries = vec![
            ("manifest.toml".to_string(), b"version=1".to_vec()),
            ("blobs/abc".to_string(), vec![0u8, 1, 2, 255]),
            ("db.sqlite".to_string(), vec![42; 1000]),
        ];
        let packed = pack(&entries);
        let out = unpack(&packed).unwrap();
        assert_eq!(entries, out);
    }

    #[test]
    fn rejects_traversal_paths() {
        assert!(validate_entry_path("../etc/passwd").is_err());
        assert!(validate_entry_path("/etc/passwd").is_err());
        assert!(validate_entry_path("a/../../b").is_err());
        assert!(validate_entry_path("C:\\x").is_err());
        assert!(validate_entry_path("blobs/ab/cd/../../../../x").is_err());
        assert!(validate_entry_path("blobs\\..\\..\\x").is_err());
        assert!(validate_entry_path("blobs//x").is_err());
        assert!(validate_entry_path("blobs/./x").is_err());
        assert!(validate_entry_path("blobs/ok").is_ok());
        assert!(validate_entry_path("blobs/ab/cd/ok.zst").is_ok());
    }

    #[test]
    fn rejects_truncated() {
        assert!(unpack(&[0, 0, 0]).is_err());
        let mut packed = pack(&[("x".into(), vec![1, 2, 3])]);
        packed.truncate(packed.len() - 1);
        assert!(unpack(&packed).is_err());
    }
}
