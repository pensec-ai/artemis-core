//! Root CA management + leaf certificate minting for the MITM proxy.
//!
//! - Root persisted across runs (mkcert formula).
//! - ECDSA P-256 leaves, 390-day validity (under Apple's 397d cap), SAN-mirrored
//!   from the requested SNI.
//! - moka LRU keyed by SNI host (~1.5 KB/entry).

use anyhow::{Context, Result};
use moka::future::Cache;
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;

const CA_CERT_FILE: &str = "artemis-ca.pem";
const CA_KEY_FILE: &str = "artemis-ca.key.pem";

/// A live root CA loaded from disk (or generated and persisted).
pub struct RootCa {
    cert_pem: String,
    cert: Certificate,
    key_pair: KeyPair,
}

impl RootCa {
    /// Load CA from `data_dir` or generate a new one and persist.
    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        create_data_dir(data_dir).with_context(|| format!("create {:?}", data_dir))?;
        let cert_path = data_dir.join(CA_CERT_FILE);
        let key_path = data_dir.join(CA_KEY_FILE);

        if cert_path.exists() && key_path.exists() {
            let cert_pem = std::fs::read_to_string(&cert_path)?;
            // Earlier versions wrote the key with default permissions.
            restrict_to_owner(&key_path);
            let key_pem = std::fs::read_to_string(&key_path)?;
            let key_pair = KeyPair::from_pem(&key_pem).context("parse CA key")?;
            let params =
                CertificateParams::from_ca_cert_pem(&cert_pem).context("parse CA cert PEM")?;
            let cert = params.self_signed(&key_pair).context("re-issue CA cert")?;
            tracing::info!(?cert_path, "loaded existing root CA");
            Ok(Self {
                cert_pem,
                cert,
                key_pair,
            })
        } else {
            let (cert_pem, key_pem, cert, key_pair) = generate_root()?;
            std::fs::write(&cert_path, &cert_pem)?;
            write_private(&key_path, &key_pem)?;
            tracing::info!(?cert_path, "generated new root CA");
            Ok(Self {
                cert_pem,
                cert,
                key_pair,
            })
        }
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// DER-encoded form of the persisted root CA cert. Used to attach the
    /// root to leaf chains so Chrome's `--ignore-certificate-errors-spki-list`
    /// bypass can compute the root SPKI from the bytes the client received
    /// — when the chain is leaf-only, Chrome only sees the leaf's SPKI and
    /// the bypass never matches, surfacing as `CertificateUnknown` from the
    /// client.
    pub fn cert_der(&self) -> CertificateDer<'static> {
        let bytes = pem_to_der(&self.cert_pem).unwrap_or_default();
        CertificateDer::from(bytes)
    }

    /// Base64-encoded SHA-256 of the root CA's SubjectPublicKeyInfo (SPKI).
    /// This is the fingerprint Chromium expects in
    /// `--ignore-certificate-errors-spki-list=<spki>` — the flag tells the
    /// browser to bypass cert errors *only* for certs chained to a root with
    /// this exact SPKI. Scoped to our CA, no OS trust-store install needed.
    pub fn spki_sha256_b64(&self) -> String {
        spki_sha256_b64(&self.cert_pem).unwrap_or_default()
    }
}

/// Create the data directory, readable only by its owner. An existing
/// directory keeps its permissions.
pub fn create_data_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Write a file that is never readable by other users, not even briefly.
fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    let mut options = std::fs::File::options();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    // The mode above only applies to a new file.
    restrict_to_owner(path);
    file.write_all(contents.as_bytes())
}

/// Remove other users' access to a file. Failure is only logged, so a data
/// directory on a filesystem without permissions still opens.
#[cfg(unix)]
fn restrict_to_owner(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)) {
        tracing::warn!(error = %e, ?path, "could not restrict file permissions");
    }
}

#[cfg(not(unix))]
fn restrict_to_owner(_path: &Path) {}

fn spki_sha256_b64(cert_pem: &str) -> Option<String> {
    use base64::engine::{general_purpose::STANDARD, Engine as _};
    use sha2::{Digest, Sha256};

    // Pull the first PEM block out of the file (we write only the cert).
    let der = pem_to_der(cert_pem)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&der).ok()?;
    // `subject_pki.raw` is the full SubjectPublicKeyInfo TLV (algorithm id +
    // bit string). Hash that — that's what Chromium's SPKI matcher does.
    let hash = Sha256::digest(parsed.tbs_certificate.subject_pki.raw);
    Some(STANDARD.encode(hash))
}

fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    use base64::engine::{general_purpose::STANDARD, Engine as _};
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN") {
            in_block = true;
            continue;
        }
        if l.starts_with("-----END") {
            break;
        }
        if in_block {
            b64.push_str(l);
        }
    }
    STANDARD.decode(b64).ok()
}

#[cfg(test)]
mod root_ca_tests {
    use super::*;

    #[test]
    fn spki_sha256_b64_is_44_char_base64_for_a_real_ca() {
        let dir = tempfile::tempdir().unwrap();
        let ca = RootCa::load_or_create(dir.path()).unwrap();
        let spki = ca.spki_sha256_b64();
        // SHA-256 → 32 bytes → 44 chars base64 with padding (43 + `=`).
        assert_eq!(spki.len(), 44, "got {spki:?}");
        // Stable across calls.
        assert_eq!(spki, ca.spki_sha256_b64());
        // Stable across reloads from the same data dir.
        let ca2 = RootCa::load_or_create(dir.path()).unwrap();
        assert_eq!(spki, ca2.spki_sha256_b64());
    }

    #[test]
    fn spki_differs_per_distinct_ca() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let ca_a = RootCa::load_or_create(a.path()).unwrap();
        let ca_b = RootCa::load_or_create(b.path()).unwrap();
        assert_ne!(ca_a.spki_sha256_b64(), ca_b.spki_sha256_b64());
    }

    #[cfg(unix)]
    #[test]
    fn the_private_key_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("data");
        RootCa::load_or_create(&dir).unwrap();
        let key = dir.join(CA_KEY_FILE);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&key), 0o600);

        // A key written by an earlier version is tightened on load, unchanged.
        let pem = std::fs::read(&key).unwrap();
        std::fs::set_permissions(&key, PermissionsExt::from_mode(0o644)).unwrap();
        RootCa::load_or_create(&dir).unwrap();
        assert_eq!(mode(&key), 0o600);
        assert_eq!(std::fs::read(&key).unwrap(), pem);
    }

    #[tokio::test]
    async fn leaf_chain_includes_root_so_chrome_spki_bypass_can_match() {
        // Regression: when the chain we present to the client is leaf-only,
        // Chrome can't compute the root's SPKI from the wire bytes, so the
        // `--ignore-certificate-errors-spki-list` bypass never matches and
        // the client aborts with `CertificateUnknown`.
        use base64::engine::{general_purpose::STANDARD, Engine as _};
        use sha2::{Digest, Sha256};

        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(RootCa::load_or_create(dir.path()).unwrap());
        let advertised_spki = ca.spki_sha256_b64();
        let minter = LeafMinter::new(ca.clone());
        let leaf = minter.for_host("localhost").await.unwrap();

        assert!(
            leaf.chain.len() >= 2,
            "chain must include the root: got {} cert(s)",
            leaf.chain.len()
        );

        // At least one cert in the chain must hash to the SPKI we tell
        // Chromium to bypass on. The naive way (just hashing the raw cert
        // bytes) is wrong — SPKI is the SubjectPublicKeyInfo TLV, not the
        // whole cert. Re-parse to extract that field for each cert.
        let mut found = false;
        for cert_der in leaf.chain.iter() {
            let (_, parsed) = x509_parser::parse_x509_certificate(cert_der.as_ref()).unwrap();
            let h = Sha256::digest(parsed.tbs_certificate.subject_pki.raw);
            if STANDARD.encode(h) == advertised_spki {
                found = true;
                break;
            }
        }
        assert!(
            found,
            "no cert in the presented chain has the SPKI we advertise via spki_sha256_b64; \
             Chrome's --ignore-certificate-errors-spki-list bypass would never match"
        );
    }
}

fn generate_root() -> Result<(String, String, Certificate, KeyPair)> {
    let mut params = CertificateParams::new(Vec::new())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Artemis Local Root CA");
    dn.push(DnType::OrganizationName, "Artemis");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = OffsetDateTime::now_utc() - Duration::from_secs(60 * 60 * 24);
    params.not_after = OffsetDateTime::now_utc() + Duration::from_secs(60 * 60 * 24 * 365 * 10);

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    Ok((cert_pem, key_pem, cert, key_pair))
}

/// Cached entry for a host: a rustls-ready cert chain + private key.
#[derive(Clone)]
pub struct LeafEntry {
    pub chain: Arc<Vec<CertificateDer<'static>>>,
    pub key: Arc<PrivateKeyDer<'static>>,
}

/// Mints (and caches) leaf certificates signed by the root CA. Cache key is
/// the SNI host the client requested.
pub struct LeafMinter {
    root: Arc<RootCa>,
    cache: Cache<String, LeafEntry>,
    /// Minting is CPU-bound; serialise minting per-host with a lock to avoid
    /// thundering-herd CPU spikes when 100 clients hit a fresh host.
    mint_lock: Mutex<()>,
}

impl LeafMinter {
    pub fn new(root: Arc<RootCa>) -> Self {
        Self {
            root,
            cache: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(Duration::from_secs(60 * 60 * 12))
                .build(),
            mint_lock: Mutex::new(()),
        }
    }

    pub async fn for_host(&self, sni: &str) -> Result<LeafEntry> {
        if let Some(hit) = self.cache.get(sni).await {
            return Ok(hit);
        }
        // Serialise CPU-bound minting; drop the guard before any await so the
        // future stays Send (parking_lot guards aren't Send by design).
        let entry = {
            let _guard = self.mint_lock.lock();
            self.mint(sni)?
        };
        self.cache.insert(sni.to_string(), entry.clone()).await;
        Ok(entry)
    }

    fn mint(&self, sni: &str) -> Result<LeafEntry> {
        let mut params = CertificateParams::new(vec![sni.to_string()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, sni);
        params.distinguished_name = dn;
        params
            .subject_alt_names
            .push(SanType::DnsName(sni.try_into()?));
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.not_before = OffsetDateTime::now_utc() - Duration::from_secs(60 * 60 * 24);
        // Apple hard limit: 397 days. Stay safely below.
        params.not_after = OffsetDateTime::now_utc() + Duration::from_secs(60 * 60 * 24 * 390);

        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = params.signed_by(&key_pair, &self.root.cert, &self.root.key_pair)?;

        let der = cert.der().clone();
        let key_der: PrivatePkcs8KeyDer<'static> =
            PrivatePkcs8KeyDer::from(key_pair.serialize_der());
        // Include the root cert in the chain we present to clients.
        // Chrome's `--ignore-certificate-errors-spki-list` matches against
        // SPKIs of certs *received* on the wire — without the root attached
        // here, Chrome only sees the leaf's SPKI, the flag never matches,
        // and the client aborts with a `CertificateUnknown` alert.
        Ok(LeafEntry {
            chain: Arc::new(vec![der, self.root.cert_der()]),
            key: Arc::new(PrivateKeyDer::Pkcs8(key_der)),
        })
    }
}

/// Convenience: default location for the CA on disk.
pub fn default_data_dir() -> PathBuf {
    if let Some(home) = dirs_data_dir() {
        home.join("artemis")
    } else {
        PathBuf::from(".artemis-data")
    }
}

fn dirs_data_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    }
}
