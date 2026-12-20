//! Outbound side of MITM: connect to the real server with TLS.
//!
//! We deliberately install a **permissive** cert verifier (`AcceptAny`)
//! for this connection. The user has explicitly authorised MITM by
//! installing the Artemis root CA; at the inbound side we present a
//! freshly-minted leaf cert that chains back to that root. At the
//! outbound side (this file), we want to *observe* whatever the real
//! server sent — its SANs, its cert chain, its ALPN offer — so we can
//! mirror that information into the minted leaf. Blocking on cert
//! validity here would just duplicate the client's own check and
//! reject any server with an expired or misconfigured cert that the
//! client might otherwise have accepted.
//!
//! This permissiveness is scoped to the single TLS connection *we*
//! open to upstream. The client still validates its side against our
//! leaf + root, which is the signal that matters.

use crate::exchange::{bare_host, Target};
use anyhow::{anyhow, Context, Result};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// A permissive client config for the upstream connection — we want to *see*
/// what real servers offer (CT pins etc.) and to mirror SAN into the leaf.
/// The user explicitly authorized MITM by installing the CA. `alpn` lets the
/// caller pick which protocols to advertise (e.g. `&[b"http/1.1"]` for the
/// h1 path, or `&[b"h2", b"http/1.1"]` from the h2 path so we can speak h2
/// to h2-only origins like the test target's :4444).
fn upstream_client_config(alpn: &[&[u8]]) -> Arc<ClientConfig> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAny;
    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::ED25519,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
            ]
        }
    }

    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(cfg)
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub(crate) type BoxedIo = Box<dyn Io>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Connect to a server, with TLS if the target uses it. `alpn` lists the
/// protocols the caller can speak; returns whether `h2` was negotiated.
pub(crate) async fn connect(target: &Target, alpn: &[&[u8]]) -> Result<(BoxedIo, bool)> {
    let address = format!("{}:{}", target.host, target.port);
    let tcp = timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((bare_host(&target.host), target.port)),
    )
    .await
    .map_err(|_| anyhow!("timed out"))
    .and_then(|r| Ok(r?))
    .with_context(|| format!("could not connect to {address}"))?;
    tcp.set_nodelay(true).ok();
    if !target.tls {
        return Ok((Box::new(tcp), false));
    }
    let server_name = ServerName::try_from(bare_host(&target.server_name).to_string())?;
    let connector = TlsConnector::from(upstream_client_config(alpn));
    let tls = timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| anyhow!("timed out"))
        .and_then(|r| Ok(r?))
        .with_context(|| format!("TLS handshake with {address} failed"))?;
    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    Ok((Box::new(tls), h2))
}
