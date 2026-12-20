//! The collaborator talks to the poll API over its **own** `reqwest` client,
//! deliberately *not* `SendEngine`: the collaborator domain is
//! infrastructure we own, not a scan target, so it must bypass the scope
//! gate (a scan scoped to `victim.test` must still be able to poll
//! `oast.example.net`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;

use crate::{
    CollabClient, CollabHealth, CollabMode, Correlator, FindingHint, Interaction, Payload,
};

/// Default correlation TTL for payloads minted by the client.
const DEFAULT_TTL: Duration = Duration::from_secs(600);

/// A [`CollabClient`] that polls a remote poll API over HTTPS.
pub struct PollClient {
    mode: CollabMode,
    /// OAST base domain used as the right-hand side of minted payloads.
    domain: String,
    /// Full poll endpoint URL.
    poll_url: String,
    /// Bearer token.
    token: String,
    http: reqwest::Client,
    correlator: Arc<Correlator>,
    cursor: Mutex<String>,
}

impl PollClient {
    /// Build a client for a [`CollabMode::Hosted`] or
    /// [`CollabMode::SelfHosted`] mode. Returns an error for
    /// [`CollabMode::LocalOnly`] (use [`LocalCollab`](crate::LocalCollab)).
    pub fn new(mode: CollabMode) -> Result<Self> {
        let (domain, poll_url, token) = match &mode {
            CollabMode::Hosted { base_url, token } => {
                let base = base_url.trim_end_matches('/');
                (domain_from_url(base), format!("{base}/poll"), token.clone())
            }
            CollabMode::SelfHosted {
                domain,
                poll_url,
                token,
            } => (domain.clone(), poll_url.clone(), token.clone()),
            CollabMode::LocalOnly => {
                return Err(anyhow!("PollClient does not support LocalOnly mode"))
            }
        };

        Ok(PollClient {
            mode,
            domain,
            poll_url,
            token,
            http: build_client(),
            correlator: Arc::new(Correlator::new()),
            cursor: Mutex::new(String::new()),
        })
    }

    /// The OAST base domain minted payloads resolve under.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Shared correlator — the scan driver registers `cid -> hint` here.
    pub fn correlator(&self) -> &Arc<Correlator> {
        &self.correlator
    }

    /// GET the poll endpoint at `cursor`, returning the decoded batch.
    async fn fetch(&self, cursor: &str) -> Result<Vec<Interaction>> {
        let resp = self
            .http
            .get(&self.poll_url)
            .query(&[("cursor", cursor)])
            .bearer_auth(&self.token)
            .send()
            .await
            .context("poll request failed")?;
        let status = resp.status();
        if !status.is_success() {
            return Err(anyhow!("poll API returned {status}"));
        }
        resp.json::<Vec<Interaction>>()
            .await
            .context("decoding poll response")
    }
}

#[async_trait]
impl CollabClient for PollClient {
    fn mode(&self) -> &CollabMode {
        &self.mode
    }

    fn generate(&self, hint: FindingHint) -> Payload {
        let payload = Payload::mint(&self.domain);
        self.correlator
            .register(payload.cid.clone(), hint, DEFAULT_TTL);
        payload
    }

    async fn poll(&self) -> Result<Vec<Interaction>> {
        let cursor = self.cursor.lock().expect("cursor mutex").clone();
        let batch = self.fetch(&cursor).await?;
        if let Some(last) = batch.last() {
            *self.cursor.lock().expect("cursor mutex") = last.id.clone();
        }
        Ok(batch)
    }

    async fn health(&self) -> CollabHealth {
        // A cheap reachability + auth probe: poll at a sentinel cursor that
        // returns nothing, so health never disturbs the real cursor.
        match self.fetch("~").await {
            Ok(_) => CollabHealth::Ok,
            Err(e) => CollabHealth::Degraded {
                reason: e.to_string(),
            },
        }
    }
}

/// Extract the host from a URL for use as the OAST domain.
/// `https://oast.example.net/x` → `oast.example.net`.
fn domain_from_url(url: &str) -> String {
    let no_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    no_scheme
        .split(['/', ':', '?', '#'])
        .next()
        .unwrap_or(no_scheme)
        .to_string()
}

/// Build the HTTP client, additionally trusting any CA bundle named by
/// `SSL_CERT_FILE` (enterprise TLS-intercepting proxies distribute their CA
/// this way). Mirrors the Copilot provider's `build_client`. In an ordinary
/// environment the var is unset and this is a no-op, and `reqwest` still
/// picks up `HTTPS_PROXY` from the environment on its own.
///
/// Redirects are disabled (`redirect::Policy::none()`): the poll client only
/// ever talks to its configured poll endpoint, so it must never follow a `3xx`
/// to some other (e.g. loopback / metadata) URL — that would re-validate
/// nothing and could be used to escape the intended destination.
fn build_client() -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none());
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        if let Ok(pem) = std::fs::read(&path) {
            if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&pem) {
                for c in certs {
                    builder = builder.add_root_certificate(c);
                }
            }
        }
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_selection_and_derived_fields() {
        let hosted = PollClient::new(CollabMode::Hosted {
            base_url: "https://oast.example.net/".into(),
            token: "t".into(),
        })
        .expect("hosted");
        assert_eq!(hosted.domain(), "oast.example.net");
        assert_eq!(hosted.poll_url, "https://oast.example.net/poll");
        assert!(matches!(hosted.mode(), CollabMode::Hosted { .. }));

        let self_hosted = PollClient::new(CollabMode::SelfHosted {
            domain: "oast.me".into(),
            poll_url: "https://oast.me/poll".into(),
            token: "t".into(),
        })
        .expect("self-hosted");
        assert_eq!(self_hosted.domain(), "oast.me");
        assert!(matches!(self_hosted.mode(), CollabMode::SelfHosted { .. }));

        assert!(PollClient::new(CollabMode::LocalOnly).is_err());
    }

    #[test]
    fn generated_payloads_use_the_domain_and_register() {
        let c = PollClient::new(CollabMode::SelfHosted {
            domain: "oast.me".into(),
            poll_url: "https://oast.me/poll".into(),
            token: "t".into(),
        })
        .unwrap();
        let p = c.generate(FindingHint::default());
        assert!(p.host.ends_with(".oast.me"));
        assert!(c.correlator().contains(&p.cid));
    }

    #[test]
    fn domain_parsing() {
        assert_eq!(domain_from_url("https://a.b.c/poll"), "a.b.c");
        assert_eq!(domain_from_url("https://a.b.c:8443"), "a.b.c");
        assert_eq!(domain_from_url("a.b.c"), "a.b.c");
    }

    #[tokio::test]
    async fn health_degraded_when_unreachable() {
        // Port 1 on loopback refuses instantly → Degraded, not a panic.
        let c = PollClient::new(CollabMode::SelfHosted {
            domain: "oast.me".into(),
            poll_url: "http://127.0.0.1:1/poll".into(),
            token: "t".into(),
        })
        .unwrap();
        assert!(matches!(c.health().await, CollabHealth::Degraded { .. }));
    }

    #[tokio::test]
    async fn poll_client_does_not_follow_redirects() {
        // A malicious poll server answering 302 → metadata/loopback must NOT be
        // followed; the client returns the 302 as-is (redirect::Policy::none).
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Accept one connection and reply 302. If the client followed the
            // redirect it would open a *second* connection (never accepted).
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/\r\nContent-Length: 0\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
        });

        let client = build_client();
        let resp = client
            .get(format!("http://{addr}/poll"))
            .send()
            .await
            .expect("the 302 should be returned, not followed");
        assert_eq!(resp.status().as_u16(), 302, "redirect must NOT be followed");
        assert_eq!(
            resp.headers().get("location").unwrap(),
            "http://169.254.169.254/latest/"
        );
        server.await.unwrap();
    }
}
