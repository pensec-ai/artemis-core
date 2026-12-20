//! Integration tests for the active checks.
//!
//! Each check is proven twice: it must FIRE against a deliberately vulnerable
//! endpoint and stay SILENT against a safe one that handles the same input
//! correctly. The target is a hermetic in-process hyper HTTP/1.1 server bound
//! to `127.0.0.1:0`, so the suite needs no network and no external fixtures.
//!
//! Each check runs through the real [`ActiveDriver`] against a temp on-disk
//! SQLite [`FindingStore`] (the driver's only way to surface a finding), so
//! these tests exercise the whole active path end to end: insertion-point
//! enumeration, payload mutation, the scope-gated send engine, the response
//! judgement, and finding consolidation.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use std::time::Duration;

use artemis_collaborator::{CollabStore, LocalCollab};
use artemis_history::{FindingFilter, FindingStore, IngestActor};
use artemis_scanner::{
    ActiveCheck, ActiveDriver, ActiveRegistry, Finding, OastConfig, ScanConfig, ScanReport,
    ScanTarget,
};
use artemis_scanner_checks::active;
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};

// ---------------------------------------------------------------------------
// Fixture server
// ---------------------------------------------------------------------------

/// Start the in-process fixture server on an ephemeral port and return its
/// address. The accept loop runs for the lifetime of the test process.
async fn start_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let io = hyper_util::rt::TokioIo::new(stream);
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, hyper::service::service_fn(handle))
                    .await;
            });
        }
    });
    addr
}

/// Route a request to the matching vulnerable or safe handler. All responses
/// carry a non-empty body so `Content-Length` is always present, which lets the
/// send engine read each response to completion without waiting on a timeout.
async fn handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let xfh = hval(&parts.headers, "x-forwarded-host");
    let host_hdr = hval(&parts.headers, "host");
    let body_bytes = body
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
    let q = query_param(&query, primary_param(&path));
    Ok(match path.as_str() {
        "/xss" => html(&format!("<html><body><div>{q}</div></body></html>")),
        "/xss-safe" => html(&format!(
            "<html><body><div>{}</div></body></html>",
            html_escape(&q)
        )),

        "/sqli" if q.contains('\'') => text(
            "500 Internal Server Error\nYou have an error in your SQL syntax; check the manual",
        ),
        "/sqli" | "/sqli-safe" => text("ok: lookup complete, 1 row"),

        // Boolean-based: baseline and the TRUE tautology return the row; only
        // the FALSE contradiction (`'1'='2`) collapses the result set.
        "/bsqli" if q.contains("'1'='2") => text("No results found."),
        "/bsqli" => text(ROW_BODY),
        "/bsqli-safe" => text(ROW_BODY),

        "/read" if q.contains("etc/passwd") => text(
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
        ),
        "/read" | "/read-safe" => text("# fixed config file\nkey=value\n"),

        // Command injection: a shell metacharacter plus the arithmetic marker
        // yields the *evaluated* output (49); the safe route echoes literally.
        "/ping" if has_metachar(&q) && q.contains("artcmd$((7*7))") => {
            text("PING output:\nartcmd49\n1 packets transmitted")
        }
        "/ping" => text(&format!("PING output for host: {q}")),
        "/ping-safe" => text(&format!("PING output for host: {}", shell_quote(&q))),

        "/go" => redirect(&q),
        "/go-safe" => redirect("/home"),

        // Template injection: the vulnerable route renders the value as template
        // source (so `{{7*7}}` collapses to `49`); the safe route echoes it.
        "/ssti" => html(&format!("<p>{}</p>", ssti_eval(&q))),
        "/ssti-safe" => html(&format!("<p>{}</p>", html_escape(&q))),

        // SSRF: the vulnerable route "fetches" the URL and returns the body of
        // the cloud metadata service when pointed at it; the safe route refuses.
        "/fetch" if q.contains("169.254.169.254") => {
            text("ami-id\nami-launch-index\ninstance-id\niam/security-credentials/\n")
        }
        "/fetch" | "/fetch-safe" => text("fetch blocked: host not in allow-list"),

        // Blind/OOB SSRF: the vulnerable route issues a *server-side* GET to the
        // attacker-supplied URL and discards the body (no response signature),
        // simulating a webhook/previewer sink. The safe route never calls out.
        "/ssrf-blind" => {
            server_side_fetch(&q).await;
            text("ok: request accepted")
        }
        "/ssrf-blind-safe" => text("ok: request accepted"),

        // CRLF: the vulnerable route reflects the value into the response header
        // block, honouring an embedded newline as a header separator; the safe
        // route strips CR/LF first.
        "/crlf" => crlf_reflect(&q),
        "/crlf-safe" => crlf_safe(&q),

        // Time-based SQLi: the vulnerable route sleeps ~5s when a SQL delay
        // function is present; the safe route never sleeps.
        "/time-sqli" if sql_sleeps(&q) => {
            tokio::time::sleep(Duration::from_secs(5)).await;
            text(ROW_BODY)
        }
        "/time-sqli" | "/time-sqli-safe" => text(ROW_BODY),

        // Time-based cmdi: the vulnerable route sleeps ~5s when a shell `sleep`
        // reaches it behind a metacharacter; the safe route never sleeps.
        "/time-cmdi" if has_metachar(&q) && q.contains("sleep 5") => {
            tokio::time::sleep(Duration::from_secs(5)).await;
            text("pong\n")
        }
        "/time-cmdi" | "/time-cmdi-safe" => text("pong\n"),

        // NoSQL injection (boolean-differential): a false MongoDB condition
        // collapses the result set; a true one tracks the baseline.
        "/nosql" if nosql_false(&q) => text("No results found."),
        "/nosql" | "/nosql-safe" => text(ROW_BODY),

        // LDAP injection (error-signature): an unbalanced filter metacharacter
        // provokes a directory error.
        "/ldap" if q.contains(")(|(") => text(
            "500 Internal Server Error\njavax.naming.NamingException: [LDAP: error code 4 - Bad search filter]",
        ),
        "/ldap" | "/ldap-safe" => text(ROW_BODY),

        // XPath injection (boolean-differential): a false XPath predicate empties
        // the node-set; a true one tracks the baseline.
        "/xpath" if xpath_false(&q) => text("No match."),
        "/xpath" | "/xpath-safe" => text(ROW_BODY),

        // GraphQL: the "enabled" endpoint answers introspection with a schema
        // document; the "disabled" one refuses. Conventional candidate paths
        // (/graphql, …) fall through to 404 (no schema).
        "/gql-enabled" => json_body(
            r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}"#,
        ),
        "/gql-disabled" => json_body(r#"{"errors":[{"message":"GraphQL introspection is not allowed"}]}"#),

        // XXE in-band: a `file:///etc/passwd` external entity is expanded into the
        // response; the safe route never resolves entities.
        "/xxe" if body_str.contains("file:///etc/passwd") => {
            text("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
        }
        "/xxe" | "/xxe-safe" => text("ok: xml received"),

        // XXE out-of-band: the vulnerable route resolves an `http://` SYSTEM
        // entity (server-side fetch), discarding the body; the safe route never
        // calls out.
        "/xxe-oob" => {
            if let Some(u) = first_http_url(&body_str) {
                server_side_fetch(&u).await;
            }
            text("ok: xml received")
        }
        "/xxe-oob-safe" => text("ok: xml received"),

        // Blind cmdi: the vulnerable route "executes" a shelled-out curl by
        // issuing a server-side GET to the URL in the command; the safe route
        // never does.
        "/cmdi-blind" => {
            if let Some(u) = first_http_url(&q) {
                server_side_fetch(&u).await;
            }
            text("ok: pinged")
        }
        "/cmdi-blind-safe" => text("ok: pinged"),

        // Host-header injection: the vulnerable route builds a password-reset
        // link from X-Forwarded-Host (or Host); the safe route uses a fixed
        // canonical host.
        "/reset" => {
            let h = if !xfh.is_empty() { xfh } else { host_hdr };
            html(&format!("<a href=\"https://{h}/reset?token=abc\">reset your password</a>"))
        }
        "/reset-safe" => html("<a href=\"https://canonical.example/reset?token=abc\">reset</a>"),

        // JWT: the vulnerable verifier accepts `alg:none` and HS256 signed with
        // the weak secret "secret"; the safe verifier rejects `alg:none` and only
        // accepts HS256 under a strong secret no common-secret list would guess.
        "/jwt" => jwt_resp(jwt_verify(&q, b"secret", true)),
        "/jwt-safe" => jwt_resp(jwt_verify(&q, JWT_STRONG_SECRET, false)),

        // Reflectors: write the query value and request body back without acting
        // on either.
        "/echo-html" => html(&format!("<p>{q}</p><pre>{body_str}</pre>")),
        "/echo-text" => text(&format!("got {q} {body_str}")),
        "/echo-json" => json_body(&serde_json::json!({"q": q, "body": body_str}).to_string()),
        "/echo-json-go" => json_body(
            &serde_json::json!({"q": q, "body": body_str})
                .to_string()
                .replace('&', "\\u0026"),
        ),
        // Escapes markup but not quotes, so `&&` grows and `||` does not.
        "/echo-escaped" => html(&format!(
            "<p>{}</p>",
            format!("{q}{body_str}")
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        )),
        "/echo-untyped" => Response::new(Full::new(Bytes::from(format!("<p>{q}</p>")))),
        "/echo-unquoted" => text(&format!("got {}", q.replace(['\'', '"'], ""))),
        // Sends the value only in `Location`, with an empty body.
        "/echo-location" => bare_redirect(&q),
        "/login-redirect" => bare_redirect(&format!("/login?next={q}")),

        // Vulnerable routes that also echo the payload.
        "/sqli-echo" if q.contains(['\'', '"']) => text(&format!(
            "You have an error in your SQL syntax; near \"{q}\" at line 1"
        )),
        "/sqli-echo" => text(&format!("user-{q}")),
        "/fetch-echo" if q.contains("169.254.169.254") => {
            text(&format!("fetched {q}:\nami-id\nami-launch-index\n"))
        }
        "/fetch-echo" => text(&format!("fetched {q}")),
        "/fetch-gcp" if q.contains("metadata.google.internal") => html(
            "Your client does not have permission to get URL <code>/computeMetadata/v1/</code> \
             from this server. Missing Metadata-Flavor:Google header.",
        ),
        "/fetch-gcp" => text("fetch failed"),
        "/nosql-echo" if q.contains("$where") => {
            text(&format!("query {q} failed: MongoServerError: bad query"))
        }
        "/nosql-message" if q.contains("$where") => {
            text(&format!("query {q} failed: unknown top level operator: $where"))
        }
        "/nosql-echo" | "/nosql-message" => text(&format!("query {q}")),

        _ => Response::builder()
            .status(404)
            .body(Full::new(Bytes::from_static(b"not found\n")))
            .unwrap(),
    })
}

/// A body long enough that its absence is unambiguous to the differential check.
const ROW_BODY: &str =
    "id=42 name=widget description=the-canonical-widget color=blue stock=128 price=19.99 \
     sku=WIDGET-0042 category=hardware supplier=acme warehouse=west status=available";

fn html(body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(200)
        .header("content-type", "text/html; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

fn text(body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(200)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

fn redirect(location: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(302)
        .header("location", location)
        .body(Full::new(Bytes::from_static(b"redirecting\n")))
        .unwrap()
}

/// A 302 with an empty body; values that cannot form a header get a 400.
fn bare_redirect(location: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(302)
        .header("location", location)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| {
            Response::builder()
                .status(400)
                .body(Full::new(Bytes::from_static(b"bad request\n")))
                .unwrap()
        })
}

/// Render the value as if it were template source: collapse the arithmetic
/// probes the SSTI check sends to their evaluated result.
fn ssti_eval(value: &str) -> String {
    value
        .replace("{{7*7}}", "49")
        .replace("${7*7}", "49")
        .replace("#{7*7}", "49")
        .replace("<%= 7*7 %>", "49")
}

/// Vulnerable CRLF sink: reflect the value into response headers, treating an
/// embedded `CRLF` as a header boundary (the first line becomes a cookie, any
/// following `Name: value` lines become real headers).
fn crlf_reflect(value: &str) -> Response<Full<Bytes>> {
    let mut builder = Response::builder().status(200);
    for (i, part) in value.split("\r\n").enumerate() {
        if i == 0 {
            builder = builder.header("set-cookie", format!("lang={part}"));
        } else if let Some((name, val)) = part.split_once(": ") {
            builder = builder.header(name.trim(), val.trim());
        }
    }
    builder
        .body(Full::new(Bytes::from_static(b"ok\n")))
        .unwrap()
}

/// Safe CRLF sink: strip CR/LF before placing the value into a header, so an
/// injected newline cannot start a new header.
fn crlf_safe(value: &str) -> Response<Full<Bytes>> {
    let sanitized = value.replace(['\r', '\n'], "");
    Response::builder()
        .status(200)
        .header("set-cookie", format!("lang={sanitized}"))
        .body(Full::new(Bytes::from_static(b"ok\n")))
        .unwrap()
}

/// The query parameter each endpoint reads.
fn primary_param(path: &str) -> &'static str {
    match path {
        "/read" | "/read-safe" => "file",
        "/ping" | "/ping-safe" => "host",
        "/go" | "/go-safe" => "next",
        "/sqli" | "/sqli-safe" | "/bsqli" | "/bsqli-safe" => "id",
        "/ssti" | "/ssti-safe" => "name",
        "/fetch" | "/fetch-safe" => "url",
        "/ssrf-blind" | "/ssrf-blind-safe" => "url",
        "/crlf" | "/crlf-safe" => "lang",
        "/time-sqli" | "/time-sqli-safe" | "/nosql" | "/nosql-safe" | "/ldap" | "/ldap-safe"
        | "/xpath" | "/xpath-safe" => "id",
        "/time-cmdi" | "/time-cmdi-safe" => "host",
        "/cmdi-blind" | "/cmdi-blind-safe" => "url",
        "/jwt" | "/jwt-safe" => "token",
        "/sqli-echo" | "/nosql-echo" | "/nosql-message" => "id",
        "/fetch-echo" | "/fetch-gcp" => "url",
        _ => "q",
    }
}

/// Simulate a server-side SSRF fetch: parse a plain `http://host:port/path`
/// URL and issue a raw GET to it, discarding the body. Used by the blind-SSRF
/// fixture so the request reaches the collaborator's loopback listener. Bad /
/// non-http URLs are ignored (no call-out).
async fn server_side_fetch(url: &str) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(rest) = url.strip_prefix("http://") else {
        return;
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a.to_string(), format!("/{p}")),
        None => (rest.to_string(), "/".to_string()),
    };
    if let Ok(mut stream) = tokio::net::TcpStream::connect(&authority).await {
        let req = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(req.as_bytes()).await;
        let _ = stream.flush().await;
        // Read a little so the listener records the request before we drop it.
        let mut buf = [0u8; 256];
        let _ = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await;
    }
}

/// Decode the named parameter out of a raw query string.
fn query_param(query: &str, name: &str) -> String {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return pct_decode(v);
            }
        }
    }
    String::new()
}

/// Minimal percent-decoder (handles `%XX` and `+`), enough for our payloads.
fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(b) => {
                    out.push(b);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn has_metachar(s: &str) -> bool {
    s.contains(';') || s.contains('|') || s.contains('`') || s.contains('&') || s.contains('$')
}

/// The safe command endpoint neutralises shell metacharacters before echoing.
fn shell_quote(s: &str) -> String {
    s.replace([';', '|', '`', '$'], "")
}

/// A response with an `application/json` content type.
fn json_body(body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

/// The value of a request header, lossily decoded, or empty.
fn hval(headers: &hyper::HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Whether a value carries a SQL time-delay function (the oracle the time-based
/// SQLi fixture sleeps on).
fn sql_sleeps(s: &str) -> bool {
    let u = s.to_ascii_uppercase();
    u.contains("SLEEP(5)") || u.contains("PG_SLEEP(5)") || u.contains("WAITFOR DELAY")
}

/// A false MongoDB condition (the NoSQL boolean fixture collapses on these).
fn nosql_false(s: &str) -> bool {
    s.contains("'1'=='2") || s.contains("\"1\"==\"2") || s.contains("return false")
}

/// A false XPath predicate (the XPath boolean fixture empties on these).
fn xpath_false(s: &str) -> bool {
    s.contains("'1'='2") || s.contains("'a'='b")
}

/// Extract the first `http://…` URL from a string, stopping at the first byte
/// that cannot be part of a URL (whitespace, quote, bracket, backtick, `<`).
fn first_http_url(s: &str) -> Option<String> {
    let start = s.find("http://")?;
    let rest = &s[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ')' | '<' | '>' | '\\'))
        .unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

// --- JWT fixture ----------------------------------------------------------

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// A strong signing secret the check's common-secret list does not contain, so a
/// token signed with it can only be forged by someone who knows it.
const JWT_STRONG_SECRET: &[u8] = b"an-unguessable-strong-signing-secret-01";

/// HMAC-SHA256 of `input` under `key`, base64url (no padding).
fn hs256(input: &str, key: &[u8]) -> String {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).unwrap();
    mac.update(input.as_bytes());
    B64URL.encode(mac.finalize().into_bytes())
}

/// Build an HS256 JWT with `{"sub":"admin"}` claims signed by `secret`.
fn make_jwt(secret: &[u8]) -> String {
    let header = B64URL.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = B64URL.encode(br#"{"sub":"admin","role":"admin"}"#);
    let input = format!("{header}.{payload}");
    let sig = hs256(&input, secret);
    format!("{input}.{sig}")
}

/// The `alg` field of a JWT header, or `None`.
fn jwt_alg(token: &str) -> Option<String> {
    let header_b64 = token.split('.').next()?;
    let bytes = B64URL.decode(header_b64).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    Some(v.get("alg")?.as_str()?.to_string())
}

/// A vulnerable/safe JWT verifier: accept `alg:none` only when `allow_none`, and
/// accept HS256 only when the signature matches `secret`.
fn jwt_verify(token: &str, secret: &[u8], allow_none: bool) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    match jwt_alg(token).as_deref() {
        Some(a) if a.eq_ignore_ascii_case("none") => allow_none,
        Some(a) if a.eq_ignore_ascii_case("HS256") => {
            parts.len() == 3 && parts[2] == hs256(&format!("{}.{}", parts[0], parts[1]), secret)
        }
        _ => false,
    }
}

/// The authenticated (accepted) vs unauthorized (rejected) responses, clearly
/// distinct in status and length so the differential oracle can tell them apart.
fn jwt_resp(accepted: bool) -> Response<Full<Bytes>> {
    if accepted {
        text("Welcome, admin! Here is your private dashboard with all account settings.")
    } else {
        Response::builder()
            .status(401)
            .body(Full::new(Bytes::from_static(b"Unauthorized\n")))
            .unwrap()
    }
}

// ---------------------------------------------------------------------------
// Scan harness
// ---------------------------------------------------------------------------

/// An allow-all scope: a single include rule with an empty host suffix matches
/// every host, so the send engine's egress gate lets the loopback target
/// through.
fn allow_all_scope() -> Arc<ScopeGuard> {
    let cfg = ScopeConfig {
        rules: vec![ScopeRule {
            include: true,
            host_suffix: Some(String::new()),
            host_regex: None,
            path_prefix: None,
            https_only: false,
        }],
    };
    Arc::new(ScopeGuard::new(CompiledScope::compile(&cfg).unwrap()))
}

/// Run a single check (registered alone) against one target path, returning the
/// scan report and the rule ids the store ended up holding.
async fn scan(
    check: impl ActiveCheck + 'static,
    addr: SocketAddr,
    path: &str,
) -> (ScanReport, Vec<String>) {
    let mut registry = ActiveRegistry::new();
    registry.register(check);
    scan_with(registry, addr, path).await
}

/// Rule ids every built-in check files against one target path, deduplicated.
async fn scan_all(addr: SocketAddr, path: &str) -> Vec<String> {
    let mut registry = ActiveRegistry::new();
    active::register(&mut registry);
    let (_, mut rule_ids) = scan_with(registry, addr, path).await;
    rule_ids.sort();
    rule_ids.dedup();
    rule_ids
}

async fn scan_with(
    registry: ActiveRegistry,
    addr: SocketAddr,
    path: &str,
) -> (ScanReport, Vec<String>) {
    // Temp on-disk project DB; `IngestActor::open` runs the migration that
    // creates the `findings` table. Findings are written synchronously through
    // the pool, so the actor need only keep the schema alive.
    let tmp = tempfile::tempdir().unwrap();
    let (actor, _ingest, pool) =
        IngestActor::open(tmp.path().join("p.sqlite"), tmp.path().join("blobs")).unwrap();
    tokio::spawn(async move {
        let _ = actor.run().await;
    });
    let findings = FindingStore::new(pool);

    let send = SendEngine::new(allow_all_scope()).allow_private_targets(true);

    let target = ScanTarget {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        method: "GET".into(),
        target: path.into(),
        headers: vec![("Host".into(), format!("127.0.0.1:{}", addr.port()))],
        body: Bytes::new(),
    };

    let report = ActiveDriver::new(send, findings.clone(), Arc::new(registry))
        .scan(target, ScanConfig::default(), None, None)
        .await;

    for id in &report.finding_ids {
        assert_proof_is_stored(&findings.get(id).unwrap().unwrap());
    }

    let rule_ids = findings
        .list(&FindingFilter::default())
        .unwrap()
        .into_iter()
        .map(|r| r.rule_id)
        .collect();
    // `tmp` is still alive here, so the SQLite file outlived the read above.
    (report, rule_ids)
}

/// Every in-band finding carries the request that proved it and its response.
fn assert_proof_is_stored(f: &Finding) {
    use base64::Engine as _;
    let decode = |b64: &Option<String>| {
        base64::engine::general_purpose::STANDARD
            .decode(b64.as_deref().expect("evidence is stored"))
            .unwrap()
    };
    for ev in &f.evidence {
        let request = decode(&ev.request_b64);
        let line = String::from_utf8_lossy(&request);
        assert!(line.contains(&f.path), "{}: {line}", f.rule_id);
        assert!(decode(&ev.response_b64).starts_with(b"HTTP/1.1 "));
    }
}

/// Assert a check fires on `vuln_path` (and is stored under `rule_id`) and is
/// silent on `safe_path`.
async fn assert_fires_and_silent(
    check_vuln: impl ActiveCheck + 'static,
    check_safe: impl ActiveCheck + 'static,
    rule_id: &str,
    addr: SocketAddr,
    vuln_path: &str,
    safe_path: &str,
) {
    let (report, rule_ids) = scan(check_vuln, addr, vuln_path).await;
    assert!(
        !report.finding_ids.is_empty(),
        "{rule_id} should fire on {vuln_path} but produced no findings"
    );
    assert!(
        rule_ids.iter().any(|r| r == rule_id),
        "{rule_id} finding should be stored (got {rule_ids:?})"
    );

    let (safe_report, _) = scan(check_safe, addr, safe_path).await;
    assert!(
        safe_report.finding_ids.is_empty(),
        "{rule_id} should stay silent on {safe_path} but produced {:?}",
        safe_report.finding_ids
    );
}

// ---------------------------------------------------------------------------
// Per-check tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn xss_reflected() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::xss::ReflectedXss,
        active::xss::ReflectedXss,
        "xss.reflected",
        addr,
        "/xss?q=hello",
        "/xss-safe?q=hello",
    )
    .await;
}

#[tokio::test]
async fn sqli_error_based() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::sqli::ErrorBasedSqli,
        active::sqli::ErrorBasedSqli,
        "sqli.error_based",
        addr,
        "/sqli?id=42",
        "/sqli-safe?id=42",
    )
    .await;
}

#[tokio::test]
async fn sqli_boolean_based() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::sqli::BooleanBasedSqli,
        active::sqli::BooleanBasedSqli,
        "sqli.boolean_based",
        addr,
        "/bsqli?id=42",
        "/bsqli-safe?id=42",
    )
    .await;
}

#[tokio::test]
async fn path_traversal() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::traversal::PathTraversal,
        active::traversal::PathTraversal,
        "path_traversal",
        addr,
        "/read?file=config",
        "/read-safe?file=config",
    )
    .await;
}

#[tokio::test]
async fn cmdi_basic() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::cmdi::BasicCommandInjection,
        active::cmdi::BasicCommandInjection,
        "cmdi.basic",
        addr,
        "/ping?host=localhost",
        "/ping-safe?host=localhost",
    )
    .await;
}

#[tokio::test]
async fn redirect_open() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::redirect::OpenRedirect,
        active::redirect::OpenRedirect,
        "redirect.open",
        addr,
        "/go?next=home",
        "/go-safe?next=home",
    )
    .await;
}

#[tokio::test]
async fn ssti_basic() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::ssti::TemplateInjection,
        active::ssti::TemplateInjection,
        "ssti.basic",
        addr,
        "/ssti?name=hello",
        "/ssti-safe?name=hello",
    )
    .await;
}

#[tokio::test]
async fn ssrf_basic() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::ssrf::BasicSsrf,
        active::ssrf::BasicSsrf,
        "ssrf.basic",
        addr,
        "/fetch?url=http://cdn.example/logo.png",
        "/fetch-safe?url=http://cdn.example/logo.png",
    )
    .await;
}

#[tokio::test]
async fn crlf_injection() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::crlf::CrlfInjection,
        active::crlf::CrlfInjection,
        "crlf.injection",
        addr,
        "/crlf?lang=en",
        "/crlf-safe?lang=en",
    )
    .await;
}

#[tokio::test]
async fn sqli_time_based() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::sqli::TimeBasedSqli,
        active::sqli::TimeBasedSqli,
        "sqli.time_based",
        addr,
        "/time-sqli?id=42",
        "/time-sqli-safe?id=42",
    )
    .await;
}

#[tokio::test]
async fn cmdi_time_based() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::cmdi::TimeBasedCommandInjection,
        active::cmdi::TimeBasedCommandInjection,
        "cmdi.time_based",
        addr,
        "/time-cmdi?host=localhost",
        "/time-cmdi-safe?host=localhost",
    )
    .await;
}

#[tokio::test]
async fn nosql_injection() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::injection::NoSqlInjection,
        active::injection::NoSqlInjection,
        "nosql.injection",
        addr,
        "/nosql?id=42",
        "/nosql-safe?id=42",
    )
    .await;
}

#[tokio::test]
async fn ldap_injection() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::injection::LdapInjection,
        active::injection::LdapInjection,
        "ldap.injection",
        addr,
        "/ldap?id=jsmith",
        "/ldap-safe?id=jsmith",
    )
    .await;
}

#[tokio::test]
async fn xpath_injection() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::injection::XPathInjection,
        active::injection::XPathInjection,
        "xpath.injection",
        addr,
        "/xpath?id=jsmith",
        "/xpath-safe?id=jsmith",
    )
    .await;
}

#[tokio::test]
async fn graphql_introspection() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::graphql::GraphqlIntrospection,
        active::graphql::GraphqlIntrospection,
        "graphql.introspection",
        addr,
        "/gql-enabled",
        "/gql-disabled",
    )
    .await;
}

#[tokio::test]
async fn xxe_in_band() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::xxe::Xxe,
        active::xxe::Xxe,
        "xxe",
        addr,
        "/xxe",
        "/xxe-safe",
    )
    .await;
}

#[tokio::test]
async fn host_header_injection() {
    let addr = start_server().await;
    assert_fires_and_silent(
        active::host_header::HostHeaderInjection,
        active::host_header::HostHeaderInjection,
        "host_header.injection",
        addr,
        "/reset",
        "/reset-safe",
    )
    .await;
}

#[tokio::test]
async fn jwt_flaws() {
    let addr = start_server().await;
    // Vulnerable verifier gets a token signed with the weak secret; safe verifier
    // gets one signed with the strong secret (so only the real owner is accepted).
    let weak = make_jwt(b"secret");
    let strong = make_jwt(JWT_STRONG_SECRET);
    assert_fires_and_silent(
        active::jwt::JwtFlaws,
        active::jwt::JwtFlaws,
        "jwt.flaws",
        addr,
        &format!("/jwt?token={weak}"),
        &format!("/jwt-safe?token={strong}"),
    )
    .await;
}

// ---------------------------------------------------------------------------
// Payload reflection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn inert_reflection_is_silent_for_every_check() {
    let addr = start_server().await;
    let jwt = make_jwt(JWT_STRONG_SECRET);
    for path in [
        "/echo-text",
        "/echo-json",
        "/echo-json-go",
        "/echo-escaped",
        "/echo-unquoted",
        "/login-redirect",
    ] {
        for value in ["hello", jwt.as_str()] {
            let target = format!("{path}?q={value}");
            let rule_ids = scan_all(addr, &target).await;
            assert!(rule_ids.is_empty(), "{target} produced {rule_ids:?}");
        }
    }
}

#[tokio::test]
async fn markup_reflection_is_only_xss() {
    let addr = start_server().await;
    for path in ["/echo-html?q=hello", "/echo-untyped?q=hello"] {
        assert_eq!(scan_all(addr, path).await, ["xss.reflected"], "{path}");
    }
}

#[tokio::test]
async fn location_reflection_is_only_open_redirect() {
    let addr = start_server().await;
    assert_eq!(
        scan_all(addr, "/echo-location?q=home").await,
        ["redirect.open"]
    );
}

#[tokio::test]
async fn sql_error_echoing_the_payload_is_only_sqli() {
    let addr = start_server().await;
    assert_eq!(
        scan_all(addr, "/sqli-echo?id=1").await,
        ["sqli.error_based"]
    );
}

#[tokio::test]
async fn signatures_are_found_next_to_an_echoed_payload() {
    let addr = start_server().await;
    for path in ["/fetch-echo?url=x", "/fetch-gcp?url=x"] {
        let (_, rule_ids) = scan(active::ssrf::BasicSsrf, addr, path).await;
        assert_eq!(rule_ids, ["ssrf.basic"], "{path}");
    }
    for path in ["/nosql-echo?id=1", "/nosql-message?id=1"] {
        let (_, rule_ids) = scan(active::injection::NoSqlInjection, addr, path).await;
        assert_eq!(rule_ids, ["nosql.injection"], "{path}");
    }
}

#[tokio::test]
async fn register_installs_all_checks() {
    let mut registry = ActiveRegistry::new();
    active::register(&mut registry);
    assert_eq!(registry.len(), active::COUNT);
    assert_eq!(active::COUNT, 20);

    // Every advertised rule id is distinct and present.
    let ids: Vec<&str> = registry.describe().iter().map(|(id, _, _)| *id).collect();
    let expected = [
        "xss.reflected",
        "sqli.error_based",
        "sqli.boolean_based",
        "sqli.time_based",
        "path_traversal",
        "cmdi.basic",
        "cmdi.time_based",
        "cmdi.blind",
        "redirect.open",
        "ssti.basic",
        "ssrf.basic",
        "ssrf.blind",
        "crlf.injection",
        "nosql.injection",
        "ldap.injection",
        "xpath.injection",
        "xxe",
        "graphql.introspection",
        "jwt.flaws",
        "host_header.injection",
    ];
    assert_eq!(expected.len(), active::COUNT, "test list matches COUNT");
    for id in expected {
        assert!(ids.contains(&id), "missing check {id} in {ids:?}");
    }
    // All ids are distinct.
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len(), "rule ids must be unique");
}

// ---------------------------------------------------------------------------
// OAST / blind-SSRF end-to-end
// ---------------------------------------------------------------------------

/// Build a findings store + a collaborator store over one migrated pool, plus a
/// `LocalCollab` loopback client. Returns everything the OAST tests need.
async fn oast_harness() -> (
    FindingStore,
    CollabStore,
    Arc<LocalCollab>,
    tempfile::TempDir,
) {
    let tmp = tempfile::tempdir().unwrap();
    let (actor, _ingest, pool) =
        IngestActor::open(tmp.path().join("p.sqlite"), tmp.path().join("blobs")).unwrap();
    tokio::spawn(async move {
        let _ = actor.run().await;
    });
    let findings = FindingStore::new(pool.clone());
    let store = CollabStore::new(pool);
    let local = Arc::new(LocalCollab::start().await.expect("local collab"));
    (findings, store, local, tmp)
}

/// Run the blind-SSRF check against one path with the OAST channel wired in.
async fn scan_blind_ssrf(
    addr: SocketAddr,
    path: &str,
    findings: &FindingStore,
    store: &CollabStore,
    local: Arc<LocalCollab>,
) -> ScanReport {
    let send = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let mut registry = ActiveRegistry::new();
    registry.register(active::ssrf::BlindSsrf);

    let target = ScanTarget {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        method: "GET".into(),
        target: path.into(),
        headers: vec![("Host".into(), format!("127.0.0.1:{}", addr.port()))],
        body: Bytes::new(),
    };
    let oast = OastConfig {
        client: local,
        store: store.clone(),
    };
    let config = ScanConfig {
        oast_grace: Duration::from_secs(5),
        ..Default::default()
    };
    ActiveDriver::new(send, findings.clone(), Arc::new(registry))
        .scan(target, config, Some(oast), None)
        .await
}

#[tokio::test]
async fn ssrf_blind_fires_on_oob_callback() {
    let addr = start_server().await;
    let (findings, store, local, _tmp) = oast_harness().await;

    let report = scan_blind_ssrf(
        addr,
        "/ssrf-blind?url=http://cdn.example/logo.png",
        &findings,
        &store,
        local,
    )
    .await;

    // A confirmed finding was filed by the post-scan correlation pass.
    assert!(
        !report.finding_ids.is_empty(),
        "blind SSRF should produce a finding on callback"
    );
    let stored = findings.list(&FindingFilter::default()).unwrap();
    let f = stored
        .iter()
        .find(|r| r.rule_id == "ssrf.blind")
        .expect("ssrf.blind finding stored");
    assert_eq!(f.confidence, "certain", "an OAST callback is zero-FP proof");
    assert_eq!(f.insertion_point.as_deref(), Some("param:url"));

    // The interaction was persisted AND linked to the finding (mark_correlated).
    let interactions = store.list_interactions_since("").unwrap();
    assert!(!interactions.is_empty(), "callback interaction persisted");
    let linked = interactions
        .iter()
        .any(|i| store.correlated_finding(&i.id).unwrap().is_some());
    assert!(
        linked,
        "mark_correlated linked an interaction to the finding"
    );
}

#[tokio::test]
async fn ssrf_blind_silent_on_safe_endpoint() {
    let addr = start_server().await;
    let (findings, store, local, _tmp) = oast_harness().await;

    let report = scan_blind_ssrf(
        addr,
        "/ssrf-blind-safe?url=http://cdn.example/logo.png",
        &findings,
        &store,
        local,
    )
    .await;

    assert!(
        report.finding_ids.is_empty(),
        "blind SSRF must stay silent when the server never calls back (got {:?})",
        report.finding_ids
    );
    let stored = findings.list(&FindingFilter::default()).unwrap();
    assert!(
        !stored.iter().any(|r| r.rule_id == "ssrf.blind"),
        "no ssrf.blind finding without a callback"
    );
}

#[tokio::test]
async fn ssrf_blind_noop_without_oast_channel() {
    // With no OAST config the check self-skips (oast_arm returns None) and files
    // nothing, even against the vulnerable endpoint.
    let addr = start_server().await;
    let (report, rule_ids) = scan(active::ssrf::BlindSsrf, addr, "/ssrf-blind?url=x").await;
    assert!(
        report.finding_ids.is_empty(),
        "blind SSRF needs an OAST channel; without one it is a no-op"
    );
    assert!(!rule_ids.iter().any(|r| r == "ssrf.blind"));
}

// ---------------------------------------------------------------------------
// OAST / blind-check end-to-end (generic, reused by blind cmdi + OOB XXE)
// ---------------------------------------------------------------------------

/// Run one OAST-backed check against a path with the collaborator wired in.
async fn scan_oob(
    check: impl ActiveCheck + 'static,
    addr: SocketAddr,
    path: &str,
    findings: &FindingStore,
    store: &CollabStore,
    local: Arc<LocalCollab>,
) -> ScanReport {
    let send = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let mut registry = ActiveRegistry::new();
    registry.register(check);

    let target = ScanTarget {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: addr.port(),
        method: "GET".into(),
        target: path.into(),
        headers: vec![("Host".into(), format!("127.0.0.1:{}", addr.port()))],
        body: Bytes::new(),
    };
    let oast = OastConfig {
        client: local,
        store: store.clone(),
    };
    let config = ScanConfig {
        oast_grace: Duration::from_secs(5),
        ..Default::default()
    };
    ActiveDriver::new(send, findings.clone(), Arc::new(registry))
        .scan(target, config, Some(oast), None)
        .await
}

#[tokio::test]
async fn cmdi_blind_fires_on_oob_callback() {
    let addr = start_server().await;
    let (findings, store, local, _tmp) = oast_harness().await;

    let report = scan_oob(
        active::cmdi::BlindCommandInjection,
        addr,
        "/cmdi-blind?url=ping",
        &findings,
        &store,
        local,
    )
    .await;

    assert!(
        !report.finding_ids.is_empty(),
        "blind cmdi should produce a finding on callback"
    );
    let stored = findings.list(&FindingFilter::default()).unwrap();
    let f = stored
        .iter()
        .find(|r| r.rule_id == "cmdi.blind")
        .expect("cmdi.blind finding stored");
    assert_eq!(f.confidence, "certain", "an OAST callback is zero-FP proof");
    assert_eq!(f.insertion_point.as_deref(), Some("param:url"));
}

#[tokio::test]
async fn cmdi_blind_silent_on_safe_endpoint() {
    let addr = start_server().await;
    let (findings, store, local, _tmp) = oast_harness().await;

    let report = scan_oob(
        active::cmdi::BlindCommandInjection,
        addr,
        "/cmdi-blind-safe?url=ping",
        &findings,
        &store,
        local,
    )
    .await;

    assert!(
        report.finding_ids.is_empty(),
        "blind cmdi must stay silent without a callback (got {:?})",
        report.finding_ids
    );
}

#[tokio::test]
async fn cmdi_blind_noop_without_oast_channel() {
    let addr = start_server().await;
    let (report, rule_ids) = scan(
        active::cmdi::BlindCommandInjection,
        addr,
        "/cmdi-blind?url=ping",
    )
    .await;
    assert!(report.finding_ids.is_empty());
    assert!(!rule_ids.iter().any(|r| r == "cmdi.blind"));
}

#[tokio::test]
async fn xxe_fires_on_oob_callback() {
    let addr = start_server().await;
    let (findings, store, local, _tmp) = oast_harness().await;

    let report = scan_oob(active::xxe::Xxe, addr, "/xxe-oob", &findings, &store, local).await;

    assert!(
        !report.finding_ids.is_empty(),
        "OOB XXE should produce a finding on callback"
    );
    let stored = findings.list(&FindingFilter::default()).unwrap();
    let f = stored
        .iter()
        .find(|r| r.rule_id == "xxe")
        .expect("xxe finding stored");
    assert_eq!(f.confidence, "certain", "an OAST callback is zero-FP proof");
}

#[tokio::test]
async fn xxe_oob_silent_on_safe_endpoint() {
    let addr = start_server().await;
    let (findings, store, local, _tmp) = oast_harness().await;

    let report = scan_oob(
        active::xxe::Xxe,
        addr,
        "/xxe-oob-safe",
        &findings,
        &store,
        local,
    )
    .await;

    assert!(
        report.finding_ids.is_empty(),
        "OOB XXE must stay silent without a callback (got {:?})",
        report.finding_ids
    );
}

// ---------------------------------------------------------------------------
// Encoded bodies, baselines and unreachable targets
// ---------------------------------------------------------------------------

/// A server that writes its responses by hand, to control their framing. The
/// `q` parameter drives the page; the path picks how it behaves.
async fn start_raw_server() -> SocketAddr {
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 16 * 1024];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let target = text.split(' ').nth(1).unwrap_or("/");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let q = query_param(query, "q");
            let error = if q.contains('\'') { "ORA-01756" } else { "" };
            let page = match path {
                "/docs" => "SQLSTATE codes, MongoError and ami-id explained".to_string(),
                "/docs-vulnerable" => format!("SQLSTATE codes explained {error}"),
                _ => format!("<div>{q}</div>{error}"),
            };
            let (header, body) = if path == "/gzip" {
                let mut gz =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                gz.write_all(page.as_bytes()).unwrap();
                ("Content-Encoding: gzip\r\n", gz.finish().unwrap())
            } else {
                ("", page.into_bytes())
            };
            let mut wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{header}\
                 Transfer-Encoding: chunked\r\n\r\n"
            )
            .into_bytes();
            for part in body.chunks(5) {
                wire.extend(format!("{:x}\r\n", part.len()).bytes());
                wire.extend(part);
                wire.extend(b"\r\n");
            }
            wire.extend(b"0\r\n\r\n");
            let _ = s.write_all(&wire).await;
        }
    });
    addr
}

#[tokio::test]
async fn compressed_and_chunked_responses_are_judged_decoded() {
    let addr = start_raw_server().await;
    for path in ["/gzip?q=1", "/chunked?q=1"] {
        let (_, rules) = scan(active::xss::ReflectedXss, addr, path).await;
        assert_eq!(rules, ["xss.reflected"], "{path}");
        let (report, rules) = scan(active::sqli::ErrorBasedSqli, addr, path).await;
        assert_eq!(rules, ["sqli.error_based"], "{path}");
        assert_eq!(report.failed_requests, 0);
    }
}

#[tokio::test]
async fn signatures_already_on_the_page_are_not_reported() {
    let addr = start_raw_server().await;
    let (_, rules) = scan(active::sqli::ErrorBasedSqli, addr, "/docs?q=1").await;
    assert!(rules.is_empty(), "{rules:?}");
    let (_, rules) = scan(active::injection::NoSqlInjection, addr, "/docs?q=1").await;
    assert!(rules.is_empty(), "{rules:?}");
    let (_, rules) = scan(active::ssrf::BasicSsrf, addr, "/docs?q=1").await;
    assert!(rules.is_empty(), "{rules:?}");
    // A different error appearing next to the old text still counts.
    let (_, rules) = scan(active::sqli::ErrorBasedSqli, addr, "/docs-vulnerable?q=1").await;
    assert_eq!(rules, ["sqli.error_based"]);
}

#[tokio::test]
async fn a_scan_of_a_dead_host_reports_its_failed_requests() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let (report, _) = scan(active::xss::ReflectedXss, addr, "/?a=1&b=2").await;
    assert_eq!(report.failed_requests, 2);
    assert!(report.last_error.unwrap().contains("connect to"));
}
