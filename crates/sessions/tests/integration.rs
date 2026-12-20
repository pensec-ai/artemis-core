//! Integration tests:
//! * Macro replay through a real `SendEngine` against an in-process hyper
//!   server: `/login` sets a cookie + a CSRF token, `/step2` echoes what it
//!   received. Assert the jar harvests the cookie and step 2 carries the CSRF.
//! * Store round-trip for macros + session rules over a migrated v12 pool.

use artemis_core::{SessionId, ToolSource};
use artemis_scope::{CompiledScope, ScopeConfig, ScopeGuard, ScopeRule};
use artemis_sendengine::SendEngine;
use artemis_sendengine::SendRequest;
use artemis_sessions::{
    Cookie, CookieJar, Extract, Inject, LogoutDetector, Macro, MacroStep, SessionManager,
    SessionRule, SessionStore,
};
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use uuid::Uuid;

async fn start_test_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => break,
            };
            let io = TokioIo::new(stream);
            tokio::spawn(async move {
                let svc = service_fn(handle);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    addr
}

async fn handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    if path == "/login" {
        // Set a session cookie and return a body carrying a CSRF token.
        let body = "<html><input name=csrf value=csrf=TOK123></html>";
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Set-Cookie", "sid=secret; Path=/; HttpOnly")
            .header("content-length", body.len().to_string())
            .body(Full::new(Bytes::from(body)))
            .unwrap());
    }
    // /step2: echo the inbound CSRF header and Cookie header so the test can
    // assert what the client actually sent.
    let csrf = req
        .headers()
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let cookie = req
        .headers()
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = format!("csrf={csrf};cookie={cookie}");
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-length", body.len().to_string())
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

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

#[tokio::test]
async fn macro_replay_threads_csrf_and_harvests_cookie() {
    let addr = start_test_server().await;
    let engine = SendEngine::new(allow_all_scope()).allow_private_targets(true);
    let port = addr.port();

    let login = MacroStep {
        seq: 0,
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        raw: Bytes::from(
            format!("GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
                .into_bytes(),
        ),
        extract: vec![Extract {
            from: "body_regex:csrf=([A-Za-z0-9]+)".into(),
            name: String::new(),
            into: "csrf".into(),
        }],
        inject: vec![],
    };
    let step2 = MacroStep {
        seq: 1,
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        raw: Bytes::from(
            format!("GET /step2 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
                .into_bytes(),
        ),
        // Inject the CSRF harvested in step 1 as a request header.
        inject: vec![Inject {
            var: "csrf".into(),
            location: "header:X-CSRF-Token".into(),
        }],
        // /step2 echoes what it received; capture it back to prove delivery.
        extract: vec![
            Extract {
                from: "body_regex:csrf=([A-Za-z0-9]+)".into(),
                name: String::new(),
                into: "echoed_csrf".into(),
            },
            Extract {
                from: "body_regex:cookie=sid=([A-Za-z0-9]+)".into(),
                name: String::new(),
                into: "echoed_cookie".into(),
            },
        ],
    };

    let m = Macro {
        id: Uuid::now_v7(),
        name: "login-flow".into(),
        steps: vec![login, step2],
    };

    let result = m.replay(&engine).await.expect("replay");

    // The login cookie was harvested into the jar.
    assert_eq!(
        result.jar.get("sid"),
        Some("secret"),
        "jar: {:?}",
        result.jar
    );
    // The CSRF token was extracted from step 1's body...
    assert_eq!(result.vars.get("csrf").map(|s| s.as_str()), Some("TOK123"));
    // ...and step 2 carried it to the server (the echo proves end-to-end
    // injection via the real SendEngine).
    assert_eq!(
        result.vars.get("echoed_csrf").map(|s| s.as_str()),
        Some("TOK123"),
        "step 2 did not carry the CSRF"
    );
    // Step 2 also carried the harvested session cookie.
    assert_eq!(
        result.vars.get("echoed_cookie").map(|s| s.as_str()),
        Some("secret"),
        "step 2 did not carry the session cookie"
    );
}

#[test]
fn store_round_trips_macros_and_rules() {
    use r2d2::Pool;
    use r2d2_sqlite::SqliteConnectionManager;
    use tempfile::TempDir;

    fn open_pool() -> (TempDir, Pool<SqliteConnectionManager>) {
        let temp = TempDir::new().expect("tempdir");
        let db = temp.path().join("project.sqlite");
        let blobs = temp.path().join("blobs");
        let (_actor, _ingest, pool) = artemis_history::IngestActor::open(db, blobs).expect("open");
        (temp, pool)
    }

    let (_temp, pool) = open_pool();
    let store = SessionStore::new(pool);

    // --- macro round-trip ---
    let m = Macro {
        id: Uuid::now_v7(),
        name: "login".into(),
        steps: vec![
            MacroStep {
                seq: 0,
                scheme: "https".into(),
                host: "example.com".into(),
                port: 443,
                raw: Bytes::from(b"GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec()),
                extract: vec![Extract {
                    from: "set-cookie".into(),
                    name: "sid".into(),
                    into: "sid".into(),
                }],
                inject: vec![],
            },
            MacroStep {
                seq: 1,
                scheme: "https".into(),
                host: "example.com".into(),
                port: 443,
                raw: Bytes::from(b"POST /do HTTP/1.1\r\nHost: example.com\r\n\r\nx".to_vec()),
                extract: vec![],
                inject: vec![Inject {
                    var: "sid".into(),
                    location: "header:X-Sid".into(),
                }],
            },
        ],
    };
    store.save_macro(&m).unwrap();
    let got = store.get_macro(m.id).unwrap().expect("macro");
    assert_eq!(got, m);
    assert_eq!(store.list_macros().unwrap().len(), 1);
    assert_eq!(store.list_macros().unwrap()[0].step_count, 2);

    // Re-save (replace) keeps a single row and overwrites steps.
    let mut m2 = m.clone();
    m2.name = "login-v2".into();
    m2.steps.truncate(1);
    store.save_macro(&m2).unwrap();
    let got2 = store.get_macro(m.id).unwrap().expect("macro");
    assert_eq!(got2.name, "login-v2");
    assert_eq!(got2.steps.len(), 1);

    // --- rule round-trip ---
    let rule = SessionRule {
        id: Uuid::now_v7(),
        name: "scanner-rule".into(),
        enabled: true,
        position: 3,
        host_suffix: Some("example.com".into()),
        path_prefix: Some("/app".into()),
        tools: HashSet::from(["scanner".to_string(), "intruder".to_string()]),
        macro_id: Some(m.id),
        logout: LogoutDetector {
            status: vec![401, 403],
            redirect_to: Some("/login".into()),
            body_regex: Some("logged out".into()),
        },
    };
    store.save_rule(&rule).unwrap();
    let got_rule = store.get_rule(rule.id).unwrap().expect("rule");
    assert_eq!(got_rule, rule);
    assert_eq!(store.list_rules().unwrap().len(), 1);

    // --- cookie jar round-trip ---
    let mut jar = CookieJar::new();
    jar.upsert(Cookie {
        name: "sid".into(),
        value: "secret".into(),
        domain: "example.com".into(),
        path: "/".into(),
        secure: true,
        http_only: true,
        expires: None,
    });
    store.save_cookie_jar(rule.id, &jar).unwrap();
    let loaded = store.load_cookie_jar(rule.id).unwrap();
    assert_eq!(loaded, jar);
}

/// A server whose `/login` issues a numbered session and whose other paths
/// accept only the newest one. Returns its address and the login counter.
async fn start_auth_server() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let logins = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = logins.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counter = counter.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let counter = counter.clone();
                    async move {
                        let reply = Response::builder().header("connection", "close");
                        let reply = if req.uri().path() == "/login" {
                            let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                            reply.header("set-cookie", format!("sid=s{n}; Path=/"))
                        } else {
                            let valid = format!("sid=s{}", counter.load(Ordering::SeqCst));
                            let sent = req.headers().get("cookie").map(|c| c.as_bytes());
                            if sent == Some(valid.as_bytes()) {
                                reply
                            } else {
                                reply.status(StatusCode::UNAUTHORIZED)
                            }
                        };
                        Ok::<_, hyper::Error>(reply.body(Full::new(Bytes::from("ok"))).unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, logins)
}

#[tokio::test]
async fn bound_tools_log_in_and_recover_from_logout() {
    use std::sync::atomic::Ordering;

    let (addr, logins) = start_auth_server().await;
    let port = addr.port();
    let temp = tempfile::tempdir().unwrap();
    let (_actor, _ingest, pool) = artemis_history::IngestActor::open(
        temp.path().join("project.sqlite"),
        temp.path().join("blobs"),
    )
    .unwrap();
    let store = SessionStore::new(pool.clone());
    let request = |path: &str| {
        Bytes::from(format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ))
    };
    let login = Macro {
        id: Uuid::now_v7(),
        name: "login".into(),
        steps: vec![MacroStep {
            seq: 0,
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port,
            raw: request("/login"),
            extract: vec![],
            inject: vec![],
        }],
    };
    store.save_macro(&login).unwrap();
    let check = store.clone();

    let manager = Arc::new(SessionManager::with_store(store));
    manager
        .set_rule(SessionRule {
            id: Uuid::now_v7(),
            name: "lab".into(),
            enabled: true,
            position: 0,
            host_suffix: None,
            path_prefix: None,
            tools: HashSet::from(["repeater".to_string()]),
            macro_id: Some(login.id),
            logout: LogoutDetector {
                status: vec![401],
                ..Default::default()
            },
        })
        .unwrap();
    let engine = SendEngine::new(allow_all_scope())
        .allow_private_targets(true)
        .with_sessions(manager.clone());
    let status = |source: ToolSource| {
        let engine = engine.clone();
        let raw = request("/me");
        async move {
            engine
                .send(SendRequest {
                    scheme: "http".into(),
                    host: "127.0.0.1".into(),
                    port,
                    raw,
                    timeout: std::time::Duration::from_secs(5),
                    source,
                    session_rule: None,
                })
                .await
                .unwrap()
                .status
        }
    };
    let repeater = || ToolSource::Repeater {
        session: SessionId::new(),
    };

    // A tool the rule does not bind goes out untouched.
    let scanner = ToolSource::Scanner {
        session: SessionId::new(),
    };
    assert_eq!(status(scanner).await, 401);
    assert_eq!(logins.load(Ordering::SeqCst), 0);

    // A bound tool logs in first and then reuses the session.
    assert_eq!(status(repeater()).await, 200);
    assert_eq!(status(repeater()).await, 200);
    assert_eq!(logins.load(Ordering::SeqCst), 1);

    // The server drops the session: the next send logs in again and retries.
    logins.fetch_add(1, Ordering::SeqCst);
    assert_eq!(status(repeater()).await, 200);
    assert_eq!(logins.load(Ordering::SeqCst), 3);

    // A macro outlives the rules that use it; a deleted rule stops applying.
    let rule = manager.list_rules()[0].id;
    assert!(manager.delete_macro(login.id).is_err());
    manager.delete_rule(rule).unwrap();
    assert_eq!(status(repeater()).await, 401);
    manager.delete_macro(login.id).unwrap();
    assert!(check.get_macro(login.id).unwrap().is_none());
    assert!(check.list_rules().unwrap().is_empty());
}
