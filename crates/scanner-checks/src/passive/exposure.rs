//! Exposed-surface detections keyed off the *observed* request path and
//! response: developer/API documentation endpoints and backup/source/VCS
//! artifacts that should not be reachable.
//!
//! These are passive: they fire only when such an exchange was actually
//! captured (the path was requested and the server served it). Active probing
//! (e.g. issuing a GraphQL introspection query, or fetching `/.git/config`) is
//! a separate active check.

use artemis_scanner::{Confidence, ExchangeView, NewFinding, PassiveCheck, Severity};

use super::{evidence, finding, has_response};

/// Whether the response looks like it actually served content (a 2xx with a
/// non-empty body), i.e. the surface is really exposed rather than 404/redirect.
fn served_ok(ex: &ExchangeView) -> bool {
    has_response(ex) && (200..=299).contains(&ex.status) && !ex.resp_body.is_empty()
}

/// Flags an exposed API-documentation / schema / management endpoint:
/// GraphQL, Swagger/OpenAPI, or Spring Boot Actuator.
pub struct ExposedApiDocs;

impl ExposedApiDocs {
    /// Classify the observed path into `(kind, severity, what)` when it names a
    /// documentation/management surface that the response confirms is live.
    fn classify(&self, ex: &ExchangeView) -> Option<(&'static str, Severity, String)> {
        let path = ex.path().to_ascii_lowercase();
        let body = ex.resp_body_str();
        let ct = ex
            .resp_header("Content-Type")
            .unwrap_or("")
            .to_ascii_lowercase();

        // --- GraphQL ---------------------------------------------------------
        if path == "/graphql"
            || path.ends_with("/graphql")
            || path.ends_with("/graphiql")
            || path.contains("/graphql/")
        {
            // Confirm it behaves like a GraphQL endpoint rather than a stray
            // path: JSON with data/errors, or an introspection/schema marker.
            let looks_graphql = ct.contains("json")
                || body.contains("__schema")
                || body.contains("\"data\"")
                || body.contains("\"errors\"")
                || body.contains("GraphiQL");
            if looks_graphql {
                return Some((
                    "GraphQL endpoint",
                    Severity::Medium,
                    format!("a GraphQL endpoint is exposed at `{}`", ex.path()),
                ));
            }
        }

        // --- Swagger / OpenAPI ----------------------------------------------
        const SWAGGER_PATHS: &[&str] = &[
            "/swagger",
            "/swagger-ui",
            "/openapi.json",
            "/openapi.yaml",
            "/openapi.yml",
            "/api-docs",
            "/v2/api-docs",
            "/v3/api-docs",
            "/swagger.json",
        ];
        if SWAGGER_PATHS.iter().any(|p| path.contains(p)) {
            let looks_spec = body.contains("\"swagger\"")
                || body.contains("\"openapi\"")
                || body.contains("\"paths\"")
                || body.contains("swagger-ui")
                || ct.contains("json")
                || ct.contains("yaml");
            if looks_spec {
                return Some((
                    "API documentation (Swagger/OpenAPI)",
                    Severity::Medium,
                    format!(
                        "a Swagger/OpenAPI document or UI is exposed at `{}`",
                        ex.path()
                    ),
                ));
            }
        }

        // --- Spring Boot Actuator -------------------------------------------
        if path == "/actuator" || path.contains("/actuator/") || path.ends_with("/actuator") {
            // Actuator endpoints return JSON; env/heapdump/mappings leak a lot.
            if ct.contains("json")
                || body.contains("\"_links\"")
                || body.contains("\"status\"")
                || body.starts_with('{')
            {
                return Some((
                    "Spring Boot Actuator endpoint",
                    Severity::Medium,
                    format!(
                        "a Spring Boot Actuator endpoint is exposed at `{}`",
                        ex.path()
                    ),
                ));
            }
        }

        None
    }
}

impl PassiveCheck for ExposedApiDocs {
    fn id(&self) -> &'static str {
        "exposure.api_docs"
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn description(&self) -> &'static str {
        "Exposed API docs / schema / management endpoint (GraphQL, Swagger, Actuator)"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !served_ok(ex) {
            return Vec::new();
        }
        let Some((kind, severity, what)) = self.classify(ex) else {
            return Vec::new();
        };
        vec![finding(
            ex,
            self.id(),
            &format!("Exposed {kind}"),
            severity,
            Confidence::Firm,
            None,
            format!(
                "The scan observed that {what}.\n\n\
                 Documentation, schema and management surfaces reveal the full \
                 API shape (and, for Actuator, can leak configuration, \
                 environment variables or heap dumps), greatly accelerating an \
                 attacker's mapping of the attack surface.\n\n\
                 This passive finding records that the endpoint is reachable; \
                 whether it is further abusable — e.g. GraphQL introspection \
                 enabled, or sensitive Actuator sub-endpoints — is confirmed by \
                 a separate active check.\n\n\
                 **Remediation:** restrict these endpoints to trusted networks \
                 or authenticated operators, disable them in production where \
                 not required, and turn off GraphQL introspection."
            ),
            evidence(ex, format!("{kind} served at {}", ex.path())),
        )]
    }
}

/// Flags a backup, source-dump or version-control artifact that the server
/// returned with content.
pub struct BackupFile;

impl BackupFile {
    /// Classify the observed path as a known sensitive artifact, if it is one.
    fn classify(path: &str) -> Option<&'static str> {
        let p = path.to_ascii_lowercase();
        // VCS / tooling directories and dotfiles.
        if p.contains("/.git/") || p.ends_with("/.git") {
            return Some("Git repository metadata (.git)");
        }
        if p.contains("/.svn/") || p.ends_with("/.svn") {
            return Some("Subversion metadata (.svn)");
        }
        if p.contains("/.hg/") || p.ends_with("/.hg") {
            return Some("Mercurial metadata (.hg)");
        }
        if p == "/.env" || p.ends_with("/.env") || p.contains("/.env.") {
            return Some("Environment/config file (.env)");
        }
        if p.ends_with("/.ds_store") || p.ends_with(".ds_store") {
            return Some("macOS directory index (.DS_Store)");
        }
        if p.ends_with("/.htpasswd") || p.ends_with("/.htaccess") {
            return Some("Apache config/credential file");
        }
        // Editor/backup suffixes.
        const SUFFIXES: &[(&str, &str)] = &[
            (".bak", "Backup file (.bak)"),
            (".backup", "Backup file (.backup)"),
            (".old", "Backup file (.old)"),
            (".orig", "Backup file (.orig)"),
            (".save", "Backup file (.save)"),
            (".swp", "Vim swap file (.swp)"),
            (".swo", "Vim swap file (.swo)"),
            (".tmp", "Temporary file (.tmp)"),
            (".sql", "SQL database dump (.sql)"),
            (".tar.gz", "Source/backup archive"),
            (".tgz", "Source/backup archive"),
            (".zip", "Source/backup archive"),
            (".rar", "Source/backup archive"),
        ];
        for (suf, label) in SUFFIXES {
            if p.ends_with(suf) {
                return Some(label);
            }
        }
        // Emacs/editor tilde backups: `index.php~`.
        if p.ends_with('~') {
            return Some("Editor backup file (~)");
        }
        None
    }
}

impl PassiveCheck for BackupFile {
    fn id(&self) -> &'static str {
        "exposure.backup_file"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "Exposed backup, source or version-control artifact"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !served_ok(ex) {
            return Vec::new();
        }
        let Some(kind) = Self::classify(ex.path()) else {
            return Vec::new();
        };
        vec![finding(
            ex,
            self.id(),
            &format!("Exposed {kind}"),
            self.severity(),
            Confidence::Firm,
            None,
            format!(
                "The server returned content for `{}`, which is a **{kind}**.\n\n\
                 Backup, source and version-control artifacts routinely contain \
                 full application source, database credentials, API keys and \
                 other secrets, and let an attacker reconstruct the codebase to \
                 hunt for further vulnerabilities.\n\n\
                 **Remediation:** remove these files from the web root, block \
                 access to dotfiles/VCS directories and backup suffixes at the \
                 web server, and rotate any credentials that may have been \
                 exposed.",
                ex.path()
            ),
            evidence(
                ex,
                format!("{kind} served at {} (status {})", ex.path(), ex.status),
            ),
        )]
    }
}
