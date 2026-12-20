//! Integration tests for the passive checks: every check has at least one
//! exchange that should fire it and one that should not, plus a registry-level
//! test that wires `register`, asserts `COUNT`, and runs all checks over a
//! response that trips several at once.

use artemis_scanner::{ExchangeMeta, ExchangeView, NewFinding, PassiveCheck, PassiveRegistry};
use artemis_scanner_checks::passive::{
    self, BackupFile, DefaultCredPage, DirectoryListing, ExposedApiDocs, ExposedSecret,
    InsecureCookieFlags, MissingCsp, MissingHsts, MissingPermissionsPolicy, MissingReferrerPolicy,
    MissingXcto, MissingXfo, MixedContent, PasswordAutocomplete, PermissiveCors, PrivateLeak,
    ReflectedInput, SensitiveCache, ServerVersion, StackTrace, VerboseWwwAuthenticate,
};

/// Build an `ExchangeView` for `scheme` from raw request/response bytes.
fn view(scheme: &str, req: &[u8], resp: &[u8]) -> ExchangeView {
    let meta = ExchangeMeta {
        exchange_id: "e1".into(),
        scheme: scheme.into(),
        host: "ex.com".into(),
        port: if scheme == "https" { 443 } else { 80 },
    };
    ExchangeView::parse(meta, req, resp).expect("request parses")
}

/// Does `findings` contain one with the given rule id?
fn has_rule(findings: &[NewFinding], rule_id: &str) -> bool {
    findings.iter().any(|f| f.rule_id == rule_id)
}

const GET_ROOT: &[u8] = b"GET / HTTP/1.1\r\nHost: ex.com\r\n\r\n";

// ---------------------------------------------------------------------------
// header.missing_hsts
// ---------------------------------------------------------------------------

#[test]
fn missing_hsts_fires_on_https_without_header() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>";
    let v = view("https", GET_ROOT, resp);
    let out = MissingHsts.inspect(&v);
    assert!(has_rule(&out, "header.missing_hsts"));
    assert_eq!(out[0].source, "scanner");
    assert_eq!(out[0].evidence[0].exchange_id.as_deref(), Some("e1"));
}

#[test]
fn missing_hsts_quiet_when_header_present() {
    let resp = b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingHsts.inspect(&v).is_empty());
}

#[test]
fn missing_hsts_quiet_on_plain_http() {
    let resp = b"HTTP/1.1 200 OK\r\n\r\n";
    let v = view("http", GET_ROOT, resp);
    assert!(MissingHsts.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// header.missing_csp
// ---------------------------------------------------------------------------

#[test]
fn missing_csp_fires_on_html_without_header() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&MissingCsp.inspect(&v), "header.missing_csp"));
}

#[test]
fn missing_csp_quiet_when_header_present() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingCsp.inspect(&v).is_empty());
}

#[test]
fn missing_csp_quiet_on_non_html() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingCsp.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// header.missing_xfo
// ---------------------------------------------------------------------------

#[test]
fn missing_xfo_fires_when_unprotected() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&MissingXfo.inspect(&v), "header.missing_xfo"));
}

#[test]
fn missing_xfo_quiet_with_x_frame_options() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Frame-Options: DENY\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingXfo.inspect(&v).is_empty());
}

#[test]
fn missing_xfo_quiet_with_csp_frame_ancestors() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: frame-ancestors 'none'\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingXfo.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// cookie.insecure_flags
// ---------------------------------------------------------------------------

#[test]
fn insecure_cookie_fires_and_lists_missing_flags() {
    let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc123\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    let out = InsecureCookieFlags.inspect(&v);
    assert!(has_rule(&out, "cookie.insecure_flags"));
    assert_eq!(out[0].insertion_point.as_deref(), Some("header:Set-Cookie"));
    // All three flags are absent and should be named.
    assert!(out[0].detail.contains("Secure"));
    assert!(out[0].detail.contains("HttpOnly"));
    assert!(out[0].detail.contains("SameSite"));
}

#[test]
fn insecure_cookie_quiet_when_fully_hardened() {
    let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc123; Secure; HttpOnly; SameSite=Lax\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(InsecureCookieFlags.inspect(&v).is_empty());
}

#[test]
fn insecure_cookie_one_finding_per_cookie() {
    let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2; Secure; HttpOnly; SameSite=Strict\r\nSet-Cookie: c=3; Secure\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    let out = InsecureCookieFlags.inspect(&v);
    // `a` (all missing) and `c` (missing HttpOnly+SameSite) fire; `b` is clean.
    assert_eq!(out.len(), 2);
}

// ---------------------------------------------------------------------------
// info.server_version
// ---------------------------------------------------------------------------

#[test]
fn server_version_fires_when_version_disclosed() {
    let resp = b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nX-Powered-By: PHP/8.1.2\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    let out = ServerVersion.inspect(&v);
    assert!(has_rule(&out, "info.server_version"));
    // One finding per disclosing header.
    assert_eq!(out.len(), 2);
}

#[test]
fn server_version_quiet_without_digits() {
    let resp = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(ServerVersion.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// secret.exposed
// ---------------------------------------------------------------------------

#[test]
fn exposed_secret_fires_on_aws_key() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nkey=AKIAIOSFODNN7EXAMPLE end";
    let v = view("https", GET_ROOT, resp);
    let out = ExposedSecret.inspect(&v);
    assert!(has_rule(&out, "secret.exposed"));
    // Evidence should carry a byte highlight into the body.
    assert!(!out[0].evidence[0].highlights.is_empty());
}

#[test]
fn exposed_secret_fires_on_jwt_and_private_key() {
    let body = "token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N\n-----BEGIN RSA PRIVATE KEY-----";
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{body}");
    let v = view("https", GET_ROOT, resp.as_bytes());
    let out = ExposedSecret.inspect(&v);
    assert!(has_rule(&out, "secret.exposed"));
    // JWT and PEM block are distinct kinds -> at least two findings.
    assert!(out.len() >= 2);
}

#[test]
fn exposed_secret_quiet_on_clean_body() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>nothing secret here</html>";
    let v = view("https", GET_ROOT, resp);
    assert!(ExposedSecret.inspect(&v).is_empty());
}

#[test]
fn exposed_secret_skips_binary_content() {
    // Even though the bytes contain an AWS key pattern, an image type is skipped.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\nAKIAIOSFODNN7EXAMPLE";
    let v = view("https", GET_ROOT, resp);
    assert!(ExposedSecret.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// info.stack_trace
// ---------------------------------------------------------------------------

#[test]
fn stack_trace_fires_on_python_traceback() {
    let body = "Traceback (most recent call last):\n  File \"app.py\", line 3, in <module>";
    let resp =
        format!("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\n{body}");
    let v = view("https", GET_ROOT, resp.as_bytes());
    assert!(has_rule(&StackTrace.inspect(&v), "info.stack_trace"));
}

#[test]
fn stack_trace_fires_on_sql_error() {
    let body = "You have an error in your SQL syntax; check the manual";
    let resp = format!("HTTP/1.1 500 OK\r\nContent-Type: text/html\r\n\r\n{body}");
    let v = view("https", GET_ROOT, resp.as_bytes());
    assert!(has_rule(&StackTrace.inspect(&v), "info.stack_trace"));
}

#[test]
fn stack_trace_quiet_on_normal_page() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Welcome</body></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(StackTrace.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// info.reflected_input
// ---------------------------------------------------------------------------

#[test]
fn reflected_input_fires_when_value_echoed() {
    let req = b"GET /search?q=reflectme HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>You searched for reflectme</p>";
    let v = view("https", req, resp);
    let out = ReflectedInput.inspect(&v);
    assert!(has_rule(&out, "info.reflected_input"));
    assert_eq!(out[0].insertion_point.as_deref(), Some("param:q"));
}

#[test]
fn reflected_input_quiet_when_not_reflected() {
    let req = b"GET /search?q=reflectme HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>No results</p>";
    let v = view("https", req, resp);
    assert!(ReflectedInput.inspect(&v).is_empty());
}

#[test]
fn reflected_input_quiet_on_short_or_numeric_values() {
    // `q` is too short (< 4), `id` is purely numeric — neither should fire
    // even though both are echoed.
    let req = b"GET /p?q=hi&id=12345 HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>hi 12345</p>";
    let v = view("https", req, resp);
    assert!(ReflectedInput.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// cors.permissive
// ---------------------------------------------------------------------------

/// A request that carries a cross-site `Origin`, used to exercise origin
/// reflection.
const GET_WITH_ORIGIN: &[u8] =
    b"GET / HTTP/1.1\r\nHost: ex.com\r\nOrigin: https://evil.example\r\n\r\n";

#[test]
fn cors_fires_on_reflected_origin_with_credentials() {
    let resp = b"HTTP/1.1 200 OK\r\n\
Access-Control-Allow-Origin: https://evil.example\r\n\
Access-Control-Allow-Credentials: true\r\n\r\n{}";
    let v = view("https", GET_WITH_ORIGIN, resp);
    let out = PermissiveCors.inspect(&v);
    assert!(has_rule(&out, "cors.permissive"));
    assert_eq!(out[0].severity, artemis_scanner::Severity::High);
}

#[test]
fn cors_fires_on_wildcard_with_credentials() {
    let resp = b"HTTP/1.1 200 OK\r\n\
Access-Control-Allow-Origin: *\r\n\
Access-Control-Allow-Credentials: true\r\n\r\n{}";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&PermissiveCors.inspect(&v), "cors.permissive"));
}

#[test]
fn cors_fires_on_null_origin() {
    let resp = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: null\r\n\r\n{}";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&PermissiveCors.inspect(&v), "cors.permissive"));
}

#[test]
fn cors_quiet_on_plain_wildcard() {
    // `*` without credentials is a normal public-API policy.
    let resp = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\r\n{}";
    let v = view("https", GET_ROOT, resp);
    assert!(PermissiveCors.inspect(&v).is_empty());
}

#[test]
fn cors_quiet_on_same_origin_reflection() {
    // Reflecting the site's own origin is benign.
    let req = b"GET / HTTP/1.1\r\nHost: ex.com\r\nOrigin: https://ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\n\
Access-Control-Allow-Origin: https://ex.com\r\n\
Access-Control-Allow-Credentials: true\r\n\r\n{}";
    let v = view("https", req, resp);
    assert!(PermissiveCors.inspect(&v).is_empty());
}

#[test]
fn cors_quiet_when_no_acao_header() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
    let v = view("https", GET_WITH_ORIGIN, resp);
    assert!(PermissiveCors.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// header.missing_xcto
// ---------------------------------------------------------------------------

#[test]
fn missing_xcto_fires_on_html_without_header() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&MissingXcto.inspect(&v), "header.missing_xcto"));
}

#[test]
fn missing_xcto_quiet_with_nosniff() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Content-Type-Options: nosniff\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingXcto.inspect(&v).is_empty());
}

#[test]
fn missing_xcto_fires_on_wrong_value() {
    // Present but not `nosniff` is still unsafe.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Content-Type-Options: foo\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&MissingXcto.inspect(&v), "header.missing_xcto"));
}

#[test]
fn missing_xcto_quiet_on_non_html() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingXcto.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// header.missing_referrer_policy
// ---------------------------------------------------------------------------

#[test]
fn missing_referrer_policy_fires() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(
        &MissingReferrerPolicy.inspect(&v),
        "header.missing_referrer_policy"
    ));
}

#[test]
fn missing_referrer_policy_quiet_when_present() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nReferrer-Policy: no-referrer\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingReferrerPolicy.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// header.missing_permissions_policy
// ---------------------------------------------------------------------------

#[test]
fn missing_permissions_policy_fires() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(
        &MissingPermissionsPolicy.inspect(&v),
        "header.missing_permissions_policy"
    ));
}

#[test]
fn missing_permissions_policy_quiet_when_present() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nPermissions-Policy: geolocation=()\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingPermissionsPolicy.inspect(&v).is_empty());
}

#[test]
fn missing_permissions_policy_quiet_with_legacy_feature_policy() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nFeature-Policy: geolocation 'none'\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(MissingPermissionsPolicy.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// cache.sensitive
// ---------------------------------------------------------------------------

#[test]
fn cache_sensitive_fires_on_set_cookie_without_cache_control() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc\r\n\r\n<html>hi</html>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&SensitiveCache.inspect(&v), "cache.sensitive"));
}

#[test]
fn cache_sensitive_fires_on_authed_request_with_public_cache() {
    let req = b"GET /account HTTP/1.1\r\nHost: ex.com\r\nAuthorization: Bearer x\r\n\r\n";
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: public, max-age=60\r\n\r\n<html>acct</html>";
    let v = view("https", req, resp);
    assert!(has_rule(&SensitiveCache.inspect(&v), "cache.sensitive"));
}

#[test]
fn cache_sensitive_quiet_with_no_store() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc\r\nCache-Control: no-store\r\n\r\n<html>hi</html>";
    let v = view("https", GET_ROOT, resp);
    assert!(SensitiveCache.inspect(&v).is_empty());
}

#[test]
fn cache_sensitive_quiet_when_not_sensitive() {
    // No cookie set and no auth on the request -> nothing user-specific.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>public</html>";
    let v = view("https", GET_ROOT, resp);
    assert!(SensitiveCache.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// form.password_autocomplete
// ---------------------------------------------------------------------------

#[test]
fn password_autocomplete_fires_on_unprotected_field() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<form><input type=\"password\" name=\"pw\"></form>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(
        &PasswordAutocomplete.inspect(&v),
        "form.password_autocomplete"
    ));
}

#[test]
fn password_autocomplete_quiet_with_input_autocomplete_off() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<form><input type=\"password\" name=\"pw\" autocomplete=\"off\"></form>";
    let v = view("https", GET_ROOT, resp);
    assert!(PasswordAutocomplete.inspect(&v).is_empty());
}

#[test]
fn password_autocomplete_quiet_with_form_level_off() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<form autocomplete=\"off\"><input type=\"password\" name=\"pw\"></form>";
    let v = view("https", GET_ROOT, resp);
    assert!(PasswordAutocomplete.inspect(&v).is_empty());
}

#[test]
fn password_autocomplete_quiet_without_password_field() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<form><input type=\"text\" name=\"q\"></form>";
    let v = view("https", GET_ROOT, resp);
    assert!(PasswordAutocomplete.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// content.mixed
// ---------------------------------------------------------------------------

#[test]
fn mixed_content_fires_on_http_script() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<html><head><script src=\"http://cdn.example/app.js\"></script></head></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&MixedContent.inspect(&v), "content.mixed"));
}

#[test]
fn mixed_content_quiet_when_all_https() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<html><head><script src=\"https://cdn.example/app.js\"></script></head></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(MixedContent.inspect(&v).is_empty());
}

#[test]
fn mixed_content_quiet_on_plain_http_page() {
    // A page already served over http has no "mixed" content to speak of.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<html><script src=\"http://cdn.example/app.js\"></script></html>";
    let v = view("http", GET_ROOT, resp);
    assert!(MixedContent.inspect(&v).is_empty());
}

#[test]
fn mixed_content_quiet_on_plain_link() {
    // A normal anchor link over http is not active mixed content.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<html><a href=\"http://example.com/page\">link</a></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(MixedContent.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// info.directory_listing
// ---------------------------------------------------------------------------

#[test]
fn directory_listing_fires_on_apache_index() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1></body></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(
        &DirectoryListing.inspect(&v),
        "info.directory_listing"
    ));
}

#[test]
fn directory_listing_quiet_on_normal_page() {
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Welcome</body></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(DirectoryListing.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// info.private_leak
// ---------------------------------------------------------------------------

#[test]
fn private_leak_fires_on_rfc1918_ip() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbackend at 10.0.12.5 failed";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&PrivateLeak.inspect(&v), "info.private_leak"));
}

#[test]
fn private_leak_fires_on_internal_hostname() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nproxied via db01.internal here";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(&PrivateLeak.inspect(&v), "info.private_leak"));
}

#[test]
fn private_leak_quiet_on_public_ip_and_single_email() {
    // Public DNS IP + one contact email is normal and must not fire.
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nResolver 8.8.8.8, contact us@ex.com";
    let v = view("https", GET_ROOT, resp);
    assert!(PrivateLeak.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// info.verbose_www_authenticate
// ---------------------------------------------------------------------------

#[test]
fn verbose_www_authenticate_fires_on_revealing_realm() {
    let resp =
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"192.168.1.1 Admin\"\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(
        &VerboseWwwAuthenticate.inspect(&v),
        "info.verbose_www_authenticate"
    ));
}

#[test]
fn verbose_www_authenticate_quiet_on_generic_realm() {
    let resp = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Restricted\"\r\n\r\n";
    let v = view("https", GET_ROOT, resp);
    assert!(VerboseWwwAuthenticate.inspect(&v).is_empty());
}

#[test]
fn verbose_www_authenticate_quiet_without_header() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(VerboseWwwAuthenticate.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// exposure.api_docs
// ---------------------------------------------------------------------------

#[test]
fn api_docs_fires_on_openapi_json() {
    let req = b"GET /openapi.json HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\
{\"openapi\":\"3.0.0\",\"paths\":{}}";
    let v = view("https", req, resp);
    assert!(has_rule(&ExposedApiDocs.inspect(&v), "exposure.api_docs"));
}

#[test]
fn api_docs_fires_on_graphql() {
    let req = b"POST /graphql HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\
{\"data\":{\"__schema\":{}}}";
    let v = view("https", req, resp);
    assert!(has_rule(&ExposedApiDocs.inspect(&v), "exposure.api_docs"));
}

#[test]
fn api_docs_quiet_when_not_served() {
    // Path matches but the server 404s -> not actually exposed.
    let req = b"GET /openapi.json HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp =
        b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{\"error\":\"nf\"}";
    let v = view("https", req, resp);
    assert!(ExposedApiDocs.inspect(&v).is_empty());
}

#[test]
fn api_docs_quiet_on_normal_path() {
    let req = b"GET /index.html HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>";
    let v = view("https", req, resp);
    assert!(ExposedApiDocs.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// exposure.backup_file
// ---------------------------------------------------------------------------

#[test]
fn backup_file_fires_on_bak() {
    let req = b"GET /config.php.bak HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n<?php $db='secret';";
    let v = view("https", req, resp);
    assert!(has_rule(&BackupFile.inspect(&v), "exposure.backup_file"));
}

#[test]
fn backup_file_fires_on_git_config() {
    let req = b"GET /.git/config HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n[core]\nrepositoryformatversion = 0";
    let v = view("https", req, resp);
    assert!(has_rule(&BackupFile.inspect(&v), "exposure.backup_file"));
}

#[test]
fn backup_file_fires_on_dotenv() {
    let req = b"GET /.env HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nDB_PASSWORD=hunter2";
    let v = view("https", req, resp);
    assert!(has_rule(&BackupFile.inspect(&v), "exposure.backup_file"));
}

#[test]
fn backup_file_quiet_when_not_served() {
    let req = b"GET /config.php.bak HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\nnot found";
    let v = view("https", req, resp);
    assert!(BackupFile.inspect(&v).is_empty());
}

#[test]
fn backup_file_quiet_on_normal_path() {
    let req = b"GET /app.js HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\nconsole.log(1)";
    let v = view("https", req, resp);
    assert!(BackupFile.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// info.default_cred_page
// ---------------------------------------------------------------------------

#[test]
fn default_cred_page_fires_on_login_with_default_creds_text() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<html><body><p>Default password: admin</p>\
<form><input type=\"password\" name=\"pw\"></form></body></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(has_rule(
        &DefaultCredPage.inspect(&v),
        "info.default_cred_page"
    ));
}

#[test]
fn default_cred_page_quiet_without_mention() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<html><body><form><input type=\"password\" name=\"pw\"></form></body></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(DefaultCredPage.inspect(&v).is_empty());
}

#[test]
fn default_cred_page_quiet_without_password_field() {
    // Text mentions default credentials but there's no login form (e.g. a docs page).
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
<html><body><p>The default credentials are documented in the manual.</p></body></html>";
    let v = view("https", GET_ROOT, resp);
    assert!(DefaultCredPage.inspect(&v).is_empty());
}

// ---------------------------------------------------------------------------
// Registry-level wiring
// ---------------------------------------------------------------------------

#[test]
fn register_installs_exactly_count_checks() {
    let mut reg = PassiveRegistry::new();
    passive::register(&mut reg);
    assert_eq!(reg.len(), passive::COUNT);
    assert_eq!(passive::COUNT, 21);
}

#[test]
fn register_installs_unique_rule_ids() {
    // Every passive check must expose a distinct rule id.
    let mut reg = PassiveRegistry::new();
    passive::register(&mut reg);
    let mut ids: Vec<&str> = reg.describe().into_iter().map(|(id, _, _)| id).collect();
    let total = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), total, "duplicate passive rule id present");
    assert_eq!(total, passive::COUNT);
}

#[test]
fn registry_trips_many_checks_at_once() {
    let req = b"GET /search?q=reflectme HTTP/1.1\r\nHost: ex.com\r\n\r\n";
    let resp = b"HTTP/1.1 500 Internal Server Error\r\n\
Content-Type: text/html\r\n\
Server: Apache/2.4.1\r\n\
Set-Cookie: sid=xyz123\r\n\
\r\n\
<html>You searched for reflectme. key=AKIAIOSFODNN7EXAMPLE \
Traceback (most recent call last):</html>";
    let v = view("https", req, resp);

    let mut reg = PassiveRegistry::new();
    passive::register(&mut reg);
    let out = reg.inspect_all(&v);

    // All of these rule ids should be represented by this single exchange.
    for rule in [
        "header.missing_hsts",
        "header.missing_csp",
        "header.missing_xfo",
        "header.missing_xcto",
        "header.missing_referrer_policy",
        "header.missing_permissions_policy",
        "cookie.insecure_flags",
        "info.server_version",
        "secret.exposed",
        "info.stack_trace",
        "info.reflected_input",
    ] {
        assert!(has_rule(&out, rule), "expected {rule} to fire");
    }
}

#[test]
fn passive_checks_read_compressed_and_chunked_bodies() {
    use std::io::Write;
    let page = b"<p>AKIAIOSFODNN7EXAMPLE</p>";
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(page).unwrap();
    let mut gzipped = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
    gzipped.extend(gz.finish().unwrap());
    let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for part in page.chunks(10) {
        chunked.extend(format!("{:x}\r\n", part.len()).bytes());
        chunked.extend(part);
        chunked.extend(b"\r\n");
    }
    chunked.extend(b"0\r\n\r\n");
    for resp in [gzipped, chunked] {
        let v = view("https", GET_ROOT, &resp);
        assert_eq!(&v.resp_body[..], page);
        assert_eq!(ExposedSecret.inspect(&v).len(), 1);
    }
}
