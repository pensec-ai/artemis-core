use serde::{Deserialize, Serialize};
use time::{Date, Duration, Month, OffsetDateTime, Time};

use crate::http_util::header_values;

/// A single stored cookie. The field names and JSON shape match the v12
/// `cookie_jars.cookies` column: `{domain,path,name,value,secure,http_only,expires}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    /// Empty string = host-only (matches any host when rendering). A leading
    /// dot is stripped on parse.
    #[serde(default)]
    pub domain: String,
    /// Empty string is treated like `/`.
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub secure: bool,
    #[serde(default)]
    pub http_only: bool,
    /// When the cookie expires, as an HTTP date: the `Expires=` value, or the
    /// time worked out from `Max-Age=`. `None` for a session cookie.
    #[serde(default)]
    pub expires: Option<String>,
}

impl Cookie {
    fn is_expired(&self) -> bool {
        self.expires
            .as_deref()
            .and_then(parse_cookie_date)
            .is_some_and(|at| at <= OffsetDateTime::now_utc())
    }

    /// An empty path means `/`, so the two name the same cookie.
    fn same_cookie(&self, other: &Cookie) -> bool {
        let root = |c: &Cookie| c.path.is_empty() || c.path == "/";
        let same_path = self.path == other.path || (root(self) && root(other));
        self.name == other.name && self.domain == other.domain && same_path
    }
}

/// An ordered set of cookies, deduplicated on `(domain, path, name)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    /// All stored cookies, in insertion order.
    pub fn cookies(&self) -> &[Cookie] {
        &self.cookies
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    /// The value of the first cookie with this name, if any (host-agnostic;
    /// convenient for assertions and simple lookups).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.value.as_str())
    }

    /// Insert or replace a cookie, keyed on `(domain, path, name)`.
    pub fn upsert(&mut self, cookie: Cookie) {
        if let Some(slot) = self.cookies.iter_mut().find(|c| c.same_cookie(&cookie)) {
            *slot = cookie;
        } else {
            self.cookies.push(cookie);
        }
    }

    /// Parse every `Set-Cookie` header in a raw HTTP response and fold the
    /// cookies into this jar. A cookie that arrives expired is a deletion. `default_host` is used as the domain for
    /// host-only cookies (no explicit `Domain=` attribute); pass `""` to leave
    /// them host-agnostic.
    pub fn parse_set_cookie(&mut self, raw_response: &[u8], default_host: &str) {
        for line in header_values(raw_response, "set-cookie") {
            if let Some(cookie) = parse_set_cookie_line(&line, default_host) {
                self.upsert(cookie);
            }
        }
        self.cookies.retain(|c| !c.is_expired());
    }

    /// Render a `Cookie:` header *value* (without the `Cookie:` prefix) for a
    /// request to `host` + `path`, honouring domain/path scoping. Returns
    /// `None` when no cookie matches.
    pub fn cookie_header(&self, host: &str, path: &str) -> Option<String> {
        let mut parts = Vec::new();
        for c in &self.cookies {
            if domain_matches(&c.domain, host) && path_matches(&c.path, path) && !c.is_expired() {
                parts.push(format!("{}={}", c.name, c.value));
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("; "))
        }
    }

    /// Serialise to the JSON array stored in `cookie_jars.cookies`.
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.cookies).unwrap_or_else(|_| "[]".to_string())
    }

    /// Parse a jar from the JSON array stored in `cookie_jars.cookies`, leaving
    /// out cookies that have expired since.
    pub fn from_json(s: &str) -> Self {
        let mut cookies: Vec<Cookie> = serde_json::from_str(s).unwrap_or_default();
        cookies.retain(|c| !c.is_expired());
        Self { cookies }
    }
}

/// Parse one `Set-Cookie` header value into a [`Cookie`].
fn parse_set_cookie_line(line: &str, default_host: &str) -> Option<Cookie> {
    let mut segments = line.split(';');
    let first = segments.next()?.trim();
    let (name, value) = first.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }

    let mut cookie = Cookie {
        name: name.to_string(),
        value: value.trim().to_string(),
        domain: default_host.trim_start_matches('.').to_ascii_lowercase(),
        path: String::new(),
        secure: false,
        http_only: false,
        expires: None,
    };

    let mut max_age = None;
    for seg in segments {
        let seg = seg.trim();
        let (attr, val) = match seg.split_once('=') {
            Some((a, v)) => (a.trim(), v.trim()),
            None => (seg, ""),
        };
        match attr.to_ascii_lowercase().as_str() {
            "domain" => cookie.domain = val.trim_start_matches('.').to_ascii_lowercase(),
            "path" => cookie.path = val.to_string(),
            "secure" => cookie.secure = true,
            "httponly" => cookie.http_only = true,
            "expires" => cookie.expires = Some(val.to_string()),
            "max-age" => max_age = parse_max_age(val).or(max_age),
            _ => {}
        }
    }
    // Max-Age wins over Expires (RFC 6265, section 5.3).
    if let Some(age) = max_age {
        cookie.expires = Some(http_date(OffsetDateTime::now_utc() + age));
    }
    Some(cookie)
}

/// `Max-Age` as a duration, at most 400 days like browsers allow. Zero and
/// negative values expire the cookie at once. `None` when it is not a number.
fn parse_max_age(val: &str) -> Option<Duration> {
    let digits = val.strip_prefix('-').unwrap_or(val);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if val.starts_with('-') {
        return Some(Duration::ZERO);
    }
    let max = Duration::days(400);
    Some(
        val.parse()
            .map_or(max, |secs| Duration::seconds(secs).min(max)),
    )
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

fn http_date(t: OffsetDateTime) -> String {
    format!(
        "{:.3}, {:02} {:.3} {} {:02}:{:02}:{:02} GMT",
        t.weekday().to_string(),
        t.day(),
        t.month().to_string(),
        t.year(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// Parse a cookie date as browsers do (RFC 6265, section 5.1.1): servers send
/// several layouts, so look for the parts in any order.
fn parse_cookie_date(s: &str) -> Option<OffsetDateTime> {
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    for token in s.split(|c: char| !c.is_ascii_alphanumeric() && c != ':') {
        if token.contains(':') {
            let mut parts = token.splitn(3, ':').map(|p| p.parse::<u8>().ok());
            let (h, m, s) = (parts.next()??, parts.next()??, parts.next()??);
            time = time.or(Time::from_hms(h, m, s).ok());
        } else if let Ok(n) = token.parse::<u16>() {
            if day.is_none() && token.len() <= 2 {
                day = Some(n as u8);
            } else if year.is_none() {
                year = Some(match n {
                    0..=69 => n + 2000,
                    70..=99 => n + 1900,
                    _ => n,
                });
            }
        } else if month.is_none() {
            let name = token.get(..3).unwrap_or_default().to_ascii_lowercase();
            month = MONTHS.iter().position(|m| *m == name);
        }
    }
    let month = Month::try_from(month? as u8 + 1).ok()?;
    let date = Date::from_calendar_date(year?.into(), month, day?).ok()?;
    Some(date.with_time(time?).assume_utc())
}

/// Standard cookie domain matching. Empty cookie domain = host-only but with
/// an unknown host, so it matches any host.
fn domain_matches(cookie_domain: &str, host: &str) -> bool {
    if cookie_domain.is_empty() {
        return true;
    }
    let host = host.to_ascii_lowercase();
    host == cookie_domain || host.ends_with(&format!(".{cookie_domain}"))
}

/// Cookie path matching: request path must be the cookie path or below it. An
/// empty cookie path behaves like `/`.
fn path_matches(cookie_path: &str, request_path: &str) -> bool {
    if cookie_path.is_empty() || cookie_path == "/" {
        return true;
    }
    request_path == cookie_path
        || request_path.starts_with(&format!("{cookie_path}/"))
        || request_path.starts_with(cookie_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp_with(set_cookies: &[&str]) -> Vec<u8> {
        let mut s = String::from("HTTP/1.1 200 OK\r\n");
        for sc in set_cookies {
            s.push_str(&format!("Set-Cookie: {sc}\r\n"));
        }
        s.push_str("Content-Length: 0\r\n\r\n");
        s.into_bytes()
    }

    #[test]
    fn parses_two_set_cookies_and_renders_both() {
        let raw = resp_with(&["sid=abc; Path=/; HttpOnly", "theme=dark; Path=/"]);
        let mut jar = CookieJar::new();
        jar.parse_set_cookie(&raw, "example.com");
        assert_eq!(jar.len(), 2);

        let header = jar.cookie_header("example.com", "/dashboard").unwrap();
        assert!(header.contains("sid=abc"), "header: {header}");
        assert!(header.contains("theme=dark"), "header: {header}");
    }

    #[test]
    fn domain_and_path_scoping_respected() {
        let mut jar = CookieJar::new();
        jar.upsert(Cookie {
            name: "a".into(),
            value: "1".into(),
            domain: "example.com".into(),
            path: "/admin".into(),
            secure: false,
            http_only: false,
            expires: None,
        });
        jar.upsert(Cookie {
            name: "b".into(),
            value: "2".into(),
            domain: "other.com".into(),
            path: "/".into(),
            secure: false,
            http_only: false,
            expires: None,
        });

        // Right host, right path subtree -> only `a`.
        let h = jar
            .cookie_header("www.example.com", "/admin/users")
            .unwrap();
        assert_eq!(h, "a=1");
        // Right host but path outside the cookie path -> nothing (a is /admin,
        // b is scoped to other.com).
        assert!(jar.cookie_header("example.com", "/public").is_none());
        // Host scoped to other.com -> only `b`.
        assert_eq!(jar.cookie_header("other.com", "/").unwrap(), "b=2");
    }

    #[test]
    fn json_round_trip() {
        let mut jar = CookieJar::new();
        jar.parse_set_cookie(
            &resp_with(&["sid=xyz; Domain=example.com; Secure; HttpOnly"]),
            "h",
        );
        let json = jar.to_json();
        let back = CookieJar::from_json(&json);
        assert_eq!(jar, back);
        let c = &back.cookies()[0];
        assert!(c.secure && c.http_only);
        assert_eq!(c.domain, "example.com");
    }

    /// A jar holding a live `sid`, after a response with `set_cookie`.
    fn jar_after(set_cookie: &str) -> CookieJar {
        let mut jar = CookieJar::new();
        jar.parse_set_cookie(&resp_with(&["sid=abc"]), "example.com");
        jar.parse_set_cookie(&resp_with(&[set_cookie]), "example.com");
        jar
    }

    #[test]
    fn deleted_cookies_are_dropped() {
        for set_cookie in [
            "sid=; Max-Age=0",
            "sid=; Path=/; Max-Age=-1",
            "sid=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "sid=x; expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/",
            "sid=x; Expires=Sunday, 06-Nov-94 08:49:37 GMT",
            "sid=x; Expires=Sun Nov  6 08:49:37 1994",
            "sid=x; Max-Age=0; Expires=Fri, 01 Jan 2100 00:00:00 GMT",
        ] {
            let jar = jar_after(set_cookie);
            assert!(jar.is_empty(), "{set_cookie}: {jar:?}");
            assert_eq!(jar.cookie_header("example.com", "/"), None);
            assert_eq!(jar.get("sid"), None);
        }
    }

    #[test]
    fn live_cookies_are_kept() {
        for set_cookie in [
            "sid=new",
            "sid=new; Max-Age=3600",
            "sid=new; Max-Age=99999999999999999999",
            "sid=new; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "sid=new; Max-Age=soon",
            "sid=new; Expires=Fri, 01 Jan 2100 00:00:00 GMT",
            "sid=new; Expires=not a date",
        ] {
            let jar = jar_after(set_cookie);
            let header = jar.cookie_header("example.com", "/");
            assert_eq!(header.as_deref(), Some("sid=new"), "{set_cookie}");
        }
    }

    #[test]
    fn a_stored_cookie_expires() {
        let jar = CookieJar::from_json(
            r#"[{"name":"old","value":"1","expires":"Thu, 01 Jan 1970 00:00:00 GMT"},
                {"name":"sid","value":"2","expires":null}]"#,
        );
        assert_eq!(jar.len(), 1);

        // Expiring while held in memory.
        let mut jar = jar_after("sid=abc; Max-Age=60");
        let mut cookie = jar.cookies()[0].clone();
        cookie.expires = Some(http_date(OffsetDateTime::now_utc()));
        jar.upsert(cookie);
        assert_eq!(jar.cookie_header("example.com", "/"), None);
    }
}
