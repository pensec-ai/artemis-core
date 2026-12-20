use artemis_sendengine::SendResponse;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::http_util::first_header;

/// Detects "you have been logged out" responses so a caller can decide to
/// re-run the login macro. Serialises to the v12 `session_rules.logout_detector`
/// JSON shape: `{status, redirect_to, body_regex}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutDetector {
    /// Status codes that indicate a logged-out session (e.g. `[401, 403]`).
    #[serde(default)]
    pub status: Vec<u16>,
    /// A substring that, when present in a 3xx `Location` header, indicates a
    /// redirect to the login page (e.g. `/login`).
    #[serde(default)]
    pub redirect_to: Option<String>,
    /// A regex matched against the response body.
    #[serde(default)]
    pub body_regex: Option<String>,
}

impl LogoutDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Does this response indicate the session is logged out?
    pub fn matches(&self, resp: &SendResponse) -> bool {
        if self.status.contains(&resp.status) {
            return true;
        }

        if let Some(needle) = &self.redirect_to {
            if (300..400).contains(&resp.status) {
                if let Some(loc) = first_header(&resp.raw, "location") {
                    if loc.contains(needle.as_str()) {
                        return true;
                    }
                }
            }
        }

        if let Some(pattern) = &self.body_regex {
            if let Ok(re) = Regex::new(pattern) {
                let body = artemis_core::decoded_body(&resp.raw);
                if re.is_match(&String::from_utf8_lossy(&body)) {
                    return true;
                }
            }
        }

        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn resp(status: u16, raw: &str) -> SendResponse {
        SendResponse {
            status,
            raw: Bytes::from(raw.as_bytes().to_vec()),
            latency_ms: 1,
        }
    }

    #[test]
    fn status_in_list_matches() {
        let d = LogoutDetector {
            status: vec![401, 403],
            ..Default::default()
        };
        assert!(d.matches(&resp(401, "HTTP/1.1 401 Unauthorized\r\n\r\n")));
        assert!(!d.matches(&resp(200, "HTTP/1.1 200 OK\r\n\r\n")));
    }

    #[test]
    fn redirect_to_login_matches() {
        let d = LogoutDetector {
            redirect_to: Some("/login".into()),
            ..Default::default()
        };
        let r = resp(
            302,
            "HTTP/1.1 302 Found\r\nLocation: /login?next=/x\r\n\r\n",
        );
        assert!(d.matches(&r));
        // A 302 elsewhere is fine.
        let r2 = resp(302, "HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n");
        assert!(!d.matches(&r2));
    }

    #[test]
    fn body_regex_matches() {
        let d = LogoutDetector {
            body_regex: Some(r"please log in".into()),
            ..Default::default()
        };
        let r = resp(200, "HTTP/1.1 200 OK\r\n\r\n<h1>please log in</h1>");
        assert!(d.matches(&r));
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                       6\r\nplease\r\n7\r\n log in\r\n0\r\n\r\n";
        assert!(d.matches(&resp(200, chunked)));
    }

    #[test]
    fn normal_200_does_not_match() {
        let d = LogoutDetector {
            status: vec![401],
            redirect_to: Some("/login".into()),
            body_regex: Some("logged out".into()),
        };
        let r = resp(200, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        assert!(!d.matches(&r));
    }
}
