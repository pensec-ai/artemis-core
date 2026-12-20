//! Separating evidence from echo: helpers that keep a check from treating its
//! own payload, reflected by the server, as proof of a vulnerability.

use artemis_scanner::ActiveCtx;
use regex::{bytes, Regex};
use std::collections::BTreeSet;

use super::body_slice;

/// First match of `signature` in `response` that the payload caused: its text
/// is neither in `payload` nor on the unmodified page. Comparing the matched
/// text rather than whole echoes also covers truncated and partially filtered
/// reflections. The baseline is only requested when something matched.
pub(crate) async fn new_signature(
    ctx: &ActiveCtx,
    signature: &Regex,
    response: &[u8],
    payload: &str,
) -> Option<String> {
    let found = signatures(signature, response, payload);
    if found.is_empty() {
        return None;
    }
    let baseline = ctx.send_baseline().await.ok()?;
    let baseline = String::from_utf8_lossy(&baseline.raw);
    found.into_iter().find(|m| !baseline.contains(m.as_str()))
}

fn signatures(signature: &Regex, response: &[u8], payload: &str) -> BTreeSet<String> {
    signature
        .find_iter(&String::from_utf8_lossy(response))
        .map(|m| m.as_str())
        .filter(|m| !payload.contains(m))
        .map(str::to_string)
        .collect()
}

/// Body length with every echo of `payload` counted as if it were `value`, so
/// payloads that grow differently under output encoding (`&&` becomes
/// `&amp;&amp;`, `||` is unchanged) compare equal when merely reflected.
pub(crate) fn len_without_echo(raw: &[u8], payload: &str, value: &str) -> usize {
    let body = body_slice(raw);
    let pattern = encodings(payload)
        .iter()
        .map(|e| regex::escape(e))
        .collect::<Vec<_>>()
        .join("|");
    let Ok(echo) = bytes::Regex::new(&pattern) else {
        return body.len();
    };
    let (count, echoed) = echo
        .find_iter(body)
        .fold((0, 0), |(n, len), m| (n + 1, len + m.len()));
    body.len() - echoed + count * value.len()
}

/// `payload` as servers commonly write it back: raw, HTML-escaped,
/// percent-encoded, and as JSON string content.
fn encodings(payload: &str) -> Vec<String> {
    let mut out = vec![payload.to_string()];

    let markup = payload
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    for (double, single) in [
        ("\"", "'"),
        ("&quot;", "'"),
        ("&quot;", "&#39;"),
        ("&quot;", "&#039;"),
        ("&quot;", "&#x27;"),
        ("&#34;", "&#39;"),
    ] {
        out.push(markup.replace('"', double).replace('\'', single));
    }

    // RFC 3986 unreserved only, then the `encodeURIComponent` safe set.
    for safe in ["-_.~", "-_.~!'()*"] {
        let encoded = percent_encode(payload, safe);
        out.push(encoded.replace("%20", "+"));
        out.push(encoded);
    }

    let json = serde_json::Value::from(payload).to_string();
    let json = &json[1..json.len() - 1];
    out.push(json.to_string());
    out.push(json.replace('/', "\\/"));
    // Go's encoding/json escapes HTML metacharacters.
    out.push(
        json.replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e"),
    );
    out
}

fn percent_encode(s: &str, safe: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || safe.as_bytes().contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn signature_must_not_come_from_the_payload() {
        let re = Regex::new("boom|crash").unwrap();
        assert!(signatures(&re, b"ok", "x").is_empty());
        assert!(signatures(&re, b"got: boom", "'boom'").is_empty());
        assert_eq!(
            Vec::from_iter(signatures(&re, b"got 'boom': crash", "'boom'")),
            ["crash"]
        );
    }

    #[test]
    fn echo_length_is_independent_of_output_encoding() {
        let payload = "42' && \"1\"=='</2";
        for echo in [
            "42' && \"1\"=='</2",
            "42' &amp;&amp; \"1\"=='&lt;/2",
            "42&#39; &amp;&amp; &quot;1&quot;==&#39;&lt;/2",
            "42%27%20%26%26%20%221%22%3D%3D%27%3C%2F2",
            "42'+%26%26+%221%22%3D%3D'%3C%2F2",
            r#"42' && \"1\"=='</2"#,
            r#"42' && \"1\"=='<\/2"#,
            r#"42' && \"1\"=='</2"#,
        ] {
            let raw = response(&format!("<p>{echo}</p><i>{echo}</i>"));
            assert_eq!(
                len_without_echo(&raw, payload, "42"),
                "<p>42</p><i>42</i>".len(),
                "{echo}"
            );
        }
    }
}
