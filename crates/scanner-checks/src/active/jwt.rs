//! JSON Web Token (JWT) authentication flaws.
//!
//! When a value at an insertion point is a JWT (an `Authorization: Bearer` header,
//! a session cookie, or a JSON field), this check forges variants of it and
//! replays them, judging by whether the forgery is *accepted* — i.e. its response
//! matches the valid-token response and differs from a known-bad token's. Three
//! classic weaknesses are probed:
//!
//! * **`alg: none`** — strip the signature and set the algorithm to `none`; a
//!   server that honours it accepts unsigned tokens.
//! * **Weak HMAC secret** — re-sign the (unchanged) claims with `HS256` under a
//!   short list of common/default secrets; a hit means the signing key is
//!   guessable, so an attacker can mint arbitrary tokens.
//! * **RS→HS algorithm confusion** (best-effort) — for an asymmetric token
//!   (`RS*`/`ES*`/`PS*`), switch the header to `HS256` and sign with the common
//!   secrets; a server that verifies an `HS256` token using its RSA *public* key
//!   as the HMAC secret is exploitable.
//!
//! The oracle is a response differential (status + body length), and the check
//! only judges when the valid and known-bad responses are themselves
//! distinguishable — otherwise it cannot tell acceptance from rejection and stays
//! silent (no false positive).

use artemis_scanner::{
    ActiveCheck, ActiveCtx, Confidence, InsertionPoint, NewFinding, PointKind, Severity,
};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::{finding, similar_len};

type HmacSha256 = Hmac<Sha256>;

/// Common / default HMAC signing secrets to try. Generic dev defaults, not
/// app-specific — the same list is useful against any JWT-signing service.
const COMMON_SECRETS: &[&str] = &[
    "secret",
    "changeme",
    "password",
    "admin",
    "jwt",
    "key",
    "test",
    "123456",
    "your-256-bit-secret",
    "secretKey",
];

/// A parsed response fingerprint for the differential oracle.
#[derive(Clone, Copy)]
struct Fp {
    status: u16,
    len: usize,
}

impl Fp {
    /// Two responses "look the same" when status matches and bodies are the same
    /// size bucket.
    fn same(&self, other: &Fp) -> bool {
        self.status == other.status && similar_len(self.len, other.len)
    }
}

/// JWT authentication flaws.
pub struct JwtFlaws;

#[async_trait]
impl ActiveCheck for JwtFlaws {
    fn id(&self) -> &'static str {
        "jwt.flaws"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn description(&self) -> &'static str {
        "JWT flaws: alg=none, weak HMAC secret, or RS→HS algorithm confusion accepts a forged token"
    }

    fn wants(&self, point: &InsertionPoint) -> bool {
        // Only points whose value is a JWT, and only the kinds that typically
        // carry one.
        matches!(
            point.kind,
            PointKind::Header | PointKind::Cookie | PointKind::JsonField | PointKind::Query
        ) && parse_jwt(&point.value).is_some()
    }

    async fn run(&self, ctx: &ActiveCtx, point: &InsertionPoint) -> Vec<NewFinding> {
        let Some(jwt) = parse_jwt(&point.value) else {
            return Vec::new();
        };

        // Baselines: the valid token (as-is) and a known-bad token (signature
        // corrupted). We can only judge acceptance if these two differ.
        let valid = match fingerprint(ctx, point, &jwt.wrap(&jwt.original)).await {
            Some(f) => f,
            None => return Vec::new(),
        };
        let tampered = jwt.wrap(&jwt.tampered());
        let bad = match fingerprint(ctx, point, &tampered).await {
            Some(f) => f,
            None => return Vec::new(),
        };
        if valid.same(&bad) {
            // The endpoint doesn't visibly distinguish a good token from a bad
            // one here — we cannot tell acceptance from rejection. Stay silent.
            return Vec::new();
        }

        // Build the forged-token candidates.
        let candidates = jwt.forgeries();

        for (weakness, token) in candidates {
            let Some(fp) = fingerprint(ctx, point, &jwt.wrap(&token)).await else {
                continue;
            };
            // Accepted = looks like the valid-token response AND not like the
            // rejected one.
            if fp.same(&valid) && !fp.same(&bad) {
                return vec![finding(
                    ctx,
                    point,
                    self.id(),
                    "JWT authentication flaw",
                    self.severity(),
                    Confidence::Firm,
                    format!(
                        "A forged JSON Web Token was accepted at this insertion point ({weakness}). \
                         The server does not correctly verify token signatures, so an attacker can \
                         mint tokens with arbitrary claims (e.g. elevate to an admin user). \
                         Reject `alg: none`, pin the expected algorithm, and use a strong, secret \
                         signing key (for asymmetric tokens, verify with the public key only)."
                    ),
                    format!(
                        "forged token ({weakness}) returned HTTP {} ~{} B, matching the valid token \
                         (HTTP {} ~{} B) and unlike the rejected token (HTTP {} ~{} B)",
                        fp.status, fp.len, valid.status, valid.len, bad.status, bad.len
                    ),
                )];
            }
        }
        Vec::new()
    }
}

/// Send `token_value` at `point` (re-adding any auth-scheme prefix via
/// [`Jwt::wrap`], already applied by callers) and fingerprint the response.
async fn fingerprint(ctx: &ActiveCtx, point: &InsertionPoint, value: &str) -> Option<Fp> {
    let resp = ctx.send_mutated(point, value).await.ok()?;
    let len = super::body_slice(&resp.raw).len();
    Some(Fp {
        status: resp.status,
        len,
    })
}

/// A parsed JWT plus the original insertion-point value's framing (e.g. a
/// `Bearer ` prefix), so a forged token can be re-inserted exactly where the
/// original sat.
struct Jwt {
    /// Prefix that preceded the token in the point value (`"Bearer "` or `""`).
    prefix: String,
    /// The original, untouched token string.
    original: String,
    header_b64: String,
    payload_b64: String,
    /// The `alg` from the header (e.g. `HS256`, `RS256`).
    alg: String,
}

impl Jwt {
    /// Re-attach the original prefix to a (possibly forged) token.
    fn wrap(&self, token: &str) -> String {
        format!("{}{token}", self.prefix)
    }

    /// The token with an invalid signature of the original length, so a page that
    /// only echoes the token answers both with the same body size.
    fn tampered(&self) -> String {
        let sig_len = self.original.split('.').nth(2).map_or(0, str::len);
        // `Q` leaves the trailing bits clear, so strict decoders accept it.
        let sig = "Q".repeat(if sig_len == 0 { 10 } else { sig_len });
        format!("{}.{}.{sig}", self.header_b64, self.payload_b64)
    }

    /// The `(weakness, token)` forgeries to try, ordered cheapest-signal first.
    fn forgeries(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let header_val: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&self.header_b64).unwrap_or_default())
                .unwrap_or(serde_json::Value::Null);

        // --- alg: none (several spellings; with and without a trailing dot) ---
        for alg in ["none", "None", "NONE"] {
            let mut h = header_val.clone();
            if let Some(obj) = h.as_object_mut() {
                obj.insert("alg".into(), serde_json::Value::String(alg.into()));
            }
            let hb64 = b64_json(&h);
            out.push((
                format!("alg={alg} signature stripping"),
                format!("{hb64}.{}.", self.payload_b64),
            ));
            out.push((
                format!("alg={alg} signature stripping"),
                format!("{hb64}.{}", self.payload_b64),
            ));
        }

        // --- Weak HMAC secret (HS*) or RS→HS confusion (asymmetric) ----------
        let is_symmetric = self.alg.to_ascii_uppercase().starts_with("HS");
        // Header set to HS256 for both paths (confusion needs the switch; weak
        // HMAC keeps HS, and HS256 is the dominant case).
        let mut h = header_val.clone();
        if let Some(obj) = h.as_object_mut() {
            obj.insert("alg".into(), serde_json::Value::String("HS256".into()));
        }
        let hb64 = b64_json(&h);
        let signing_input = format!("{hb64}.{}", self.payload_b64);
        for secret in COMMON_SECRETS {
            let sig = hs256_sign(&signing_input, secret.as_bytes());
            let token = format!("{signing_input}.{sig}");
            let weakness = if is_symmetric {
                format!("weak HMAC secret `{secret}`")
            } else {
                format!("RS→HS algorithm confusion, HMAC secret `{secret}`")
            };
            out.push((weakness, token));
        }
        out
    }
}

/// Parse an insertion-point value into a [`Jwt`], or `None` if it is not a JWT.
/// Accepts an optional `Bearer ` (case-insensitive) prefix. Requires a header and
/// payload that base64url-decode to JSON, with an `alg` in the header.
fn parse_jwt(value: &str) -> Option<Jwt> {
    let (prefix, token) = split_scheme(value);
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let header_b64 = parts[0];
    let payload_b64 = parts[1];
    let header_bytes = URL_SAFE_NO_PAD.decode(header_b64).ok()?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes).ok()?;
    let alg = header.get("alg")?.as_str()?.to_string();
    // The payload must also be JSON for this to be a JWT (not just any dotted
    // base64), which keeps us off arbitrary tokens.
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    serde_json::from_slice::<serde_json::Value>(&payload_bytes).ok()?;
    Some(Jwt {
        prefix: prefix.to_string(),
        original: token.to_string(),
        header_b64: header_b64.to_string(),
        payload_b64: payload_b64.to_string(),
        alg,
    })
}

/// Split a leading auth scheme (`Bearer `) off a value, returning `(prefix, rest)`.
fn split_scheme(value: &str) -> (&str, &str) {
    let v = value.trim_start();
    if v.len() >= 7 && v[..7].eq_ignore_ascii_case("Bearer ") {
        let idx = value.len() - v.len() + 7;
        (&value[..idx], value[idx..].trim_start())
    } else {
        ("", value)
    }
}

/// base64url-encode a JSON value's compact serialization (no padding).
fn b64_json(v: &serde_json::Value) -> String {
    let bytes = serde_json::to_vec(v).unwrap_or_default();
    URL_SAFE_NO_PAD.encode(bytes)
}

/// HMAC-SHA256 sign `input` with `key`, base64url (no padding).
fn hs256_sign(input: &str, key: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(input.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_jwt(alg: &str, secret: &[u8]) -> String {
        let h = b64_json(&serde_json::json!({"alg": alg, "typ": "JWT"}));
        let p = b64_json(&serde_json::json!({"sub": "user", "admin": false}));
        let input = format!("{h}.{p}");
        let s = hs256_sign(&input, secret);
        format!("{input}.{s}")
    }

    #[test]
    fn parses_bearer_prefixed_jwt() {
        let tok = make_jwt("HS256", b"secret");
        let value = format!("Bearer {tok}");
        let jwt = parse_jwt(&value).expect("parses");
        assert_eq!(jwt.prefix, "Bearer ");
        assert_eq!(jwt.alg, "HS256");
        assert_eq!(jwt.wrap(&jwt.original), value);
    }

    #[test]
    fn rejects_non_jwt_values() {
        assert!(parse_jwt("just-a-session-id").is_none());
        assert!(parse_jwt("a.b.c").is_none()); // not base64/JSON
        assert!(parse_jwt("").is_none());
    }

    #[test]
    fn forgeries_include_none_and_weak_secret() {
        let tok = make_jwt("HS256", b"secret");
        let jwt = parse_jwt(&tok).unwrap();
        let forged = jwt.forgeries();
        assert!(forged.iter().any(|(w, _)| w.contains("alg=none")));
        assert!(forged.iter().any(|(w, _)| w.contains("weak HMAC secret")));
        // A weak-secret forgery re-signed with the real secret round-trips.
        let good = forged
            .iter()
            .find(|(w, _)| w.contains("`secret`"))
            .expect("secret candidate present");
        let parts: Vec<&str> = good.1.split('.').collect();
        assert_eq!(parts.len(), 3);
        let expect = hs256_sign(&format!("{}.{}", parts[0], parts[1]), b"secret");
        assert_eq!(parts[2], expect);
    }

    #[test]
    fn asymmetric_token_yields_confusion_forgeries() {
        // We can't make a real RS256 token here, but parse_jwt only needs a JSON
        // header+payload; the forgery path keys off the alg string.
        let h = b64_json(&serde_json::json!({"alg": "RS256", "typ": "JWT"}));
        let p = b64_json(&serde_json::json!({"sub": "user"}));
        let tok = format!("{h}.{p}.c2ln"); // bogus signature, irrelevant to parse
        let jwt = parse_jwt(&tok).unwrap();
        assert!(jwt
            .forgeries()
            .iter()
            .any(|(w, _)| w.contains("RS→HS algorithm confusion")));
    }
}
