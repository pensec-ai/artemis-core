//! Reflected request input — a cross-site-scripting (XSS) candidate.

use artemis_scanner::{Confidence, Evidence, ExchangeView, NewFinding, PassiveCheck, Severity};

use super::{finding, is_html};

/// Minimum length of a parameter value worth flagging. Shorter values reflect
/// too readily by coincidence to be useful signal.
const MIN_LEN: usize = 4;

/// Flags query-parameter values that appear verbatim in an HTML response body.
/// This does not confirm XSS — the output may be correctly encoded — but marks
/// a candidate worth active testing. One finding per reflected parameter.
pub struct ReflectedInput;

impl PassiveCheck for ReflectedInput {
    fn id(&self) -> &'static str {
        "info.reflected_input"
    }

    fn severity(&self) -> Severity {
        Severity::Info
    }

    fn description(&self) -> &'static str {
        "Query parameter value is reflected verbatim into the HTML response"
    }

    fn inspect(&self, ex: &ExchangeView) -> Vec<NewFinding> {
        if !is_html(ex) || ex.resp_body.is_empty() {
            return Vec::new();
        }
        let body = ex.resp_body_str();

        let mut findings = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for (name, value) in ex.query_params() {
            if value.len() < MIN_LEN {
                continue;
            }
            // Purely numeric values reflect constantly (IDs, counts, pages) and
            // are near-useless as XSS candidates.
            if value.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            // One finding per parameter name, even if it appears twice.
            if seen.contains(&name) {
                continue;
            }
            let Some(off) = body.find(value.as_str()) else {
                continue;
            };
            seen.push(name.clone());

            let ev = Evidence {
                exchange_id: Some(ex.exchange_id.clone()),
                highlights: vec![[off as u64, (off + value.len()) as u64]],
                note: format!("Parameter `{name}`={value} reflected in response body"),
                ..Default::default()
            };
            findings.push(finding(
                ex,
                self.id(),
                &format!("Reflected parameter `{name}` in HTML response"),
                self.severity(),
                Confidence::Tentative,
                Some(format!("param:{name}")),
                format!(
                    "The value of the query parameter `{name}` was reflected \
                     verbatim in the HTML response body.\n\n\
                     If this value is not correctly output-encoded for its \
                     context, an attacker may be able to inject markup or \
                     script (reflected XSS). This passive signal does not \
                     confirm the vulnerability — it flags a candidate for \
                     active testing.\n\n\
                     **Remediation:** contextually output-encode all \
                     user-controlled data (HTML entity, attribute, JS or URL \
                     encoding as appropriate) and apply a Content-Security-\
                     Policy as defence in depth."
                ),
                ev,
            ));
        }
        findings
    }
}
