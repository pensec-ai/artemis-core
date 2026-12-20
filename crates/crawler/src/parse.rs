//! HTML → links / forms / assets, using the `scraper` crate.
//!
//! Extracts `<a href>`, `<form>` (action + method + field names),
//! `<script src>`, `<link href>`, and `<img src>`. Every relative URL is
//! resolved against the page URL with [`Url::join`], and fragment-only or
//! unparseable references are dropped.

use scraper::{Html, Selector};
use url::Url;

/// A form discovered on a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredForm {
    /// Resolved absolute submission URL (the form's `action`, or the page URL
    /// when `action` is absent).
    pub action: Url,
    /// Uppercased HTTP method (`GET` by default).
    pub method: String,
    /// Named input / select / textarea field names, in document order.
    pub fields: Vec<String>,
}

impl DiscoveredForm {
    /// A urlencoded body skeleton (`a=&b=`) for POST seeds, or `None` for GET
    /// forms (whose fields ride in the query string instead).
    pub fn body_template(&self) -> Option<String> {
        if self.method == "GET" || self.fields.is_empty() {
            return None;
        }
        Some(
            self.fields
                .iter()
                .map(|f| format!("{}=", urlencode(f)))
                .collect::<Vec<_>>()
                .join("&"),
        )
    }
}

/// The result of parsing one HTML page.
#[derive(Debug, Clone, Default)]
pub struct ParsedPage {
    /// `<a href>` targets, resolved and absolute.
    pub links: Vec<Url>,
    /// `<script src>`, `<link href>`, `<img src>` targets, resolved.
    pub assets: Vec<Url>,
    /// `<form>` elements with their fields.
    pub forms: Vec<DiscoveredForm>,
}

/// Parse `html` relative to `base`, extracting links, assets, and forms.
///
/// `base` is the URL the page was fetched from; all relative references
/// resolve against it. Parsing never fails — malformed markup yields whatever
/// could be recovered, matching browser leniency.
pub fn parse_html(base: &Url, html: &str) -> ParsedPage {
    let doc = Html::parse_document(html);
    let mut page = ParsedPage::default();

    // Selectors are parsed from static strings, so `unwrap` cannot panic.
    let a = Selector::parse("a[href]").expect("static selector");
    let script = Selector::parse("script[src]").expect("static selector");
    let link = Selector::parse("link[href]").expect("static selector");
    let img = Selector::parse("img[src]").expect("static selector");
    let form_sel = Selector::parse("form").expect("static selector");
    let field_sel =
        Selector::parse("input[name], select[name], textarea[name]").expect("static selector");

    for el in doc.select(&a) {
        if let Some(u) = el.value().attr("href").and_then(|h| resolve(base, h)) {
            page.links.push(u);
        }
    }
    for el in doc.select(&script) {
        if let Some(u) = el.value().attr("src").and_then(|h| resolve(base, h)) {
            page.assets.push(u);
        }
    }
    for el in doc.select(&link) {
        if let Some(u) = el.value().attr("href").and_then(|h| resolve(base, h)) {
            page.assets.push(u);
        }
    }
    for el in doc.select(&img) {
        if let Some(u) = el.value().attr("src").and_then(|h| resolve(base, h)) {
            page.assets.push(u);
        }
    }

    for form in doc.select(&form_sel) {
        let method = form
            .value()
            .attr("method")
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "GET".to_string());
        let action = match form.value().attr("action") {
            Some(a) if !a.trim().is_empty() => resolve(base, a).unwrap_or_else(|| base.clone()),
            // A form with no action submits to the page it lives on.
            _ => base.clone(),
        };
        let fields: Vec<String> = form
            .select(&field_sel)
            .filter_map(|f| f.value().attr("name"))
            .map(|n| n.to_string())
            .collect();
        page.forms.push(DiscoveredForm {
            action,
            method,
            fields,
        });
    }

    page
}

/// Resolve `href` against `base`, dropping fragment-only and unparseable
/// references and anything that isn't http(s).
fn resolve(base: &Url, href: &str) -> Option<Url> {
    let href = href.trim();
    if href.is_empty() || href.starts_with('#') {
        return None;
    }
    // Skip non-navigable schemes early.
    let lower = href.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("data:")
    {
        return None;
    }
    let mut u = base.join(href).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    // Normalize away the fragment; it never affects what we fetch.
    u.set_fragment(None);
    Some(u)
}

/// Minimal application/x-www-form-urlencoded key escaping for body templates.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r##"
        <html><body>
          <a href="/about">About</a>
          <a href="sub/page.html">Rel</a>
          <a href="https://other.example/x">Abs</a>
          <a href="#frag">Fragment</a>
          <a href="mailto:a@b.c">Mail</a>
          <script src="/static/app.js"></script>
          <link rel="stylesheet" href="/static/site.css">
          <img src="images/logo.png">
          <form action="/login" method="post">
            <input name="username" type="text">
            <input name="password" type="password">
            <input type="submit" value="Go">
          </form>
          <form>
            <input name="q" type="text">
          </form>
        </body></html>
    "##;

    #[test]
    fn extracts_and_resolves_links() {
        let base = Url::parse("https://site.example/dir/index.html").unwrap();
        let page = parse_html(&base, FIXTURE);
        let links: Vec<String> = page.links.iter().map(|u| u.to_string()).collect();
        assert!(links.contains(&"https://site.example/about".to_string()));
        assert!(links.contains(&"https://site.example/dir/sub/page.html".to_string()));
        assert!(links.contains(&"https://other.example/x".to_string()));
        // Fragment-only and mailto links are dropped.
        assert_eq!(links.len(), 3);
    }

    #[test]
    fn extracts_assets() {
        let base = Url::parse("https://site.example/dir/index.html").unwrap();
        let page = parse_html(&base, FIXTURE);
        let assets: Vec<String> = page.assets.iter().map(|u| u.to_string()).collect();
        assert!(assets.contains(&"https://site.example/static/app.js".to_string()));
        assert!(assets.contains(&"https://site.example/static/site.css".to_string()));
        assert!(assets.contains(&"https://site.example/dir/images/logo.png".to_string()));
    }

    #[test]
    fn extracts_forms_with_fields_and_template() {
        let base = Url::parse("https://site.example/dir/index.html").unwrap();
        let page = parse_html(&base, FIXTURE);
        assert_eq!(page.forms.len(), 2);

        let login = &page.forms[0];
        assert_eq!(login.method, "POST");
        assert_eq!(login.action.to_string(), "https://site.example/login");
        assert_eq!(login.fields, vec!["username", "password"]);
        assert_eq!(
            login.body_template().as_deref(),
            Some("username=&password=")
        );

        let search = &page.forms[1];
        assert_eq!(search.method, "GET");
        // A GET form with no action submits to the page URL.
        assert_eq!(search.action.to_string(), base.to_string());
        assert_eq!(search.fields, vec!["q"]);
        assert_eq!(search.body_template(), None);
    }
}
