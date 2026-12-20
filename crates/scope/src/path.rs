//! Path matching that holds up against equivalent spellings of one path.
//!
//! The wire bytes are never changed, so a target can spell `/admin` as
//! `//admin`, `/%61dmin`, `/x/../admin` or `http://host/admin`, and servers
//! disagree on which spellings they accept. Exclude rules match when any
//! reading of the target falls under the prefix, in any letter case; include
//! rules match only when every resolved reading does.

/// Rounds of percent-decoding to consider. Proxies and frameworks stacked in
/// front of an app rarely add up to more than two or three.
const MAX_DECODES: usize = 8;

/// A rule's path prefix in the form targets are compared against.
pub(crate) struct PathPrefix(Vec<u8>);

impl PathPrefix {
    pub(crate) fn new(prefix: &str) -> Self {
        let (path, query) = split_query(prefix.as_bytes());
        Self(join(
            &resolve(&tidy(&percent_decode(path)), false),
            &percent_decode(query),
        ))
    }

    /// True when the prefix covers the whole host.
    pub(crate) fn is_root(&self) -> bool {
        self.0 == b"/"
    }
}

/// Every reading of one request target.
pub(crate) struct PathForms {
    /// Dot segments resolved; what a conforming server would route on.
    resolved: Vec<Vec<u8>>,
    /// Readings of servers that skip or go beyond the standard resolution.
    other: Vec<Vec<u8>>,
}

impl PathForms {
    pub(crate) fn new(target: &str) -> Self {
        let mut forms = Self {
            resolved: Vec::new(),
            other: Vec::new(),
        };
        let target = strip_authority(target.as_bytes());
        forms.add(target);
        // A fragment has no place in a request; some servers drop it and
        // others read it as part of the path.
        if let Some(hash) = target.iter().position(|b| *b == b'#') {
            forms.add(&target[..hash]);
        }
        forms
    }

    fn add(&mut self, target: &[u8]) {
        let (path, query) = split_query(target);
        let (mut path, mut query) = (path.to_vec(), query.to_vec());
        self.other.push(join(&tidy(&path), &query));
        for _ in 0..MAX_DECODES {
            let next = (percent_decode(&path), percent_decode(&query));
            let settled = next.0 == path && next.1 == query;
            (path, query) = next;
            let tidied = tidy(&path);
            self.resolved.push(join(&resolve(&tidied, false), &query));
            self.other.push(join(&resolve(&tidied, true), &query));
            self.other.push(join(&tidied, &query));
            if settled {
                break;
            }
        }
    }

    pub(crate) fn surely_under(&self, prefix: &PathPrefix) -> bool {
        self.resolved.iter().all(|f| f.starts_with(&prefix.0))
    }

    pub(crate) fn maybe_under(&self, prefix: &PathPrefix) -> bool {
        self.resolved
            .iter()
            .chain(&self.other)
            .filter_map(|f| f.get(..prefix.0.len()))
            .any(|f| f.eq_ignore_ascii_case(&prefix.0))
    }
}

/// Reduce an absolute-form target (`http://host/path`) to its path.
fn strip_authority(target: &[u8]) -> &[u8] {
    let Some(colon) = target.iter().position(|b| *b == b':') else {
        return target;
    };
    let scheme = &target[..colon];
    let is_scheme = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b));
    let rest = &target[colon + 1..];
    if !is_scheme || !rest.starts_with(b"/") {
        return target;
    }
    let Some(authority) = rest.strip_prefix(b"//") else {
        return rest;
    };
    let end = authority
        .iter()
        .position(|b| b"/\\?#".contains(b))
        .unwrap_or(authority.len());
    &authority[end..]
}

/// Split before the `?`, which stays with the query.
fn split_query(target: &[u8]) -> (&[u8], &[u8]) {
    let at = target
        .iter()
        .position(|b| *b == b'?')
        .unwrap_or(target.len());
    target.split_at(at)
}

fn join(path: &[u8], query: &[u8]) -> Vec<u8> {
    [path, query].concat()
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' {
            if let (Some(hi), Some(lo)) = (hex(input.get(i + 1)), hex(input.get(i + 2))) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

/// Leading slash, forward slashes only, no empty segments.
fn tidy(path: &[u8]) -> Vec<u8> {
    let mut out = vec![b'/'];
    for &b in path {
        let b = if b == b'\\' { b'/' } else { b };
        if b != b'/' || out.last() != Some(&b'/') {
            out.push(b);
        }
    }
    out
}

/// Resolve `.` and `..` in a tidied path, including the `..;x` spelling Java
/// servers accept. `strip_params` also drops `;x` from ordinary segments.
fn resolve(path: &[u8], strip_params: bool) -> Vec<u8> {
    let mut out: Vec<&[u8]> = Vec::new();
    let mut trailing_slash = true;
    for segment in path.split(|b| *b == b'/').skip(1) {
        let name = segment.split(|b| *b == b';').next().unwrap_or_default();
        let segment = if strip_params { name } else { segment };
        trailing_slash = true;
        match name {
            b"." => {}
            b".." => {
                out.pop();
            }
            _ if segment.is_empty() => {}
            _ => {
                out.push(segment);
                trailing_slash = false;
            }
        }
    }
    let mut joined = vec![b'/'];
    joined.extend(out.join(&b'/'));
    if trailing_slash && joined.len() > 1 {
        joined.push(b'/');
    }
    joined
}
