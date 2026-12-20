//! A hand-written, two-pass parser for the indentation-structured `.bcheck`
//! grammar: [`logical_lines`] folds raw source into logical lines (dropping
//! blank/`#` lines, recording indentation, stitching multi-line strings), then
//! a recursive-descent walk builds the [`BCheck`] AST using indentation to
//! delimit blocks. It is lenient about field order and a missing `end if` but
//! rejects structural essentials with a [`ParseError`] naming the offending line.

use crate::ast::*;

/// A parse failure, with the 1-based source line where it was noticed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

type PResult<T> = Result<T, ParseError>;

/// Parse a whole `.bcheck` definition.
pub fn parse(src: &str) -> PResult<BCheck> {
    let lines = logical_lines(src);
    let mut p = Parser { lines, pos: 0 };
    p.parse_check()
}

// ---------------------------------------------------------------------------
// Pass 1: logical lines
// ---------------------------------------------------------------------------

/// One logical source line: its indentation column and its text (leading
/// indentation stripped, trailing whitespace trimmed).
#[derive(Debug, Clone)]
struct Line {
    indent: usize,
    text: String,
    /// 1-based physical line where this logical line began (for errors).
    src: usize,
}

/// Fold raw source into [`Line`]s (see the module docs).
fn logical_lines(src: &str) -> Vec<Line> {
    let mut out: Vec<Line> = Vec::new();
    let mut cur: Option<Line> = None;
    // The quote delimiter currently open across physical lines, if any.
    let mut open: Option<char> = None;

    for (i, raw) in src.lines().enumerate() {
        let lineno = i + 1;
        if open.is_some() {
            // Inside a multi-line string: glue the continuation on, then
            // recompute whether the string is still open.
            let add = raw.trim_start();
            if let Some(line) = cur.as_mut() {
                line.text.push(' ');
                line.text.push_str(add);
                open = quote_state(add, open);
                if open.is_none() {
                    out.push(cur.take().unwrap());
                }
            }
            continue;
        }

        let trimmed = raw.trim_start();
        // Blank lines and whole-line comments are dropped. We only treat a
        // leading `#` as a comment so a `#` inside an unquoted payload (e.g. a
        // `#{...}` template probe) survives.
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let indent = raw.len() - trimmed.len();
        let text = trimmed.trim_end().to_string();
        open = quote_state(trimmed, None);
        let line = Line {
            indent,
            text,
            src: lineno,
        };
        if open.is_some() {
            cur = Some(line);
        } else {
            out.push(line);
        }
    }
    // An unterminated string at EOF: keep what we have rather than lose it.
    if let Some(line) = cur.take() {
        out.push(line);
    }
    out
}

/// Scan `s` tracking quote state, starting from `start` (the delimiter already
/// open, or `None`). Returns the delimiter still open at the end, or `None`.
/// A backslash escapes the next character; `"` and `` ` `` do not nest.
fn quote_state(s: &str, start: Option<char>) -> Option<char> {
    let mut open = start;
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match open {
            Some(delim) => {
                if c == '\\' {
                    escaped = true;
                } else if c == delim {
                    open = None;
                }
            }
            None => {
                if c == '"' || c == '`' {
                    open = Some(c);
                }
            }
        }
    }
    open
}

// ---------------------------------------------------------------------------
// Pass 2: recursive-descent over the logical lines
// ---------------------------------------------------------------------------

struct Parser {
    lines: Vec<Line>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Line> {
        self.lines.get(self.pos)
    }

    fn err<T>(&self, msg: impl Into<String>) -> PResult<T> {
        let line = self.peek().map(|l| l.src).unwrap_or(0);
        Err(ParseError {
            line,
            message: msg.into(),
        })
    }

    fn parse_check(&mut self) -> PResult<BCheck> {
        let mut metadata: Option<Metadata> = None;
        let mut run_for_each: Option<RunForEach> = None;
        let mut defines: Vec<(String, Template)> = Vec::new();
        let mut given: Option<Given> = None;

        while let Some(line) = self.peek() {
            let text = line.text.clone();
            let indent = line.indent;
            if text == "metadata:" {
                self.pos += 1;
                metadata = Some(self.parse_metadata(indent)?);
            } else if text == "run for each:" {
                self.pos += 1;
                run_for_each = Some(self.parse_run_for_each(indent)?);
            } else if text == "define:" {
                self.pos += 1;
                defines.extend(self.parse_defines(indent)?);
            } else if let Some(target) = parse_given_header(&text) {
                self.pos += 1;
                let body = self.parse_stmts(indent)?;
                given = Some(Given { target, body });
            } else {
                return self.err(format!("unexpected top-level line: `{text}`"));
            }
        }

        let metadata = match metadata {
            Some(m) => m,
            None => {
                return Err(ParseError {
                    line: 1,
                    message: "missing required `metadata` block".into(),
                })
            }
        };
        let given = match given {
            Some(g) => g,
            None => {
                return Err(ParseError {
                    line: 1,
                    message: "missing required `given ... then` block".into(),
                })
            }
        };
        Ok(BCheck {
            metadata,
            run_for_each,
            defines,
            given,
        })
    }

    /// Collect the child lines of a header at `parent` indent: the run of lines
    /// strictly more indented than `parent`, all sharing one indent column.
    fn child_indent(&self, parent: usize) -> Option<usize> {
        self.peek().filter(|l| l.indent > parent).map(|l| l.indent)
    }

    fn parse_metadata(&mut self, parent: usize) -> PResult<Metadata> {
        let mut meta = Metadata::default();
        let child = match self.child_indent(parent) {
            Some(c) => c,
            None => return self.err("empty `metadata` block"),
        };
        while let Some(line) = self.peek() {
            if line.indent != child {
                break;
            }
            let (key, rest) = split_field(&line.text)
                .ok_or(())
                .or_else(|_| self.err::<(String, String)>("malformed metadata entry"))?;
            self.pos += 1;
            match key.as_str() {
                "language" => meta.language = unquote_plain(&rest),
                "name" => meta.name = unquote_plain(&rest),
                "description" => meta.description = Some(unquote_plain(&rest)),
                "author" => meta.author = Some(unquote_plain(&rest)),
                "tags" => meta.tags = parse_string_list(&rest),
                other => {
                    // Unknown metadata keys are tolerated (forward-compat with
                    // future language versions) but noted in a trace.
                    tracing::debug!(key = other, "bcheck: ignoring unknown metadata key");
                }
            }
        }
        Ok(meta)
    }

    fn parse_run_for_each(&mut self, parent: usize) -> PResult<RunForEach> {
        let child = match self.child_indent(parent) {
            Some(c) => c,
            None => return self.err("empty `run for each` block"),
        };
        let line = self.lines[self.pos].clone();
        if line.indent != child {
            return self.err("malformed `run for each` block");
        }
        let (var, rest) = line
            .text
            .split_once('=')
            .map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))
            .ok_or(())
            .or_else(|_| {
                self.err::<(String, String)>("`run for each` expects `var = \"a\", \"b\"`")
            })?;
        self.pos += 1;
        let values = split_top_commas(&rest)
            .iter()
            .map(|v| parse_template(v.trim()))
            .collect();
        Ok(RunForEach { var, values })
    }

    fn parse_defines(&mut self, parent: usize) -> PResult<Vec<(String, Template)>> {
        let mut out = Vec::new();
        let child = match self.child_indent(parent) {
            Some(c) => c,
            None => return self.err("empty `define` block"),
        };
        while let Some(line) = self.peek() {
            if line.indent != child {
                break;
            }
            let (name, rest) = line
                .text
                .split_once('=')
                .map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))
                .ok_or(())
                .or_else(|_| self.err::<(String, String)>("`define` expects `name = value`"))?;
            self.pos += 1;
            out.push((name, parse_template(&rest)));
        }
        Ok(out)
    }

    /// Parse a statement list that forms the body of a `given`/`then`, a
    /// branch, or a nested block. Statements share the first child line's
    /// indent; `else`/`end if` lines at that indent terminate the list (they
    /// belong to an enclosing `if`).
    fn parse_stmts(&mut self, parent: usize) -> PResult<Vec<Stmt>> {
        let mut stmts = Vec::new();
        let block = match self.child_indent(parent) {
            Some(c) => c,
            None => return Ok(stmts),
        };
        while let Some(line) = self.peek() {
            if line.indent != block {
                break;
            }
            let text = line.text.clone();
            if text == "end if" || text.starts_with("else") {
                break;
            }
            let stmt = self.parse_stmt(&text, block)?;
            stmts.push(stmt);
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self, text: &str, indent: usize) -> PResult<Stmt> {
        if text.starts_with("send request") {
            Ok(Stmt::SendRequest(self.parse_send_request(text, indent)?))
        } else if text.starts_with("send payload") {
            Ok(Stmt::SendPayload(self.parse_send_payload(text, indent)?))
        } else if text.starts_with("if ") {
            Ok(Stmt::If(self.parse_if(text, indent)?))
        } else if text.starts_with("report issue") {
            Ok(Stmt::Report(self.parse_report(text, indent)?))
        } else {
            self.err(format!("unknown statement: `{text}`"))
        }
    }

    fn parse_send_request(&mut self, header: &str, indent: usize) -> PResult<SendRequest> {
        let name = parse_called(header, "send request");
        self.pos += 1; // consume the header line
        let child = match self.child_indent(indent) {
            Some(c) => c,
            None => return self.err("empty `send request` block"),
        };

        // Decide raw vs directive form from the first child line: a directive
        // starts with a known section keyword; anything else is a raw request.
        let first = self.lines[self.pos].text.clone();
        if !is_directive_line(&first) {
            // Raw request: glue the child lines back together with CRLFs.
            let mut raw = String::new();
            while let Some(line) = self.peek() {
                if line.indent < child {
                    break;
                }
                if !raw.is_empty() {
                    raw.push_str("\r\n");
                }
                raw.push_str(&line.text);
                self.pos += 1;
            }
            return Ok(SendRequest {
                name,
                raw: Some(parse_template(&raw)),
                directives: Vec::new(),
            });
        }

        let mut directives = Vec::new();
        while let Some(line) = self.peek() {
            if line.indent != child {
                break;
            }
            let text = line.text.clone();
            directives.push(self.parse_directive(&text, child)?);
        }
        Ok(SendRequest {
            name,
            raw: None,
            directives,
        })
    }

    fn parse_directive(&mut self, text: &str, indent: usize) -> PResult<Directive> {
        // Split off an `appending|replacing|removing` prefix; bare `method:` /
        // `headers:` default to replace.
        let (op, rest) = if let Some(r) = text.strip_prefix("appending ") {
            (OpKind::Append, r)
        } else if let Some(r) = text.strip_prefix("replacing ") {
            (OpKind::Replace, r)
        } else if let Some(r) = text.strip_prefix("removing ") {
            (OpKind::Remove, r)
        } else {
            (OpKind::Replace, text)
        };

        // `rest` is either `section: inline` or `section:` (block follows) or a
        // bare `section` (for `removing path` etc).
        let (section_word, inline) = match rest.split_once(':') {
            Some((s, v)) => (s.trim().to_string(), v.trim().to_string()),
            None => (rest.trim().to_string(), String::new()),
        };
        let section = parse_section(&section_word).ok_or(()).or_else(|_| {
            self.err::<Section>(format!("unknown request section `{section_word}`"))
        })?;
        self.pos += 1; // consume this directive's header line

        let mut pairs = Vec::new();
        let mut items = Vec::new();
        let mut value = None;

        match section {
            Section::Headers => {
                if inline.is_empty() {
                    // Deeper `"name": value` pair lines.
                    if let Some(child) = self.child_indent(indent) {
                        while let Some(line) = self.peek() {
                            if line.indent != child {
                                break;
                            }
                            if op == OpKind::Remove {
                                // removing headers: just names, one per line.
                                items.push(parse_template(strip_comma(&line.text)));
                            } else if let Some((k, v)) = split_field(strip_comma(&line.text)) {
                                pairs.push((parse_template(&k), parse_template(&v)));
                            }
                            self.pos += 1;
                        }
                    }
                } else if op == OpKind::Remove {
                    items.push(parse_template(&inline));
                } else if let Some((k, v)) = split_field(&inline) {
                    pairs.push((parse_template(&k), parse_template(&v)));
                }
            }
            Section::Queries => {
                if inline.is_empty() {
                    if let Some(child) = self.child_indent(indent) {
                        while let Some(line) = self.peek() {
                            if line.indent != child {
                                break;
                            }
                            items.push(parse_template(strip_comma(&line.text)));
                            self.pos += 1;
                        }
                    }
                } else {
                    items.push(parse_template(&inline));
                }
            }
            // Single-value sections.
            _ => {
                if !inline.is_empty() {
                    value = Some(parse_template(&inline));
                }
            }
        }

        Ok(Directive {
            op,
            section,
            pairs,
            items,
            value,
        })
    }

    fn parse_send_payload(&mut self, header: &str, indent: usize) -> PResult<SendPayload> {
        let name = parse_called(header, "send payload");
        self.pos += 1;
        let child = match self.child_indent(indent) {
            Some(c) => c,
            None => return self.err("empty `send payload` block"),
        };
        let mut append = None;
        let mut replace = None;
        while let Some(line) = self.peek() {
            if line.indent != child {
                break;
            }
            let (key, rest) = split_field(&line.text)
                .ok_or(())
                .or_else(|_| self.err::<(String, String)>("malformed `send payload` entry"))?;
            self.pos += 1;
            match key.as_str() {
                "appending" => append = Some(parse_template(&rest)),
                "replacing" => replace = Some(parse_template(&rest)),
                other => return self.err(format!("`send payload` has no `{other}` property")),
            }
        }
        Ok(SendPayload {
            name,
            append,
            replace,
        })
    }

    fn parse_if(&mut self, header: &str, indent: usize) -> PResult<IfStmt> {
        let mut branches = Vec::new();
        let mut else_body = None;

        let cond_src = strip_then(header.strip_prefix("if ").unwrap_or(header));
        let cond = parse_cond(&cond_src).map_err(|m| self.perr(m))?;
        self.pos += 1;
        let body = self.parse_stmts(indent)?;
        branches.push((cond, body));

        loop {
            // Peek the next sibling line; a `match` (not `let … else`) keeps
            // clippy's `while_let_loop` quiet, since each arm below mutates
            // `self` and reassigns the branch.
            let text = match self.peek() {
                Some(line) if line.indent == indent => line.text.clone(),
                _ => break,
            };
            if text == "end if" {
                self.pos += 1;
                break;
            } else if let Some(c) = text.strip_prefix("else if ") {
                let cond = parse_cond(&strip_then(c)).map_err(|m| self.perr(m))?;
                self.pos += 1;
                let body = self.parse_stmts(indent)?;
                branches.push((cond, body));
            } else if text == "else then" || text == "else" {
                self.pos += 1;
                else_body = Some(self.parse_stmts(indent)?);
            } else {
                break;
            }
        }
        Ok(IfStmt {
            branches,
            else_body,
        })
    }

    fn parse_report(&mut self, header: &str, indent: usize) -> PResult<ReportIssue> {
        let continue_after = header.contains("and continue");
        self.pos += 1;
        let mut name = None;
        let mut severity = None;
        let mut confidence = None;
        let mut remediation = None;
        let mut detail = None;

        if let Some(child) = self.child_indent(indent) {
            while let Some(line) = self.peek() {
                if line.indent != child {
                    break;
                }
                let (key, rest) = split_field(&line.text)
                    .ok_or(())
                    .or_else(|_| self.err::<(String, String)>("malformed `report issue` field"))?;
                self.pos += 1;
                match key.as_str() {
                    "name" => name = Some(parse_template(&rest)),
                    "severity" => severity = Some(parse_template(&rest)),
                    "confidence" => confidence = Some(parse_template(&rest)),
                    "remediation" => remediation = Some(parse_template(&rest)),
                    "detail" => detail = Some(parse_template(&rest)),
                    other => return self.err(format!("`report issue` has no `{other}` field")),
                }
            }
        }

        let severity = severity
            .ok_or(())
            .or_else(|_| self.err::<Template>("`report issue` requires `severity`"))?;
        let confidence = confidence
            .ok_or(())
            .or_else(|_| self.err::<Template>("`report issue` requires `confidence`"))?;
        Ok(ReportIssue {
            continue_after,
            name,
            severity,
            confidence,
            remediation,
            detail,
        })
    }

    /// Attach the current source line to a condition-parser message.
    fn perr(&self, msg: String) -> ParseError {
        ParseError {
            line: self.peek().map(|l| l.src).unwrap_or(0),
            message: msg,
        }
    }
}

// ---------------------------------------------------------------------------
// Header / keyword helpers
// ---------------------------------------------------------------------------

/// Parse a `given <target> then` header into its target, or `None` if the line
/// is not a `given` header.
fn parse_given_header(text: &str) -> Option<GivenTarget> {
    let inner = text.strip_prefix("given ")?.trim();
    let inner = inner.strip_suffix("then")?.trim();
    Some(match inner {
        "response" => GivenTarget::Response,
        "request" => GivenTarget::Request,
        "host" => GivenTarget::Host,
        "path" => GivenTarget::Path,
        other => {
            // `[<filters>] insertion point`
            let filters_src = other.strip_suffix("insertion point")?.trim();
            let mut filters = Vec::new();
            for word in filters_src.split("or") {
                match word.trim() {
                    "" | "any" => filters.push(PointFilter::Any),
                    "query" => filters.push(PointFilter::Query),
                    "header" => filters.push(PointFilter::Header),
                    "body" => filters.push(PointFilter::Body),
                    "cookie" => filters.push(PointFilter::Cookie),
                    _ => return None,
                }
            }
            GivenTarget::InsertionPoint(filters)
        }
    })
}

/// Pull an optional `called NAME` out of a `send …` header.
fn parse_called(header: &str, kw: &str) -> Option<String> {
    let rest = header.strip_prefix(kw)?.trim_end_matches(':').trim();
    rest.strip_prefix("called ").map(|n| n.trim().to_string())
}

fn is_directive_line(text: &str) -> bool {
    const PREFIXES: &[&str] = &["appending ", "replacing ", "removing "];
    const SECTIONS: &[&str] = &[
        "method",
        "path",
        "query_string",
        "queries",
        "headers",
        "body",
    ];
    let body = PREFIXES
        .iter()
        .find_map(|p| text.strip_prefix(p))
        .unwrap_or(text);
    let word = body.split([':', ' ']).next().unwrap_or("");
    SECTIONS.contains(&word)
}

fn parse_section(word: &str) -> Option<Section> {
    Some(match word {
        "method" => Section::Method,
        "path" => Section::Path,
        "query_string" => Section::QueryString,
        "queries" => Section::Queries,
        "headers" => Section::Headers,
        "body" => Section::Body,
        _ => return None,
    })
}

/// Strip a trailing `then` keyword from a condition source.
fn strip_then(s: &str) -> String {
    let t = s.trim();
    t.strip_suffix("then").unwrap_or(t).trim().to_string()
}

fn strip_comma(s: &str) -> &str {
    s.trim().trim_end_matches(',').trim_end()
}

// ---------------------------------------------------------------------------
// Field / string helpers
// ---------------------------------------------------------------------------

/// Split `key: value` at the first `:` that is outside any quote or `{}`.
/// Returns `None` if there is no such colon.
pub(crate) fn split_field(line: &str) -> Option<(String, String)> {
    let mut open: Option<char> = None;
    let mut depth = 0i32;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match open {
            Some(delim) => {
                if c == '\\' {
                    escaped = true;
                } else if c == delim {
                    open = None;
                }
            }
            None => match c {
                '"' | '`' => open = Some(c),
                '{' => depth += 1,
                '}' => depth -= 1,
                ':' if depth == 0 => {
                    return Some((
                        line[..i].trim().to_string(),
                        line[i + 1..].trim().to_string(),
                    ));
                }
                _ => {}
            },
        }
    }
    None
}

/// Split a comma-separated list at the top level (commas outside quotes/`{}`).
pub(crate) fn split_top_commas(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut open: Option<char> = None;
    let mut depth = 0i32;
    let mut escaped = false;
    let mut start = 0usize;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match open {
            Some(delim) => {
                if c == '\\' {
                    escaped = true;
                } else if c == delim {
                    open = None;
                }
            }
            None => match c {
                '"' | '`' => open = Some(c),
                '{' | '(' => depth += 1,
                '}' | ')' => depth -= 1,
                ',' if depth == 0 => {
                    out.push(s[start..i].to_string());
                    start = i + 1;
                }
                _ => {}
            },
        }
    }
    if start <= s.len() {
        out.push(s[start..].to_string());
    }
    out
}

/// A comma-separated list of (mostly quoted) strings, e.g. the `tags:` value.
fn parse_string_list(s: &str) -> Vec<String> {
    split_top_commas(s)
        .iter()
        .map(|p| unquote_plain(p.trim()))
        .filter(|p| !p.is_empty())
        .collect()
}

/// Unquote a plain scalar: strip a single pair of surrounding `"`/`` ` ``
/// quotes and apply escapes. A bare token is returned as-is.
fn unquote_plain(s: &str) -> String {
    let s = s.trim();
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'`')
        && bytes[bytes.len() - 1] == bytes[0]
    {
        unescape(&s[1..s.len() - 1])
    } else {
        s.to_string()
    }
}

/// Apply BCheck string escapes (`\n \r \t \s \b \f`, `\{`, `\\`, quote).
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('s') => out.push(' '),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000C}'),
            Some(other) => out.push(other), // `\{`, `\\`, `\"`, `` \` ``, `\$`
            None => out.push('\\'),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Templates (literal + interpolated field values)
// ---------------------------------------------------------------------------

/// Parse a field value into a [`Template`].
///
/// - A double-quoted string is a single literal segment (no interpolation, so a
///   regex like `"AKIA[0-9A-Z]{16}"` keeps its `{16}` intact).
/// - A backtick string interpolates `{...}` and applies escapes.
/// - A bare value (no surrounding quotes) is interpolated like a backtick
///   string, so `{var}` and `x={var}` both work.
pub(crate) fn parse_template(raw: &str) -> Template {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        return Template(vec![Seg::Lit(unescape(&s[1..s.len() - 1]))]);
    }
    let inner = if bytes.len() >= 2 && bytes[0] == b'`' && bytes[bytes.len() - 1] == b'`' {
        &s[1..s.len() - 1]
    } else {
        s
    };
    interpolate(inner)
}

/// Split an interpolated string into literal and `{expr}` segments.
fn interpolate(s: &str) -> Template {
    let mut segs = Vec::new();
    let mut lit = String::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                // Escape: the next char is literal (so `\{` -> `{`).
                if let Some((_, n)) = chars.next() {
                    match n {
                        'n' => lit.push('\n'),
                        'r' => lit.push('\r'),
                        't' => lit.push('\t'),
                        's' => lit.push(' '),
                        other => lit.push(other),
                    }
                }
            }
            '{' => {
                if !lit.is_empty() {
                    segs.push(Seg::Lit(std::mem::take(&mut lit)));
                }
                // Read to the matching `}` (quote- and depth-aware).
                let rest = &s[i + 1..];
                let (expr_src, consumed) = read_to_brace(rest);
                segs.push(Seg::Expr(parse_expr(expr_src.trim())));
                // Advance the iterator past the expression and its `}`.
                for _ in 0..consumed {
                    chars.next();
                }
            }
            _ => lit.push(c),
        }
    }
    if !lit.is_empty() {
        segs.push(Seg::Lit(lit));
    }
    if segs.is_empty() {
        segs.push(Seg::Lit(String::new()));
    }
    Template(segs)
}

/// From the text just after a `{`, return the expression source (excluding the
/// closing `}`) and how many chars to advance (expression + `}`).
fn read_to_brace(s: &str) -> (&str, usize) {
    let mut depth = 1i32;
    let mut open: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match open {
            Some(delim) => {
                if c == '\\' {
                    escaped = true;
                } else if c == delim {
                    open = None;
                }
            }
            None => match c {
                '"' | '`' => open = Some(c),
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return (&s[..i], i + 1);
                    }
                }
                _ => {}
            },
        }
    }
    // Unterminated: take the rest.
    (s, s.len())
}

// ---------------------------------------------------------------------------
// Expressions inside `{...}`
// ---------------------------------------------------------------------------

/// Parse an expression: a function call, a dotted variable path, or a literal.
pub(crate) fn parse_expr(s: &str) -> Expr {
    let s = s.trim();
    // String / number literal.
    if let Some(stripped) = strip_quotes(s) {
        return Expr::Lit(stripped);
    }
    if s.parse::<f64>().is_ok() {
        return Expr::Lit(s.to_string());
    }
    // Function call: `ident( args )`.
    if let Some(open) = s.find('(') {
        if s.ends_with(')') {
            let name = s[..open].trim();
            if is_ident(name) {
                let args_src = &s[open + 1..s.len() - 1];
                let args = if args_src.trim().is_empty() {
                    Vec::new()
                } else {
                    split_top_commas(args_src)
                        .iter()
                        .map(|a| parse_expr(a.trim()))
                        .collect()
                };
                return Expr::Call(name.to_string(), args);
            }
        }
    }
    // Dotted variable path.
    Expr::Var(s.split('.').map(|p| p.trim().to_string()).collect())
}

fn strip_quotes(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'`') && b[b.len() - 1] == b[0] {
        Some(unescape(&s[1..s.len() - 1]))
    } else {
        None
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !s.chars().next().unwrap().is_ascii_digit()
}

// ---------------------------------------------------------------------------
// Conditions
// ---------------------------------------------------------------------------

/// Parse a boolean condition (used by `if` / `else if`).
pub(crate) fn parse_cond(s: &str) -> Result<Cond, String> {
    let mut c = CondParser {
        chars: s.chars().collect(),
        pos: 0,
    };
    let cond = c.parse_or()?;
    c.skip_ws();
    if c.pos != c.chars.len() {
        return Err(format!("trailing tokens in condition near `{}`", c.rest()));
    }
    Ok(cond)
}

struct CondParser {
    chars: Vec<char>,
    pos: usize,
}

impl CondParser {
    fn rest(&self) -> String {
        self.chars[self.pos..].iter().collect()
    }

    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() {
            self.pos += 1;
        }
    }

    /// Peek the next bare word (alphabetic run) without consuming.
    fn peek_word(&self) -> String {
        let mut i = self.pos;
        while i < self.chars.len() && self.chars[i].is_whitespace() {
            i += 1;
        }
        let mut w = String::new();
        while i < self.chars.len() && (self.chars[i].is_ascii_alphabetic()) {
            w.push(self.chars[i]);
            i += 1;
        }
        w
    }

    /// Consume the next bare word.
    fn take_word(&mut self) -> String {
        self.skip_ws();
        let mut w = String::new();
        while self.pos < self.chars.len() && self.chars[self.pos].is_ascii_alphabetic() {
            w.push(self.chars[self.pos]);
            self.pos += 1;
        }
        w
    }

    fn parse_or(&mut self) -> Result<Cond, String> {
        let mut left = self.parse_and()?;
        while self.peek_word() == "or" {
            self.take_word();
            let right = self.parse_and()?;
            left = Cond::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Cond, String> {
        let mut left = self.parse_not()?;
        while self.peek_word() == "and" {
            self.take_word();
            let right = self.parse_not()?;
            left = Cond::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Cond, String> {
        self.skip_ws();
        if self.peek_word() == "not" {
            self.take_word();
            self.skip_ws();
            self.expect('(')?;
            let inner = self.parse_or()?;
            self.skip_ws();
            self.expect(')')?;
            return Ok(Cond::Not(Box::new(inner)));
        }
        if self.pos < self.chars.len() && self.chars[self.pos] == '(' {
            self.pos += 1;
            let inner = self.parse_or()?;
            self.skip_ws();
            self.expect(')')?;
            return Ok(inner);
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Cond, String> {
        // `<kind> interactions`
        let word = self.peek_word();
        if matches!(word.as_str(), "any" | "dns" | "http" | "smtp") {
            // Look ahead for `interactions`.
            let save = self.pos;
            let kind = self.take_word();
            if self.peek_word() == "interactions" {
                self.take_word();
                let f = match kind.as_str() {
                    "any" => InteractionFilter::Any,
                    "dns" => InteractionFilter::Dns,
                    "http" => InteractionFilter::Http,
                    "smtp" => InteractionFilter::Smtp,
                    _ => unreachable!(),
                };
                return Ok(Cond::Interactions(f));
            }
            self.pos = save; // not an interactions predicate; back up
        }

        let lhs = self.take_operand()?;
        let op = self.take_word();
        match op.as_str() {
            "in" => Ok(Cond::In(lhs, self.take_operand()?)),
            "is" => Ok(Cond::Is(lhs, self.take_operand()?)),
            "matches" => Ok(Cond::Matches(lhs, self.take_operand()?)),
            "differs" => {
                if self.take_word() != "from" {
                    return Err("expected `from` after `differs`".into());
                }
                Ok(Cond::Differs(lhs, self.take_operand()?))
            }
            other => Err(format!("unknown condition operator `{other}`")),
        }
    }

    /// Read one operand: a `{...}` expression, a quoted string, or a bareword,
    /// and parse it as a [`Template`].
    fn take_operand(&mut self) -> Result<Template, String> {
        self.skip_ws();
        if self.pos >= self.chars.len() {
            return Err("expected an operand".into());
        }
        let c = self.chars[self.pos];
        let raw = match c {
            '{' => self.read_balanced('{', '}'),
            '"' => self.read_quoted('"'),
            '`' => self.read_quoted('`'),
            _ => {
                // Bareword up to whitespace.
                let mut w = String::new();
                while self.pos < self.chars.len() && !self.chars[self.pos].is_whitespace() {
                    w.push(self.chars[self.pos]);
                    self.pos += 1;
                }
                w
            }
        };
        Ok(parse_template(&raw))
    }

    fn read_balanced(&mut self, open: char, close: char) -> String {
        let mut out = String::new();
        let mut depth = 0i32;
        let mut instr: Option<char> = None;
        while self.pos < self.chars.len() {
            let c = self.chars[self.pos];
            out.push(c);
            self.pos += 1;
            match instr {
                Some(d) => {
                    if c == d {
                        instr = None;
                    }
                }
                None => {
                    if c == '"' || c == '`' {
                        instr = Some(c);
                    } else if c == open {
                        depth += 1;
                    } else if c == close {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    fn read_quoted(&mut self, delim: char) -> String {
        let mut out = String::new();
        out.push(delim);
        self.pos += 1;
        let mut escaped = false;
        while self.pos < self.chars.len() {
            let c = self.chars[self.pos];
            out.push(c);
            self.pos += 1;
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == delim {
                break;
            }
        }
        out
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        self.skip_ws();
        if self.pos < self.chars.len() && self.chars[self.pos] == c {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected `{c}`"))
        }
    }
}
