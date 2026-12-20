//! The parsed shape of a `.bcheck` definition. The grammar is the text-based
//! custom-scan-check file format (see the crate docs for the clean-room /
//! licensing note).

/// A whole parsed check.
#[derive(Debug, Clone, PartialEq)]
pub struct BCheck {
    pub metadata: Metadata,
    /// `run for each: var = "a", "b"` — the block is executed once per value,
    /// with `var` bound to each in turn. `None` means run exactly once.
    pub run_for_each: Option<RunForEach>,
    /// `define: name = <value>` declarations, in source order.
    pub defines: Vec<(String, Template)>,
    pub given: Given,
}

/// The required leading `metadata:` block.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Metadata {
    /// `language:` — e.g. `v1-beta` / `v2-beta`. Stored verbatim; the executor
    /// does not gate on it (both betas share the subset we implement).
    pub language: String,
    pub name: String,
    pub description: Option<String>,
    pub author: Option<String>,
    pub tags: Vec<String>,
}

/// `run for each: var = "a", "b", ...`.
#[derive(Debug, Clone, PartialEq)]
pub struct RunForEach {
    pub var: String,
    pub values: Vec<Template>,
}

/// The single `given <target> then` block.
#[derive(Debug, Clone, PartialEq)]
pub struct Given {
    pub target: GivenTarget,
    pub body: Vec<Stmt>,
}

/// What the `given` block iterates over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GivenTarget {
    /// `given response then` — run once against the seed response.
    Response,
    /// `given request then` — run once against the seed request.
    Request,
    /// `given host then` — run once per host.
    Host,
    /// `given path then` — run once per path.
    Path,
    /// `given [<filters>] insertion point then` — run once per matching
    /// insertion point. An empty filter list means `any`.
    InsertionPoint(Vec<PointFilter>),
}

/// An insertion-point class filter (`query`, `header`, `body`, `cookie`,
/// `any`), combinable with `or`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PointFilter {
    Any,
    Query,
    Header,
    Body,
    Cookie,
}

/// One statement inside a `given … then` body.
#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    SendRequest(SendRequest),
    SendPayload(SendPayload),
    If(IfStmt),
    Report(ReportIssue),
}

/// `send request [called NAME]:` — either a set of mutation directives applied
/// to the seed request, or a raw request string.
#[derive(Debug, Clone, PartialEq)]
pub struct SendRequest {
    pub name: Option<String>,
    /// A raw HTTP request (the `send request:` whose body is a literal
    /// request). Mutually exclusive with `directives`.
    pub raw: Option<Template>,
    pub directives: Vec<Directive>,
}

/// One request-mutation directive, e.g. `appending queries: "a=b"` or
/// `replacing headers: "H": "v"`.
#[derive(Debug, Clone, PartialEq)]
pub struct Directive {
    pub op: OpKind,
    pub section: Section,
    /// `name: value` pairs, for the `headers` section.
    pub pairs: Vec<(Template, Template)>,
    /// List items, for the `queries` section (`"name=value"` each).
    pub items: Vec<Template>,
    /// A single string, for `method` / `path` / `query_string` / `body`.
    pub value: Option<Template>,
}

/// Append / replace / remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Append,
    Replace,
    Remove,
}

/// Which part of the request a [`Directive`] edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Method,
    Path,
    QueryString,
    Queries,
    Headers,
    Body,
}

/// `send payload [called NAME]:` — only valid in a `given insertion point`
/// block. Mutates the current insertion point.
#[derive(Debug, Clone, PartialEq)]
pub struct SendPayload {
    pub name: Option<String>,
    /// `appending:` — payload glued onto the point's base value.
    pub append: Option<Template>,
    /// `replacing:` — payload replaces the point's base value.
    pub replace: Option<Template>,
}

/// `if <cond> then … [else if …] [else then …] end if`.
#[derive(Debug, Clone, PartialEq)]
pub struct IfStmt {
    /// `(condition, body)` for the `if` and each `else if`, in order.
    pub branches: Vec<(Cond, Vec<Stmt>)>,
    /// The `else then` body, if present.
    pub else_body: Option<Vec<Stmt>>,
}

/// A boolean condition.
#[derive(Debug, Clone, PartialEq)]
pub enum Cond {
    /// `X in Y` — true when Y contains X (substring).
    In(Template, Template),
    /// `X matches "regex"` — Java-ish regex match against X.
    Matches(Template, Template),
    /// `X is Y` — exact string equality.
    Is(Template, Template),
    /// `X differs from Y` — string inequality.
    Differs(Template, Template),
    /// `dns/http/smtp/any interactions` — an OAST callback of this kind arrived
    /// for a payload minted in this run.
    Interactions(InteractionFilter),
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
}

/// The protocol selector of an `… interactions` predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractionFilter {
    Any,
    Dns,
    Http,
    Smtp,
}

/// `report issue:` / `report issue and continue:`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReportIssue {
    /// `and continue` keeps the check running after reporting.
    pub continue_after: bool,
    pub name: Option<Template>,
    pub severity: Template,
    pub confidence: Template,
    pub remediation: Option<Template>,
    pub detail: Option<Template>,
}

/// A field value: a sequence of literal and interpolated segments. A
/// double-quoted source string is a single [`Seg::Lit`]; a backtick string or a
/// bare `{expr}` interpolates.
#[derive(Debug, Clone, PartialEq)]
pub struct Template(pub Vec<Seg>);

impl Template {
    /// A template that is a single literal string.
    pub fn lit(s: impl Into<String>) -> Self {
        Template(vec![Seg::Lit(s.into())])
    }
}

/// One piece of a [`Template`].
#[derive(Debug, Clone, PartialEq)]
pub enum Seg {
    Lit(String),
    Expr(Expr),
}

/// An expression inside `{...}`.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// A dotted variable path, e.g. `check.response.body` → `["check",
    /// "response", "body"]`.
    Var(Vec<String>),
    /// A function call, e.g. `base64_encode(x)`.
    Call(String, Vec<Expr>),
    /// A literal string or number argument inside `{...}`.
    Lit(String),
}
