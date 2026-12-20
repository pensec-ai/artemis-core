//! A native, pure-Rust runner for the `.bcheck` custom-scan-check format.
//!
//! Clean-room implementation written from the public format reference: it does
//! not reimplement Burp's proprietary Montoya API and uses no Burp branding.

pub mod ast;
pub mod eval;
pub mod parse;

use std::path::{Path, PathBuf};

pub use ast::BCheck;
pub use eval::{rule_id_for, BCheckEngine};
pub use parse::{parse, ParseError};

use artemis_findings::NewFinding;
use artemis_scanner::ScanTarget;

/// A single loaded check with the path it came from.
#[derive(Debug, Clone)]
pub struct LoadedCheck {
    pub path: PathBuf,
    pub check: BCheck,
}

/// A collection of loaded `.bcheck` definitions, ready to run.
#[derive(Debug, Clone, Default)]
pub struct BCheckSet {
    pub checks: Vec<LoadedCheck>,
}

/// A failure while loading a directory of checks.
#[derive(Debug)]
pub enum LoadError {
    /// An I/O error reading the directory or a file.
    Io(std::io::Error),
    /// A `.bcheck` file that failed to parse, with its path.
    Parse { path: PathBuf, error: ParseError },
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Io(e) => write!(f, "io error: {e}"),
            LoadError::Parse { path, error } => {
                write!(f, "{}: {error}", path.display())
            }
        }
    }
}

impl std::error::Error for LoadError {}

impl From<std::io::Error> for LoadError {
    fn from(e: std::io::Error) -> Self {
        LoadError::Io(e)
    }
}

impl BCheckSet {
    /// Parse a single `.bcheck` source string into a one-element set.
    pub fn from_str_named(path: impl Into<PathBuf>, src: &str) -> Result<Self, LoadError> {
        let path = path.into();
        let check = parse(src).map_err(|error| LoadError::Parse {
            path: path.clone(),
            error,
        })?;
        Ok(BCheckSet {
            checks: vec![LoadedCheck { path, check }],
        })
    }

    /// Load every `*.bcheck` file directly inside `dir` (non-recursive), in a
    /// stable (sorted-by-path) order. A parse failure aborts with the offending
    /// path so a bad file is never silently skipped.
    pub fn load_dir(dir: impl AsRef<Path>) -> Result<Self, LoadError> {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "bcheck"))
            .collect();
        paths.sort();

        let mut checks = Vec::with_capacity(paths.len());
        for path in paths {
            let src = std::fs::read_to_string(&path)?;
            let check = parse(&src).map_err(|error| LoadError::Parse {
                path: path.clone(),
                error,
            })?;
            checks.push(LoadedCheck { path, check });
        }
        Ok(BCheckSet { checks })
    }

    /// Number of loaded checks.
    pub fn len(&self) -> usize {
        self.checks.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.checks.is_empty()
    }

    /// Run every loaded check against `target`, collecting all findings.
    pub async fn run(&self, engine: &BCheckEngine, target: &ScanTarget) -> Vec<NewFinding> {
        let mut out = Vec::new();
        for loaded in &self.checks {
            out.extend(engine.run(&loaded.check, target).await);
        }
        out
    }
}
