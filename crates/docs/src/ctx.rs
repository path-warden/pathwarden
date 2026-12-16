//! The loaded view of the repository that every check works on.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;

use regex::Regex;

use crate::report::{CheckKind, EnabledChecks, Error, Finding};
use crate::scan::{scan, Document};
use crate::slug::{github_anchors, mdbook_anchors};

/// Where file contents come from. Production reads the disk; unit tests use memory.
pub trait FileSource {
    /// Reads the file at the repository-relative `path`.
    fn read(&self, path: &str) -> io::Result<String>;
}

/// Reads files below a repository root.
pub struct DiskSource {
    root: PathBuf,
}

impl DiskSource {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl FileSource for DiskSource {
    fn read(&self, path: &str) -> io::Result<String> {
        fs::read_to_string(self.root.join(path))
    }
}

/// Compiled patterns, built once per run so a bad pattern is an `Err`, never a panic.
pub(crate) struct Patterns {
    pub work_package: Regex,
    pub phase_number: Regex,
    pub status_line: Regex,
    pub step_heading: Regex,
    pub forbidden_step_heading: Regex,
    pub docs_path: Regex,
}

impl Patterns {
    pub(crate) fn new() -> Result<Self, Error> {
        Ok(Self {
            work_package: Regex::new(r"(?i)\bwp[0-9]+\b")?,
            phase_number: Regex::new(r"\bP[0-9]{2}\b")?,
            status_line: Regex::new(
                r"^> \*\*Status:\*\* (Available|Qualified offline|Preview|Not available)(?: · \[Evidence\]\(([^)\s]+)\))?$",
            )?,
            step_heading: Regex::new(r"^Step [0-9]+(?:/[0-9]+)?\b")?,
            forbidden_step_heading: Regex::new(r"^Steps?\b")?,
            docs_path: Regex::new(r"docs/[A-Za-z0-9_./-]+")?,
        })
    }
}

/// One readable Markdown file.
pub(crate) struct Page {
    pub text: String,
    pub doc: Document,
    /// GitHub anchors, one per heading, in heading order.
    pub github: Vec<String>,
    /// mdBook anchors, one per heading, in heading order.
    pub mdbook: Vec<String>,
}

pub(crate) struct Ctx {
    pub files: BTreeSet<String>,
    pub pages: BTreeMap<String, Page>,
    pub patterns: Patterns,
}

/// Checks whose findings depend on file contents (so Markdown must be read).
const CONTENT_CHECKS: [CheckKind; 10] = [
    CheckKind::Navigation,
    CheckKind::Links,
    CheckKind::SlugAgreement,
    CheckKind::Accessibility,
    CheckKind::Markers,
    CheckKind::Templates,
    CheckKind::StatusLabels,
    CheckKind::Readme,
    CheckKind::EnvVars,
    CheckKind::Routes,
];

impl Ctx {
    /// Loads every listed Markdown file. Unreadable files become [`CheckKind::Io`] findings.
    pub(crate) fn load(
        source: &dyn FileSource,
        files: &[String],
        enabled: &EnabledChecks,
        findings: &mut Vec<Finding>,
    ) -> Result<Self, Error> {
        let mut pages = BTreeMap::new();
        let needs_content = CONTENT_CHECKS.iter().any(|k| enabled.contains(*k));
        if needs_content {
            for path in files.iter().filter(|f| f.ends_with(".md")) {
                match source.read(path) {
                    Ok(text) => {
                        let doc = scan(&text);
                        let titles: Vec<&str> =
                            doc.headings.iter().map(|h| h.text.as_str()).collect();
                        let github = github_anchors(titles.iter().copied());
                        let mdbook = mdbook_anchors(titles.iter().copied());
                        pages.insert(
                            path.clone(),
                            Page {
                                text,
                                doc,
                                github,
                                mdbook,
                            },
                        );
                    }
                    Err(err) => findings.push(Finding::new(
                        CheckKind::Io,
                        path.clone(),
                        0,
                        format!("could not read file: {err}"),
                    )),
                }
            }
        }
        Ok(Self {
            files: files.iter().cloned().collect(),
            pages,
            patterns: Patterns::new()?,
        })
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use std::collections::HashMap;

    /// An in-memory repository for unit tests.
    pub struct MemSource {
        pub files: HashMap<String, String>,
    }

    impl MemSource {
        pub fn new(files: &[(&str, &str)]) -> Self {
            Self {
                files: files
                    .iter()
                    .map(|(p, c)| (p.to_string(), c.to_string()))
                    .collect(),
            }
        }

        pub fn paths(&self) -> Vec<String> {
            let mut paths: Vec<String> = self.files.keys().cloned().collect();
            paths.sort();
            paths
        }
    }

    impl FileSource for MemSource {
        fn read(&self, path: &str) -> io::Result<String> {
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }

    /// Runs the given checks over an in-memory tree and returns the findings as display strings.
    pub fn run(files: &[(&str, &str)], kinds: &[CheckKind]) -> Result<Vec<crate::Finding>, String> {
        let source = MemSource::new(files);
        let report = crate::check_with(&source, &source.paths(), &EnabledChecks::only(kinds))
            .map_err(|e| e.to_string())?;
        Ok(report.findings().to_vec())
    }
}
