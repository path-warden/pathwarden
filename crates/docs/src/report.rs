//! Findings, reports, the set of enabled checks and the crate error.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

/// The kinds of finding. Each is a separately enabled check, except [`CheckKind::Io`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckKind {
    /// `docs/SUMMARY.md`: parts, unlisted pages, missing paths, duplicates (REQ-343, REQ-345 to REQ-347).
    Navigation,
    /// Relative links and `#fragment`s in every tracked Markdown file (REQ-350, REQ-351).
    Links,
    /// A linked heading whose GitHub and mdBook anchors differ.
    SlugAgreement,
    /// Work-package identifiers in paths under `docs/` (REQ-349).
    Names,
    /// Paths purged on 2026-12-16 (REQ-419).
    PurgedPaths,
    /// Alt text, heading levels and link text.
    Accessibility,
    /// The `<!-- doc: ... -->` page marker (REQ-395).
    Markers,
    /// Per-kind page template rules (REQ-395 to REQ-398, REQ-369, REQ-344).
    Templates,
    /// The status line on capability pages (REQ-399 to REQ-401).
    StatusLabels,
    /// The root `README.md` rules (REQ-358 to REQ-360).
    Readme,
    /// A committed generated reference page differs from its generator's output (REQ-390).
    GeneratedPages,
    /// A `PATHWARD_*` name in the docs that the code does not read (REQ-403).
    EnvVars,
    /// An `/auth/v1/...` route in the docs that the route table does not serve (REQ-404).
    Routes,
    /// A file that could not be read. Always reported, never switched off.
    Io,
}

impl CheckKind {
    /// Every check that can be enabled or disabled (all kinds except [`CheckKind::Io`]).
    pub const TOGGLEABLE: [CheckKind; 13] = [
        CheckKind::Navigation,
        CheckKind::Links,
        CheckKind::SlugAgreement,
        CheckKind::Names,
        CheckKind::PurgedPaths,
        CheckKind::Accessibility,
        CheckKind::Markers,
        CheckKind::Templates,
        CheckKind::StatusLabels,
        CheckKind::Readme,
        CheckKind::GeneratedPages,
        CheckKind::EnvVars,
        CheckKind::Routes,
    ];

    /// The stable lowercase name used in output.
    pub fn name(self) -> &'static str {
        match self {
            CheckKind::Navigation => "navigation",
            CheckKind::Links => "links",
            CheckKind::SlugAgreement => "slug-agreement",
            CheckKind::Names => "names",
            CheckKind::PurgedPaths => "purged-paths",
            CheckKind::Accessibility => "accessibility",
            CheckKind::Markers => "markers",
            CheckKind::Templates => "templates",
            CheckKind::StatusLabels => "status-labels",
            CheckKind::Readme => "readme",
            CheckKind::GeneratedPages => "generated-pages",
            CheckKind::EnvVars => "env-vars",
            CheckKind::Routes => "routes",
            CheckKind::Io => "io",
        }
    }
}

impl fmt::Display for CheckKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The set of checks to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnabledChecks {
    kinds: BTreeSet<CheckKind>,
}

impl EnabledChecks {
    /// Every toggleable check.
    pub fn all() -> Self {
        Self {
            kinds: CheckKind::TOGGLEABLE.into_iter().collect(),
        }
    }

    /// No checks (unreadable files are still reported).
    pub fn none() -> Self {
        Self {
            kinds: BTreeSet::new(),
        }
    }

    /// Exactly the given checks.
    pub fn only(kinds: &[CheckKind]) -> Self {
        Self {
            kinds: kinds.iter().copied().collect(),
        }
    }

    /// Returns a copy with `kind` enabled.
    pub fn with(mut self, kind: CheckKind) -> Self {
        self.kinds.insert(kind);
        self
    }

    /// Returns a copy with `kind` disabled.
    pub fn without(mut self, kind: CheckKind) -> Self {
        self.kinds.remove(&kind);
        self
    }

    /// `true` when `kind` runs. [`CheckKind::Io`] is always on.
    pub fn contains(&self, kind: CheckKind) -> bool {
        kind == CheckKind::Io || self.kinds.contains(&kind)
    }
}

/// One problem found in the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub check: CheckKind,
    /// Path relative to the repository root, with `/` separators.
    pub file: String,
    /// 1-based line, or 0 when the finding concerns the file as a whole.
    pub line: usize,
    pub message: String,
}

impl Finding {
    pub(crate) fn new(
        check: CheckKind,
        file: impl Into<String>,
        line: usize,
        message: impl Into<String>,
    ) -> Self {
        Self {
            check,
            file: file.into(),
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "{}: [{}] {}", self.file, self.check, self.message)
        } else {
            write!(
                f,
                "{}:{}: [{}] {}",
                self.file, self.line, self.check, self.message
            )
        }
    }
}

/// Every finding of one run, sorted by file, line, check and message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    findings: Vec<Finding>,
}

impl Report {
    pub(crate) fn from_findings(mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| {
            (&a.file, a.line, a.check, &a.message).cmp(&(&b.file, b.line, b.check, &b.message))
        });
        findings.dedup();
        Self { findings }
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn len(&self) -> usize {
        self.findings.len()
    }

    /// The findings produced by one check.
    pub fn of(&self, kind: CheckKind) -> Vec<&Finding> {
        self.findings.iter().filter(|f| f.check == kind).collect()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for finding in &self.findings {
            writeln!(f, "{finding}")?;
        }
        write!(f, "{} finding(s)", self.findings.len())
    }
}

/// Errors that stop a run. Anything that concerns a single file is a [`Finding`] instead.
#[derive(Debug)]
pub enum Error {
    /// The repository root could not be read.
    Root {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A source file that a scan needs could not be read.
    Source {
        path: String,
        source: std::io::Error,
    },
    /// A built-in pattern failed to compile (a bug in this crate).
    Pattern(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Root { path, source } => write!(
                f,
                "cannot read repository root {}: {source}",
                path.display()
            ),
            Error::Source { path, source } => write!(f, "cannot read source file {path}: {source}"),
            Error::Pattern(message) => write!(f, "invalid built-in pattern: {message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Root { source, .. } | Error::Source { source, .. } => Some(source),
            Error::Pattern(_) => None,
        }
    }
}

impl From<regex::Error> for Error {
    fn from(err: regex::Error) -> Self {
        Error::Pattern(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_checks_set_operations() {
        let all = EnabledChecks::all();
        for kind in CheckKind::TOGGLEABLE {
            assert!(all.contains(kind), "{kind}");
        }
        let none = EnabledChecks::none();
        assert!(!none.contains(CheckKind::Links));
        assert!(none.contains(CheckKind::Io));
        let some = EnabledChecks::only(&[CheckKind::Links]).with(CheckKind::Names);
        assert!(some.contains(CheckKind::Links) && some.contains(CheckKind::Names));
        assert!(!some.contains(CheckKind::Readme));
        let fewer = some.without(CheckKind::Links);
        assert!(!fewer.contains(CheckKind::Links));
        assert!(fewer.contains(CheckKind::Names));
    }

    #[test]
    fn io_is_not_in_the_toggle_list_and_cannot_be_removed() {
        assert!(!CheckKind::TOGGLEABLE.contains(&CheckKind::Io));
        assert!(EnabledChecks::none()
            .without(CheckKind::Io)
            .contains(CheckKind::Io));
    }

    #[test]
    fn check_names_are_unique_and_stable() {
        let mut names: Vec<&str> = CheckKind::TOGGLEABLE.iter().map(|k| k.name()).collect();
        names.push(CheckKind::Io.name());
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before);
        assert_eq!(CheckKind::SlugAgreement.to_string(), "slug-agreement");
    }

    #[test]
    fn finding_display_with_and_without_line() {
        let with_line = Finding::new(CheckKind::Links, "docs/a.md", 7, "broken");
        assert_eq!(with_line.to_string(), "docs/a.md:7: [links] broken");
        let whole_file = Finding::new(CheckKind::Names, "docs/wp6.md", 0, "bad name");
        assert_eq!(whole_file.to_string(), "docs/wp6.md: [names] bad name");
    }

    #[test]
    fn report_is_sorted_deduplicated_and_filterable() {
        let report = Report::from_findings(vec![
            Finding::new(CheckKind::Links, "b.md", 2, "x"),
            Finding::new(CheckKind::Names, "a.md", 9, "y"),
            Finding::new(CheckKind::Links, "b.md", 2, "x"),
            Finding::new(CheckKind::Links, "a.md", 1, "z"),
        ]);
        assert_eq!(report.len(), 3);
        assert!(!report.is_empty());
        let files: Vec<(&str, usize)> = report
            .findings()
            .iter()
            .map(|f| (f.file.as_str(), f.line))
            .collect();
        assert_eq!(files, [("a.md", 1), ("a.md", 9), ("b.md", 2)]);
        assert_eq!(report.of(CheckKind::Links).len(), 2);
        assert_eq!(report.of(CheckKind::Readme).len(), 0);
        assert!(report.to_string().ends_with("3 finding(s)"));
        assert!(Report::default().is_empty());
    }

    #[test]
    fn error_display_names_the_root() {
        let err = Error::Root {
            path: PathBuf::from("/nope"),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        };
        assert!(err.to_string().contains("/nope"));
        let pattern = Error::Pattern("bad".into());
        assert!(pattern.to_string().contains("bad"));
    }
}
