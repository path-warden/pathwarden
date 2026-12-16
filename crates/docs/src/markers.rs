//! The page marker, `<!-- doc: <kind>[ capability] -->` (design, "Page metadata").
//!
//! Every page under `docs/` except `SUMMARY.md` starts with this one HTML comment, as its first
//! non-blank line. `kind` is one of `landing`, `guide`, `concept`, `reference`, `evidence`, `status`.
//! The optional `capability` flag marks a page that describes a product capability; such a page must
//! carry a status line (see the status check). A page of kind `status` always needs a status line.

use std::fmt;

use crate::ctx::Ctx;
use crate::report::{CheckKind, EnabledChecks, Finding};
use crate::{status, templates};

/// The kind of a documentation page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageKind {
    Landing,
    Guide,
    Concept,
    Reference,
    Evidence,
    Status,
}

impl PageKind {
    const ALL: [(&'static str, PageKind); 6] = [
        ("landing", PageKind::Landing),
        ("guide", PageKind::Guide),
        ("concept", PageKind::Concept),
        ("reference", PageKind::Reference),
        ("evidence", PageKind::Evidence),
        ("status", PageKind::Status),
    ];

    /// The name used in the marker.
    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(_, k)| *k == self)
            .map(|(n, _)| *n)
            .unwrap_or("")
    }
}

/// A parsed page marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marker {
    pub kind: PageKind,
    /// `true` when the marker carries the `capability` flag.
    pub capability: bool,
    /// 1-based line of the marker.
    pub line: usize,
}

/// Why a page has no usable marker. Every variant carries the 1-based line it concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerError {
    /// The first non-blank line is not a `<!-- doc: ... -->` comment (or the file is blank).
    Missing { line: usize },
    /// The marker is not well formed (no kind, unclosed, extra words).
    Malformed { line: usize, found: String },
    /// The kind is not one of the six.
    UnknownKind { line: usize, kind: String },
    /// The second word is not `capability`.
    UnknownFlag { line: usize, flag: String },
}

impl MarkerError {
    pub fn line(&self) -> usize {
        match self {
            MarkerError::Missing { line }
            | MarkerError::Malformed { line, .. }
            | MarkerError::UnknownKind { line, .. }
            | MarkerError::UnknownFlag { line, .. } => *line,
        }
    }
}

impl fmt::Display for MarkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MarkerError::Missing { .. } => write!(
                f,
                "page does not start with a `<!-- doc: <kind> -->` marker"
            ),
            MarkerError::Malformed { found, .. } => write!(
                f,
                "malformed page marker `{found}`; expected `<!-- doc: <kind>[ capability] -->`"
            ),
            MarkerError::UnknownKind { kind, .. } => {
                let known: Vec<&str> = PageKind::ALL.iter().map(|(n, _)| *n).collect();
                write!(
                    f,
                    "unknown page kind `{kind}`; expected one of {}",
                    known.join(", ")
                )
            }
            MarkerError::UnknownFlag { flag, .. } => write!(
                f,
                "unknown page marker flag `{flag}`; the only flag is `capability`"
            ),
        }
    }
}

/// Parses the marker from the first non-blank line of a page.
pub fn parse_marker(text: &str) -> Result<Marker, MarkerError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Some((index, first)) = text.lines().enumerate().find(|(_, l)| !l.trim().is_empty()) else {
        return Err(MarkerError::Missing { line: 1 });
    };
    let line = index + 1;
    let trimmed = first.trim();
    let Some(after_open) = trimmed.strip_prefix("<!--") else {
        return Err(MarkerError::Missing { line });
    };
    let inner_start = after_open.trim_start();
    let Some(after_doc) = inner_start.strip_prefix("doc:") else {
        return Err(MarkerError::Missing { line });
    };
    let Some(inner) = after_doc.strip_suffix("-->") else {
        return Err(MarkerError::Malformed {
            line,
            found: trimmed.to_string(),
        });
    };
    let mut words = inner.split_whitespace();
    let Some(kind_word) = words.next() else {
        return Err(MarkerError::Malformed {
            line,
            found: trimmed.to_string(),
        });
    };
    let Some((_, kind)) = PageKind::ALL.iter().find(|(n, _)| *n == kind_word) else {
        return Err(MarkerError::UnknownKind {
            line,
            kind: kind_word.to_string(),
        });
    };
    let capability = match words.next() {
        None => false,
        Some("capability") => true,
        Some(other) => {
            return Err(MarkerError::UnknownFlag {
                line,
                flag: other.to_string(),
            })
        }
    };
    if words.next().is_some() {
        return Err(MarkerError::Malformed {
            line,
            found: trimmed.to_string(),
        });
    }
    Ok(Marker {
        kind: *kind,
        capability,
        line,
    })
}

fn is_page(path: &str) -> bool {
    path.starts_with("docs/") && path.ends_with(".md") && path != "docs/SUMMARY.md"
}

pub(crate) fn run(ctx: &Ctx, enabled: &EnabledChecks, out: &mut Vec<Finding>) {
    for (path, page) in ctx.pages.iter().filter(|(p, _)| is_page(p)) {
        match parse_marker(&page.text) {
            Err(err) => {
                if enabled.contains(CheckKind::Markers) {
                    out.push(Finding::new(
                        CheckKind::Markers,
                        path.clone(),
                        err.line(),
                        err.to_string(),
                    ));
                }
            }
            Ok(marker) => {
                if enabled.contains(CheckKind::Templates) {
                    templates::check(ctx, path, page, marker, out);
                }
                if enabled.contains(CheckKind::StatusLabels)
                    && (marker.capability || marker.kind == PageKind::Status)
                {
                    status::check(ctx, path, page, out);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::run;

    type R = Result<(), String>;

    fn ok(text: &str) -> Result<Marker, String> {
        parse_marker(text).map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn every_kind_parses_with_and_without_capability() -> R {
        for (name, kind) in PageKind::ALL {
            let plain = ok(&format!("<!-- doc: {name} -->\n# T\n"))?;
            assert_eq!((plain.kind, plain.capability, plain.line), (kind, false, 1));
            let cap = ok(&format!("<!-- doc: {name} capability -->\n"))?;
            assert_eq!((cap.kind, cap.capability), (kind, true));
            assert_eq!(kind.name(), name);
        }
        Ok(())
    }

    #[test]
    fn marker_is_the_first_non_blank_line_and_spacing_is_flexible() -> R {
        let m = ok("\n\n  <!--doc:guide-->  \n# T\n")?;
        assert_eq!((m.kind, m.line), (PageKind::Guide, 3));
        let m = ok("<!--   doc:   concept    capability   -->")?;
        assert_eq!((m.kind, m.capability), (PageKind::Concept, true));
        let m = ok("\u{feff}<!-- doc: guide -->")?;
        assert_eq!(m.line, 1);
        Ok(())
    }

    #[test]
    fn missing_marker_cases() {
        assert_eq!(parse_marker(""), Err(MarkerError::Missing { line: 1 }));
        assert_eq!(
            parse_marker("\n  \n"),
            Err(MarkerError::Missing { line: 1 })
        );
        assert_eq!(
            parse_marker("# Title\n<!-- doc: guide -->\n"),
            Err(MarkerError::Missing { line: 1 })
        );
        assert_eq!(
            parse_marker("\n<!-- something else -->\n"),
            Err(MarkerError::Missing { line: 2 })
        );
        assert_eq!(
            parse_marker("<!-- Doc: guide -->"),
            Err(MarkerError::Missing { line: 1 })
        );
    }

    #[test]
    fn unknown_kind_unknown_flag_and_malformed() {
        assert_eq!(
            parse_marker("<!-- doc: tutorial -->"),
            Err(MarkerError::UnknownKind {
                line: 1,
                kind: "tutorial".into()
            })
        );
        assert_eq!(
            parse_marker("<!-- doc: Guide -->"),
            Err(MarkerError::UnknownKind {
                line: 1,
                kind: "Guide".into()
            })
        );
        assert_eq!(
            parse_marker("<!-- doc: guide caps -->"),
            Err(MarkerError::UnknownFlag {
                line: 1,
                flag: "caps".into()
            })
        );
        assert!(matches!(
            parse_marker("<!-- doc: -->"),
            Err(MarkerError::Malformed { line: 1, .. })
        ));
        assert!(matches!(
            parse_marker("<!-- doc: guide"),
            Err(MarkerError::Malformed { .. })
        ));
        assert!(matches!(
            parse_marker("<!-- doc: guide capability extra -->"),
            Err(MarkerError::Malformed { .. })
        ));
        assert!(matches!(
            parse_marker("<!-- doc: guide --> trailing"),
            Err(MarkerError::Missing { .. }) | Err(MarkerError::Malformed { .. })
        ));
    }

    #[test]
    fn error_messages_name_the_problem() {
        assert!(MarkerError::Missing { line: 1 }
            .to_string()
            .contains("does not start with"));
        let unknown = MarkerError::UnknownKind {
            line: 1,
            kind: "x".into(),
        }
        .to_string();
        assert!(
            unknown.contains("`x`")
                && unknown.contains("landing, guide, concept, reference, evidence, status"),
            "{unknown}"
        );
        assert!(MarkerError::UnknownFlag {
            line: 1,
            flag: "f".into()
        }
        .to_string()
        .contains("`capability`"));
    }

    #[test]
    fn check_reports_missing_and_unknown_markers_on_pages_only() -> R {
        let findings = run(
            &[
                ("docs/ok.md", "<!-- doc: reference -->\n# T\n"),
                ("docs/none.md", "# T\n"),
                ("docs/bad.md", "\n<!-- doc: nope -->\n# T\n"),
                ("docs/SUMMARY.md", "# Summary\n"),
                ("docs/theme/x.css", ""),
                ("README.md", "# T\n"),
                ("canon/a.md", "# T\n"),
            ],
            &[CheckKind::Markers],
        )?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert_eq!(
            (findings[0].file.as_str(), findings[0].line),
            ("docs/bad.md", 2)
        );
        assert!(findings[0].message.contains("unknown page kind `nope`"));
        assert_eq!(
            (findings[1].file.as_str(), findings[1].line),
            ("docs/none.md", 1)
        );
        assert!(findings[1].message.contains("does not start with"));
        assert!(findings.iter().all(|f| f.check == CheckKind::Markers));
        Ok(())
    }

    #[test]
    fn disabling_markers_hides_marker_findings_but_templates_skip_unmarked_pages() -> R {
        let findings = run(
            &[("docs/none.md", "# T\n")],
            &[CheckKind::Templates, CheckKind::StatusLabels],
        )?;
        assert!(findings.is_empty());
        Ok(())
    }
}
