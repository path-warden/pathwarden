//! The status line on capability pages (REQ-399 to REQ-401).
//!
//! A page marked `capability` (or of kind `status`) must contain exactly one line, outside code
//! fences, of the form
//!
//! ```text
//! > **Status:** <Label>
//! > **Status:** <Label> · [Evidence](<relative link>)
//! ```
//!
//! with the label one of `Available`, `Qualified offline`, `Preview`, `Not available`. Every label
//! except `Not available` needs the evidence link. For `Available` the link must be a relative path
//! that exists and points at a test, a source file or an evidence page: a path under `test/`,
//! `tests/`, `crates/`, `services/`, `bins/` or `docs/reference/evidence/`, or any path with a
//! `tests` directory segment. Whether the claim is true stays a review responsibility; the checker
//! never upgrades or downgrades a label. Existence of other labels' evidence links is left to the
//! link check.

use crate::ctx::{Ctx, Page};
use crate::files::{exists_in, is_external, parent_dir, percent_decode, resolve};
use crate::report::{CheckKind, Finding};

const PREFIX: &str = "> **Status:**";
const LABELS: [&str; 4] = ["Available", "Qualified offline", "Preview", "Not available"];
const EVIDENCE_PREFIXES: [&str; 6] = [
    "test/",
    "tests/",
    "crates/",
    "services/",
    "bins/",
    "docs/reference/evidence/",
];

/// `true` when `path` (repository-relative, normalized) is acceptable evidence for `Available`.
fn is_evidence_path(path: &str) -> bool {
    EVIDENCE_PREFIXES.iter().any(|p| path.starts_with(p))
        || path
            .split('/')
            .rev()
            .skip(1)
            .any(|segment| segment == "tests")
}

pub(crate) fn check(ctx: &Ctx, path: &str, page: &Page, out: &mut Vec<Finding>) {
    let kind = CheckKind::StatusLabels;
    let lines: Vec<(usize, &str)> = page
        .text
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .filter(|(no, l)| l.trim_start().starts_with(PREFIX) && !page.doc.in_fence(*no))
        .collect();
    let Some((first_no, first)) = lines.first().copied() else {
        out.push(Finding::new(
            kind,
            path,
            0,
            "capability page has no status line; add `> **Status:** <Label> · [Evidence](<link>)`",
        ));
        return;
    };
    for (no, _) in lines.iter().skip(1) {
        out.push(Finding::new(
            kind,
            path,
            *no,
            format!("more than one status line (first at line {first_no}); a page has exactly one"),
        ));
    }

    let Some(captures) = ctx.patterns.status_line.captures(first) else {
        out.push(Finding::new(kind, path, first_no, diagnose(first)));
        return;
    };
    let label = captures.get(1).map_or("", |m| m.as_str());
    let evidence = captures.get(2).map(|m| m.as_str());
    match (label, evidence) {
        ("Not available", _) => {}
        (_, None) => {
            out.push(Finding::new(kind, path, first_no, format!("status `{label}` requires an evidence link: `> **Status:** {label} · [Evidence](<link>)`")));
        }
        ("Available", Some(target)) => check_available_evidence(ctx, path, first_no, target, out),
        (_, Some(_)) => {}
    }
}

fn check_available_evidence(
    ctx: &Ctx,
    path: &str,
    line: usize,
    target: &str,
    out: &mut Vec<Finding>,
) {
    let kind = CheckKind::StatusLabels;
    if is_external(target) {
        out.push(Finding::new(
            kind,
            path,
            line,
            format!("evidence for `Available` must be a repository path, not the URL `{target}`"),
        ));
        return;
    }
    let without_fragment = target.split('#').next().unwrap_or(target);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let Some(resolved) = resolve(parent_dir(path), &percent_decode(without_query)) else {
        out.push(Finding::new(
            kind,
            path,
            line,
            format!("evidence link `{target}` leaves the repository"),
        ));
        return;
    };
    if without_query.is_empty() || !exists_in(&ctx.files, &resolved) {
        out.push(Finding::new(
            kind,
            path,
            line,
            format!("evidence link `{target}` does not exist (resolved to `{resolved}`)"),
        ));
        return;
    }
    if !is_evidence_path(&resolved) {
        out.push(Finding::new(
            kind,
            path,
            line,
            format!("evidence `{resolved}` for `Available` must be a test, a source file or a docs/reference/evidence/ page"),
        ));
    }
}

/// A specific message for a line that starts like a status line but does not match the grammar.
fn diagnose(line: &str) -> String {
    let expected =
        "expected `> **Status:** <Label>` optionally followed by ` · [Evidence](<link>)`";
    let rest = line.trim_start().strip_prefix(PREFIX).unwrap_or("");
    let Some(rest) = rest.strip_prefix(' ') else {
        return format!("status line is malformed; {expected}");
    };
    let (label, tail) = match rest.split_once(" · ") {
        Some((label, tail)) => (label, Some(tail)),
        None => (rest, None),
    };
    if !LABELS.contains(&label.trim_end()) {
        return format!(
            "unknown status label `{}`; use one of {}",
            label.trim_end(),
            LABELS.join(", ")
        );
    }
    match tail {
        Some(tail) => {
            let link = tail
                .strip_prefix("[Evidence](")
                .and_then(|t| t.strip_suffix(')'));
            let valid = link.is_some_and(|l| {
                !l.is_empty() && !l.contains(char::is_whitespace) && !l.contains(')')
            });
            if valid {
                format!("status line is malformed; {expected}")
            } else {
                format!("the part after the label must be `[Evidence](<link>)`, found `{tail}`")
            }
        }
        None => format!("status line is malformed; {expected}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::run;

    type R = Result<(), String>;

    fn status(page: &str, extra: &[(&str, &str)]) -> Result<Vec<Finding>, String> {
        let mut files = vec![("docs/zta/page.md", page)];
        files.extend_from_slice(extra);
        run(&files, &[CheckKind::StatusLabels])
    }

    fn cap(body: &str) -> String {
        format!("<!-- doc: reference capability -->\n# T\n{body}\n")
    }

    #[test]
    fn valid_status_lines_pass() -> R {
        let extra = [
            ("crates/x/src/lib.rs", ""),
            ("docs/reference/evidence/e.md", ""),
            ("docs/zta/evidence.md", ""),
        ];
        for body in [
            "> **Status:** Available · [Evidence](../../crates/x/src/lib.rs)",
            "> **Status:** Available · [Evidence](../reference/evidence/e.md#run)",
            "> **Status:** Qualified offline · [Evidence](evidence.md)",
            "> **Status:** Preview · [Evidence](https://example.com/e)",
            "> **Status:** Not available",
            "> **Status:** Not available · [Evidence](evidence.md)",
        ] {
            let findings = status(&cap(body), &extra)?;
            assert!(findings.is_empty(), "{body}: {findings:?}");
        }
        Ok(())
    }

    #[test]
    fn no_status_line_on_a_capability_page() -> R {
        let findings = status(&cap("text"), &[])?;
        assert_eq!(findings.len(), 1);
        assert_eq!(
            (findings[0].file.as_str(), findings[0].line),
            ("docs/zta/page.md", 0)
        );
        assert!(findings[0].message.contains("no status line"));
        Ok(())
    }

    #[test]
    fn page_without_capability_flag_needs_no_status_unless_kind_is_status() -> R {
        assert!(status("<!-- doc: guide -->\n# T\n", &[])?.is_empty());
        let findings = status("<!-- doc: status -->\n# T\n", &[])?;
        assert_eq!(findings.len(), 1);
        let ok = status(
            "<!-- doc: status -->\n# T\n> **Status:** Not available\n",
            &[],
        )?;
        assert!(ok.is_empty());
        Ok(())
    }

    #[test]
    fn two_status_lines_are_reported_at_the_extra_line() -> R {
        let body = "> **Status:** Not available\n\ntext\n> **Status:** Not available";
        let findings = status(&cap(body), &[])?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, 6);
        assert!(findings[0].message.contains("first at line 3"));
        Ok(())
    }

    #[test]
    fn status_lines_inside_fences_do_not_count() -> R {
        let body = "```md\n> **Status:** Preview\n```\n> **Status:** Not available";
        assert!(status(&cap(body), &[])?.is_empty());
        let only_fenced = "```md\n> **Status:** Not available\n```";
        let findings = status(&cap(only_fenced), &[])?;
        assert!(findings[0].message.contains("no status line"));
        Ok(())
    }

    #[test]
    fn unknown_labels_and_bad_grammar_get_specific_messages() -> R {
        let cases = [
            ("> **Status:** Shipped", "unknown status label `Shipped`"),
            (
                "> **Status:** available",
                "unknown status label `available`",
            ),
            (
                "> **Status:** Available · See evidence.md",
                "must be `[Evidence](<link>)`",
            ),
            (
                "> **Status:** Available · [Proof](x.md)",
                "must be `[Evidence](<link>)`",
            ),
            (
                "> **Status:** Preview · [Evidence](a b.md)",
                "must be `[Evidence](<link>)`",
            ),
            ("> **Status:**Preview", "malformed"),
            (
                "> **Status:** Preview extra",
                "unknown status label `Preview extra`",
            ),
            (
                "> **Status:** Preview - [Evidence](x.md)",
                "unknown status label",
            ),
        ];
        for (body, expected) in cases {
            let findings = status(&cap(body), &[])?;
            assert_eq!(findings.len(), 1, "{body}: {findings:?}");
            assert_eq!(findings[0].line, 3);
            assert!(
                findings[0].message.contains(expected),
                "{body}: {}",
                findings[0].message
            );
        }
        Ok(())
    }

    #[test]
    fn labels_other_than_not_available_require_evidence() -> R {
        for label in ["Available", "Qualified offline", "Preview"] {
            let findings = status(&cap(&format!("> **Status:** {label}")), &[])?;
            assert_eq!(findings.len(), 1, "{label}");
            assert!(
                findings[0]
                    .message
                    .contains(&format!("status `{label}` requires an evidence link")),
                "{}",
                findings[0].message
            );
        }
        Ok(())
    }

    #[test]
    fn available_evidence_must_exist_and_be_of_the_right_kind() -> R {
        let extra = [
            ("crates/x/tests/t.rs", ""),
            ("README.md", ""),
            ("bins/b/src/main.rs", ""),
            ("deploy/tests/x.sh", ""),
            ("test/e2e/run.sh", ""),
            ("services/s/src/lib.rs", ""),
            ("tests/it.rs", ""),
        ];
        for ok in [
            "../../crates/x/tests/t.rs",
            "../../bins/b/src/main.rs",
            "../../deploy/tests/x.sh",
            "../../test/e2e/run.sh",
            "../../services/s/src/lib.rs",
            "../../tests/it.rs",
            "../../crates/x/",
        ] {
            let findings = status(
                &cap(&format!("> **Status:** Available · [Evidence]({ok})")),
                &extra,
            )?;
            assert!(findings.is_empty(), "{ok}: {findings:?}");
        }
        let wrong_kind = status(
            &cap("> **Status:** Available · [Evidence](../../README.md)"),
            &extra,
        )?;
        assert_eq!(wrong_kind.len(), 1);
        assert!(
            wrong_kind[0]
                .message
                .contains("must be a test, a source file or a docs/reference/evidence/ page"),
            "{}",
            wrong_kind[0].message
        );
        let missing = status(
            &cap("> **Status:** Available · [Evidence](../../crates/y/lib.rs)"),
            &extra,
        )?;
        assert_eq!(missing.len(), 1);
        assert!(
            missing[0]
                .message
                .contains("does not exist (resolved to `crates/y/lib.rs`)"),
            "{}",
            missing[0].message
        );
        let url = status(
            &cap("> **Status:** Available · [Evidence](https://example.com/t)"),
            &extra,
        )?;
        assert!(url[0].message.contains("not the URL"));
        let escape = status(
            &cap("> **Status:** Available · [Evidence](../../../x.rs)"),
            &extra,
        )?;
        assert!(escape[0].message.contains("leaves the repository"));
        let only_fragment = status(&cap("> **Status:** Available · [Evidence](#x)"), &extra)?;
        assert!(only_fragment[0].message.contains("does not exist"));
        Ok(())
    }

    #[test]
    fn evidence_path_rules_are_bounded() {
        assert!(is_evidence_path("crates/a/b.rs"));
        assert!(is_evidence_path("docs/reference/evidence/x.md"));
        assert!(!is_evidence_path("docs/reference/other.md"));
        assert!(!is_evidence_path("docs/reference/evidence"));
        assert!(is_evidence_path("a/tests/b.rs"));
        assert!(!is_evidence_path("a/tests"));
        assert!(!is_evidence_path("a/mytests/b.rs"));
        assert!(!is_evidence_path("README.md"));
        assert!(!is_evidence_path("deploy/x.sh"));
    }

    #[test]
    fn other_checks_are_not_triggered() -> R {
        let findings = run(
            &[("docs/a.md", "<!-- doc: reference capability -->\n")],
            &[CheckKind::Templates, CheckKind::Markers],
        )?;
        assert!(findings.is_empty());
        Ok(())
    }
}
