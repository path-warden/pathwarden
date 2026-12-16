//! The navigation check: `docs/SUMMARY.md` against the nine parts and the files under `docs/`.
//!
//! # How a "part" is expressed
//!
//! mdBook's `SUMMARY.md` has a book title (its first level-1 heading, conventionally `# Summary`)
//! and then *parts*: every further level-1 heading (`# Part title`) starts a part, and the chapter
//! links below it belong to that part. The nine top-level parts of REQ-343 are exactly those level-1
//! headings, in order and with exactly these titles ([`PARTS`]). The only link allowed before the
//! first part is the home page, `index.md`. Every other page must be nested under a part (REQ-345).
//! Draft chapters (`[Title]()`) and absolute URLs are not pages and are ignored.

use std::collections::BTreeMap;

use crate::ctx::Ctx;
use crate::files::{is_external, percent_decode, resolve};
use crate::report::{CheckKind, Finding};

/// The nine top-level parts, in order (REQ-343).
pub const PARTS: [&str; 9] = [
    "Introduction",
    "Get Started",
    "Core Concepts",
    "Installation and Configuration",
    "User Guides",
    "Zero Trust Access",
    "Workload Identity",
    "Identity Governance and Security",
    "Reference",
];

const SUMMARY: &str = "docs/SUMMARY.md";
const HOME: &str = "docs/index.md";

pub(crate) fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    let kind = CheckKind::Navigation;
    if !ctx.files.contains(SUMMARY) {
        out.push(Finding::new(
            kind,
            SUMMARY,
            0,
            "docs/SUMMARY.md does not exist",
        ));
        return;
    }
    let Some(page) = ctx.pages.get(SUMMARY) else {
        return;
    };

    // Parts: every level-1 heading after the first (the book title).
    let parts: Vec<(&str, usize)> = page
        .doc
        .headings
        .iter()
        .filter(|h| h.level == 1)
        .skip(1)
        .map(|h| (h.text.as_str(), h.line))
        .collect();
    for i in 0..PARTS.len().max(parts.len()) {
        match (PARTS.get(i), parts.get(i)) {
            (Some(expected), Some((found, line))) if expected != found => {
                out.push(Finding::new(
                    kind,
                    SUMMARY,
                    *line,
                    format!("part {} is `{found}`; expected `{expected}`", i + 1),
                ));
            }
            (Some(expected), None) => {
                out.push(Finding::new(
                    kind,
                    SUMMARY,
                    0,
                    format!("missing part {} `{expected}`", i + 1),
                ));
            }
            (None, Some((found, line))) => {
                out.push(Finding::new(
                    kind,
                    SUMMARY,
                    *line,
                    format!(
                        "unexpected part `{found}`; there are exactly {} parts",
                        PARTS.len()
                    ),
                ));
            }
            _ => {}
        }
    }
    let first_part_line = parts.first().map(|(_, line)| *line);

    // Entries.
    let mut listed: BTreeMap<String, usize> = BTreeMap::new();
    for link in page.doc.links.iter().filter(|l| !l.is_image) {
        if link.target.is_empty() || is_external(&link.target) {
            continue;
        }
        let written = &link.target;
        let decoded = percent_decode(written.split('?').next().unwrap_or(written));
        let Some(path) = resolve("docs", &decoded) else {
            out.push(Finding::new(
                kind,
                SUMMARY,
                link.line,
                format!("listed path `{written}` leaves the repository"),
            ));
            continue;
        };
        if !path.starts_with("docs/") {
            out.push(Finding::new(
                kind,
                SUMMARY,
                link.line,
                format!("listed path `{written}` is outside docs/"),
            ));
            continue;
        }
        if let Some(first) = listed.get(&path) {
            out.push(Finding::new(
                kind,
                SUMMARY,
                link.line,
                format!("`{path}` is listed more than once (first at line {first})"),
            ));
            continue;
        }
        listed.insert(path.clone(), link.line);
        if !ctx.files.contains(&path) {
            out.push(Finding::new(
                kind,
                SUMMARY,
                link.line,
                format!("listed path `{path}` does not exist"),
            ));
        }
        let before_first_part = first_part_line.is_none_or(|first| link.line < first);
        if before_first_part && path != HOME {
            out.push(Finding::new(
                kind,
                SUMMARY,
                link.line,
                format!("`{path}` is listed before the first part; only `index.md` may be, every other page belongs under a part"),
            ));
        }
    }

    // Unlisted pages.
    for file in ctx
        .files
        .iter()
        .filter(|f| f.starts_with("docs/") && f.ends_with(".md") && f.as_str() != SUMMARY)
    {
        if !listed.contains_key(file) {
            out.push(Finding::new(
                kind,
                file.clone(),
                0,
                "page is not listed in docs/SUMMARY.md",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::run;

    type R = Result<(), String>;

    fn summary_with(parts: &[&str], entries_per_part: &[&str]) -> String {
        let mut s = String::from("# Summary\n\n[Home](index.md)\n\n");
        for part in parts {
            s.push_str(&format!("# {part}\n\n"));
            for e in entries_per_part {
                s.push_str(&format!("- [{e}]({e}.md)\n"));
            }
        }
        s
    }

    fn good_summary() -> String {
        let mut s = String::from("# Summary\n\n[Home](index.md)\n\n");
        for (i, part) in PARTS.iter().enumerate() {
            s.push_str(&format!("# {part}\n\n- [{part}](p{i}/index.md)\n\n"));
        }
        s
    }

    fn good_tree() -> Vec<(String, String)> {
        let mut files = vec![
            ("docs/SUMMARY.md".to_string(), good_summary()),
            ("docs/index.md".to_string(), String::new()),
        ];
        for i in 0..PARTS.len() {
            files.push((format!("docs/p{i}/index.md"), String::new()));
        }
        files
    }

    fn run_nav(files: &[(String, String)]) -> Result<Vec<crate::Finding>, String> {
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        run(&borrowed, &[CheckKind::Navigation])
    }

    #[test]
    fn passing_tree_has_no_findings() -> R {
        let findings = run_nav(&good_tree())?;
        assert!(findings.is_empty(), "{findings:?}");
        Ok(())
    }

    #[test]
    fn parts_constant_is_req_343() {
        assert_eq!(PARTS.len(), 9);
        assert_eq!(PARTS[0], "Introduction");
        assert_eq!(PARTS[3], "Installation and Configuration");
        assert_eq!(PARTS[7], "Identity Governance and Security");
        assert_eq!(PARTS[8], "Reference");
    }

    #[test]
    fn missing_summary_is_one_finding() -> R {
        let findings = run(&[("docs/index.md", "")], &[CheckKind::Navigation])?;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, "docs/SUMMARY.md");
        assert!(findings[0].message.contains("does not exist"));
        Ok(())
    }

    #[test]
    fn wrong_title_is_reported_at_its_line() -> R {
        let mut tree = good_tree();
        tree[0].1 = tree[0].1.replace("# Core Concepts", "# Concepts");
        let findings = run_nav(&tree)?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].file, "docs/SUMMARY.md");
        assert_eq!(findings[0].line, 13);
        assert!(
            findings[0]
                .message
                .contains("part 3 is `Concepts`; expected `Core Concepts`"),
            "{}",
            findings[0].message
        );
        Ok(())
    }

    #[test]
    fn swapped_parts_report_both_positions() -> R {
        let mut tree = good_tree();
        tree[0].1 = tree[0]
            .1
            .replace("# Get Started", "# TMP")
            .replace("# Core Concepts", "# Get Started")
            .replace("# TMP", "# Core Concepts");
        let findings = run_nav(&tree)?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings.iter().any(|f| f
            .message
            .contains("part 2 is `Core Concepts`; expected `Get Started`")));
        assert!(findings.iter().any(|f| f
            .message
            .contains("part 3 is `Get Started`; expected `Core Concepts`")));
        Ok(())
    }

    #[test]
    fn missing_and_extra_parts() -> R {
        let missing = summary_with(&PARTS[..8], &[]);
        let findings = run(
            &[("docs/SUMMARY.md", &missing), ("docs/index.md", "")],
            &[CheckKind::Navigation],
        )?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("missing part 9 `Reference`"));
        assert_eq!(findings[0].line, 0);

        let mut parts = PARTS.to_vec();
        parts.push("Appendix");
        let extra = summary_with(&parts, &[]);
        let findings = run(
            &[("docs/SUMMARY.md", &extra), ("docs/index.md", "")],
            &[CheckKind::Navigation],
        )?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("unexpected part `Appendix`"));
        assert!(findings[0].line > 0);
        Ok(())
    }

    #[test]
    fn first_heading_is_the_book_title_not_a_part() -> R {
        // Without a title heading, mdBook consumes `# Introduction` as the title, so the parts shift.
        let without_title = good_summary().replacen("# Summary\n\n", "", 1);
        let mut tree = good_tree();
        tree[0].1 = without_title;
        let findings = run_nav(&tree)?;
        assert!(
            findings.iter().any(|f| f
                .message
                .contains("part 1 is `Get Started`; expected `Introduction`")),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.message.contains("missing part 9 `Reference`")),
            "{findings:?}"
        );
        // Any title text is fine when it is present.
        let mut tree = good_tree();
        tree[0].1 = good_summary().replacen("# Summary", "# Pathwarden documentation", 1);
        assert!(run_nav(&tree)?.is_empty());
        Ok(())
    }

    #[test]
    fn unlisted_pages_are_named() -> R {
        let mut tree = good_tree();
        tree.push(("docs/forgotten.md".into(), String::new()));
        tree.push(("docs/p3/deep/page.md".into(), String::new()));
        tree.push(("docs/assets/logo.png".into(), String::new()));
        let findings = run_nav(&tree)?;
        let files: Vec<&str> = findings.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(files, ["docs/forgotten.md", "docs/p3/deep/page.md"]);
        assert!(findings[0].message.contains("not listed"));
        assert_eq!(findings[0].line, 0);
        Ok(())
    }

    #[test]
    fn summary_itself_and_non_markdown_are_not_pages() -> R {
        let findings = run_nav(&good_tree())?;
        assert!(findings.is_empty());
        let mut tree = good_tree();
        tree.push(("docs/theme/pathwarden.css".into(), String::new()));
        assert!(run_nav(&tree)?.is_empty());
        Ok(())
    }

    #[test]
    fn missing_listed_path_is_named_at_its_line() -> R {
        let mut tree = good_tree();
        tree[0].1.push_str("- [Ghost](ghost/page.md)\n");
        let findings = run_nav(&tree)?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0]
            .message
            .contains("listed path `docs/ghost/page.md` does not exist"));
        assert_eq!(findings[0].file, "docs/SUMMARY.md");
        assert_eq!(findings[0].line, tree[0].1.lines().count());
        Ok(())
    }

    #[test]
    fn duplicates_are_reported_once_with_the_first_line() -> R {
        let mut tree = good_tree();
        tree[0]
            .1
            .push_str("- [Again](./p1/index.md)\n- [Third](p1/../p1/index.md)\n");
        let findings = run_nav(&tree)?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings.iter().all(|f| f
                .message
                .contains("`docs/p1/index.md` is listed more than once (first at line 11)")),
            "{findings:?}"
        );
        Ok(())
    }

    #[test]
    fn only_the_home_page_may_precede_the_first_part() -> R {
        let mut tree = good_tree();
        tree[0].1 = tree[0]
            .1
            .replace(
                "[Home](index.md)\n",
                "[Home](index.md)\n\n[Stray](p0/index.md)\n",
            )
            .replace("- [Introduction](p0/index.md)\n", "");
        let findings = run_nav(&tree)?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("listed before the first part"));
        assert_eq!(findings[0].line, 5);
        Ok(())
    }

    #[test]
    fn drafts_urls_images_and_anchors_are_ignored() -> R {
        let mut tree = good_tree();
        tree[0].1.push_str("- [Draft]()\n- [Site](https://example.com/x.md)\n- ![img](a.png)\n- [Anchor](p1/index.md#frag)\n");
        let findings = run_nav(&tree)?;
        // Only the fragment link, which duplicates an already listed page, is reported.
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("listed more than once"));
        Ok(())
    }

    #[test]
    fn paths_that_escape_docs_are_findings() -> R {
        let mut tree = good_tree();
        tree[0]
            .1
            .push_str("- [Up](../README.md)\n- [Way up](../../x.md)\n");
        let findings = run_nav(&tree)?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings
            .iter()
            .any(|f| f.message.contains("is outside docs/")));
        assert!(findings
            .iter()
            .any(|f| f.message.contains("leaves the repository")));
        Ok(())
    }

    #[test]
    fn percent_encoded_paths_resolve() -> R {
        let mut tree = good_tree();
        tree.push(("docs/p0/a b.md".into(), String::new()));
        tree[0].1.push_str("- [Spaced](p0/a%20b.md)\n");
        assert!(run_nav(&tree)?.is_empty());
        Ok(())
    }

    #[test]
    fn unrelated_checks_are_not_run() -> R {
        let findings = run(
            &[("docs/SUMMARY.md", ""), ("docs/x.md", "")],
            &[CheckKind::Names],
        )?;
        assert!(findings.is_empty());
        Ok(())
    }
}
