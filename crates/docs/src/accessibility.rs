//! Accessibility checks (design, "Accessibility"), scoped to `docs/**/*.md` and the root `README.md`:
//!
//! * every image has non-empty alt text;
//! * heading levels never skip downward (H2 followed by H4 is a finding). The first heading of a
//!   file is not compared with anything, and going back up (H4 then H2) is fine;
//! * link text is not exactly `here` or `this` (case-insensitive, trimmed).

use crate::ctx::Ctx;
use crate::report::{CheckKind, Finding};

pub(crate) fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    for (path, page) in ctx.pages.iter().filter(|(p, _)| in_scope(p)) {
        for link in &page.doc.links {
            if link.is_image {
                if link.text.trim().is_empty() {
                    out.push(Finding::new(
                        CheckKind::Accessibility,
                        path.clone(),
                        link.line,
                        format!("image `{}` has no alt text", link.target),
                    ));
                }
            } else {
                let text = link.text.trim().to_lowercase();
                if text == "here" || text == "this" {
                    out.push(Finding::new(
                        CheckKind::Accessibility,
                        path.clone(),
                        link.line,
                        format!(
                            "link text `{}` does not describe its target `{}`",
                            link.text.trim(),
                            link.target
                        ),
                    ));
                }
            }
        }
        let mut previous: Option<u8> = None;
        for heading in &page.doc.headings {
            if let Some(prev) = previous {
                if heading.level > prev + 1 {
                    out.push(Finding::new(
                        CheckKind::Accessibility,
                        path.clone(),
                        heading.line,
                        format!(
                            "heading level jumps from H{prev} to H{} (`{}`)",
                            heading.level, heading.text
                        ),
                    ));
                }
            }
            previous = Some(heading.level);
        }
    }
}

fn in_scope(path: &str) -> bool {
    path == "README.md" || (path.starts_with("docs/") && path.ends_with(".md"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::run;

    type R = Result<(), String>;

    fn a11y(files: &[(&str, &str)]) -> Result<Vec<Finding>, String> {
        run(files, &[CheckKind::Accessibility])
    }

    #[test]
    fn clean_page_passes() -> R {
        let src = "# T\n## A\n### B\n## C\n![diagram of the flow](a.png) [the guide](g.md)\n";
        assert!(a11y(&[("docs/a.md", src)])?.is_empty());
        Ok(())
    }

    #[test]
    fn empty_alt_text_is_reported_with_line() -> R {
        let findings = a11y(&[(
            "docs/a.md",
            "# T\n\n![](a.png) and ![ ](b.png) and ![ok](c.png)\n",
        )])?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert_eq!(findings[0].line, 3);
        assert!(findings[0]
            .message
            .contains("image `a.png` has no alt text"));
        Ok(())
    }

    #[test]
    fn heading_jumps_are_reported_but_not_other_changes() -> R {
        let findings = a11y(&[(
            "docs/a.md",
            "## First\n#### Skipped\n## Back up\n# Top\n### Skip from one\n",
        )])?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert_eq!(findings[0].line, 2);
        assert!(findings[0].message.contains("H2 to H4"));
        assert_eq!(findings[1].line, 5);
        assert!(findings[1].message.contains("H1 to H3"));
        Ok(())
    }

    #[test]
    fn one_level_steps_and_first_heading_are_fine() -> R {
        assert!(a11y(&[("docs/a.md", "### Starts deep\n#### Next\n")])?.is_empty());
        Ok(())
    }

    #[test]
    fn here_and_this_link_text_is_rejected_case_insensitively() -> R {
        let src = "# T\nClick [here](a.md), [This](b.md), [ HERE ](c.md), [see this](d.md), [here too](e.md).\n";
        let findings = a11y(&[("docs/a.md", src)])?;
        assert_eq!(findings.len(), 3, "{findings:?}");
        assert!(findings.iter().all(|f| f.line == 2));
        assert!(
            findings[0].message.contains("`here`")
                || findings[0].message.contains("`This`")
                || findings[0].message.contains("`HERE`")
        );
        Ok(())
    }

    #[test]
    fn reference_style_links_are_checked_too() -> R {
        let findings = a11y(&[("docs/a.md", "# T\n[here][r]\n\n[r]: x.md\n")])?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        Ok(())
    }

    #[test]
    fn scope_is_docs_and_root_readme_only() -> R {
        let bad = "## A\n#### B\n![](x.png) [here](y.md)\n";
        let findings = a11y(&[
            ("docs/sub/a.md", bad),
            ("README.md", bad),
            ("ARCHITECTURE.md", bad),
            ("canon/x/d.md", bad),
            ("crates/x/README.md", bad),
        ])?;
        let files: Vec<&str> = findings.iter().map(|f| f.file.as_str()).collect();
        assert!(
            files
                .iter()
                .all(|f| *f == "docs/sub/a.md" || *f == "README.md"),
            "{files:?}"
        );
        assert_eq!(findings.len(), 6);
        Ok(())
    }

    #[test]
    fn fenced_content_is_not_checked() -> R {
        let src = "# T\n```md\n![](x.png) [here](y.md)\n#### skipped\n```\n";
        assert!(a11y(&[("docs/a.md", src)])?.is_empty());
        Ok(())
    }
}
