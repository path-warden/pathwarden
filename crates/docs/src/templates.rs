//! Template rules per page kind (REQ-344, REQ-369, REQ-395 to REQ-398).
//!
//! * `guide`: the H2 sections `How it works`, `Prerequisites`, at least one `Step N` or `Step N/M`
//!   section, then `Verify`, `Troubleshooting` and `Next steps`, in that order. An optional
//!   `Roll back` must follow the steps and precede `Troubleshooting`; the design and the restructure
//!   plan disagree on whether it sits before or after `Verify`, so both are accepted. Titles are matched exactly (sentence
//!   case). Other H2 sections are allowed anywhere and are ignored for ordering.
//! * Verify must contain the H3 subsections `Allowed` and `Denied` (REQ-397).
//!
//!   **How "grants access" is decided.** The checker cannot tell semantically whether a guide grants
//!   access, so the rule is the conservative one: every guide must have both subsections *unless*
//!   its Verify section contains the explicit HTML comment `<!-- verify: no-access-grant -->`, which
//!   is the author's declaration that the guide does not grant access. The marker has to be inside
//!   the Verify section; it is ignored anywhere else.
//! * `concept`: no heading may start with `Step` or `Steps` (REQ-369).
//! * `landing`: must link to every sibling `.md` page in its directory (except `SUMMARY.md`) and to the
//!   `index.md` of every child directory (REQ-344). The one-line descriptions cannot be checked.
//! * `reference`, `evidence`, `status`: no template rules here.

use std::collections::BTreeSet;

use crate::ctx::{Ctx, Page};
use crate::files::{parent_dir, percent_decode, resolve};
use crate::markers::{Marker, PageKind};
use crate::report::{CheckKind, Finding};

/// The comment that declares that a guide's Verify section grants no access.
pub const NO_ACCESS_GRANT: &str = "verify: no-access-grant";

pub(crate) fn check(ctx: &Ctx, path: &str, page: &Page, marker: Marker, out: &mut Vec<Finding>) {
    match marker.kind {
        PageKind::Guide => guide(ctx, path, page, out),
        PageKind::Concept => concept(ctx, path, page, out),
        PageKind::Landing => landing(ctx, path, page, out),
        PageKind::Reference | PageKind::Evidence | PageKind::Status => {}
    }
}

fn concept(ctx: &Ctx, path: &str, page: &Page, out: &mut Vec<Finding>) {
    for heading in &page.doc.headings {
        if ctx.patterns.forbidden_step_heading.is_match(&heading.text) {
            out.push(Finding::new(
                CheckKind::Templates,
                path,
                heading.line,
                format!("concept page has a procedure heading `{}`; concepts explain, guides give steps", heading.text),
            ));
        }
    }
}

/// Template ranks: the position of a section in the guide template.
const HOW: usize = 0;
const PREREQ: usize = 1;
const STEP: usize = 2;
const ROLLBACK: usize = 3;
const VERIFY: usize = 4;
const TROUBLE: usize = 5;
const NEXT: usize = 6;

const TITLES: [(&str, usize); 6] = [
    ("How it works", HOW),
    ("Prerequisites", PREREQ),
    ("Roll back", ROLLBACK),
    ("Verify", VERIFY),
    ("Troubleshooting", TROUBLE),
    ("Next steps", NEXT),
];

fn rank_of(ctx: &Ctx, title: &str) -> Option<usize> {
    if ctx.patterns.step_heading.is_match(title) {
        return Some(STEP);
    }
    TITLES.iter().find(|(t, _)| *t == title).map(|(_, r)| *r)
}

fn guide(ctx: &Ctx, path: &str, page: &Page, out: &mut Vec<Finding>) {
    let kind = CheckKind::Templates;
    let sections: Vec<(usize, &str, usize)> = page
        .doc
        .headings
        .iter()
        .filter(|h| h.level == 2)
        .filter_map(|h| rank_of(ctx, &h.text).map(|r| (r, h.text.as_str(), h.line)))
        .collect();

    // Order and duplicates. `Roll back` floats: it only has to follow the steps and precede
    // `Troubleshooting`, which allows it on either side of `Verify`.
    let mut highest: Option<(usize, &str)> = None;
    let mut seen: BTreeSet<usize> = BTreeSet::new();
    for (rank, title, line) in &sections {
        if *rank == ROLLBACK {
            let top = highest.map_or(0, |(r, _)| r);
            if top > VERIFY {
                out.push(Finding::new(
                    kind,
                    path,
                    *line,
                    "section `Roll back` must come before `Troubleshooting`",
                ));
            } else if top < STEP {
                out.push(Finding::new(
                    kind,
                    path,
                    *line,
                    "section `Roll back` must come after the steps",
                ));
            } else if !seen.insert(ROLLBACK) {
                out.push(Finding::new(
                    kind,
                    path,
                    *line,
                    "duplicate section `Roll back`",
                ));
            }
            continue;
        }
        if let Some((high_rank, high_title)) = highest {
            if *rank < high_rank {
                out.push(Finding::new(
                    kind,
                    path,
                    *line,
                    format!("section `{title}` must come before `{high_title}`"),
                ));
                continue;
            }
        }
        if *rank != STEP && !seen.insert(*rank) {
            out.push(Finding::new(
                kind,
                path,
                *line,
                format!("duplicate section `{title}`"),
            ));
        }
        highest = Some((*rank, title));
    }

    // Missing sections.
    let present: BTreeSet<usize> = sections.iter().map(|(r, _, _)| *r).collect();
    for (title, rank) in [
        ("How it works", HOW),
        ("Prerequisites", PREREQ),
        ("Step 1/N", STEP),
        ("Verify", VERIFY),
        ("Troubleshooting", TROUBLE),
        ("Next steps", NEXT),
    ] {
        if !present.contains(&rank) {
            let message = if rank == STEP {
                "guide is missing its steps: add at least one `## Step 1/N ...` section".to_string()
            } else {
                format!("guide is missing the required section `{title}`")
            };
            out.push(Finding::new(kind, path, 0, message));
        }
    }

    verify_subsections(path, page, out);
}

fn verify_subsections(path: &str, page: &Page, out: &mut Vec<Finding>) {
    let kind = CheckKind::Templates;
    let h2: Vec<_> = page.doc.headings.iter().filter(|h| h.level == 2).collect();
    let Some(position) = h2.iter().position(|h| h.text == "Verify") else {
        return;
    };
    let Some(verify) = h2.get(position) else {
        return;
    };
    let end = h2.get(position + 1).map_or(usize::MAX, |next| next.line);
    let in_range = |line: usize| line > verify.line && line < end;
    if page
        .doc
        .comments
        .iter()
        .any(|c| in_range(c.line) && c.text == NO_ACCESS_GRANT)
    {
        return;
    }
    for wanted in ["Allowed", "Denied"] {
        let found = page
            .doc
            .headings
            .iter()
            .any(|h| h.level == 3 && h.text == wanted && in_range(h.line));
        if !found {
            out.push(Finding::new(
                kind,
                path,
                verify.line,
                format!("the Verify section needs a `### {wanted}` subsection (or `<!-- {NO_ACCESS_GRANT} -->` if the guide grants no access)"),
            ));
        }
    }
}

fn landing(ctx: &Ctx, path: &str, page: &Page, out: &mut Vec<Finding>) {
    let dir = parent_dir(path);
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    let mut required: BTreeSet<String> = BTreeSet::new();
    for file in &ctx.files {
        let Some(rest) = file.strip_prefix(prefix.as_str()) else {
            continue;
        };
        if file == path || !file.ends_with(".md") {
            continue;
        }
        let segments: Vec<&str> = rest.split('/').collect();
        match segments.as_slice() {
            [name] if *name != "SUMMARY.md" => {
                required.insert(file.clone());
            }
            [_, "index.md"] => {
                required.insert(file.clone());
            }
            _ => {}
        }
    }
    let from_links = page
        .doc
        .links
        .iter()
        .filter(|l| !l.is_image)
        .map(|l| l.target.as_str());
    let from_defs = page.doc.definitions.iter().map(|d| d.target.as_str());
    let linked: BTreeSet<String> = from_links
        .chain(from_defs)
        .filter(|t| !t.is_empty())
        .filter_map(|t| resolve(dir, &percent_decode(t.split('?').next().unwrap_or(t))))
        .collect();
    for file in required.difference(&linked) {
        let shown = file.strip_prefix(prefix.as_str()).unwrap_or(file);
        out.push(Finding::new(
            CheckKind::Templates,
            path,
            0,
            format!("landing page does not link to `{shown}`"),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::run;

    type R = Result<(), String>;

    const GUIDE: &str = "<!-- doc: guide -->\n# Task\n## How it works\n## Prerequisites\n## Step 1/2: First\n## Step 2/2: Second\n## Verify\n### Allowed\n### Denied\n## Troubleshooting\n## Next steps\n";

    fn templates(files: &[(&str, &str)]) -> Result<Vec<Finding>, String> {
        run(files, &[CheckKind::Templates])
    }

    fn messages(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.message.as_str()).collect()
    }

    #[test]
    fn complete_guide_passes_with_and_without_roll_back() -> R {
        assert!(templates(&[("docs/g.md", GUIDE)])?.is_empty());
        let after_verify = GUIDE.replace("## Troubleshooting", "## Roll back\n## Troubleshooting");
        assert!(templates(&[("docs/g.md", &after_verify)])?.is_empty());
        let before_verify = GUIDE.replace("## Verify", "## Roll back\n## Verify");
        assert!(templates(&[("docs/g.md", &before_verify)])?.is_empty());
        Ok(())
    }

    #[test]
    fn step_headings_accept_both_numbering_styles_and_reject_others() -> R {
        for step in [
            "## Step 1",
            "## Step 3/7",
            "## Step 12: Deploy",
            "## Step 1/N",
        ] {
            let guide = GUIDE.replace("## Step 1/2: First\n## Step 2/2: Second", step);
            assert!(templates(&[("docs/g.md", &guide)])?.is_empty(), "{step}");
        }
        for step in ["## Steps", "## Step one", "## Step", "## Stepping 1"] {
            let guide = GUIDE.replace("## Step 1/2: First\n## Step 2/2: Second", step);
            let findings = templates(&[("docs/g.md", &guide)])?;
            assert_eq!(findings.len(), 1, "{step}: {findings:?}");
            assert!(findings[0].message.contains("missing its steps"));
        }
        Ok(())
    }

    #[test]
    fn each_missing_required_section_is_named() -> R {
        for (remove, name) in [
            ("## How it works\n", "How it works"),
            ("## Prerequisites\n", "Prerequisites"),
            ("## Troubleshooting\n", "Troubleshooting"),
            ("## Next steps\n", "Next steps"),
        ] {
            let guide = GUIDE.replace(remove, "");
            let findings = templates(&[("docs/g.md", &guide)])?;
            assert_eq!(findings.len(), 1, "{name}: {findings:?}");
            assert_eq!(findings[0].file, "docs/g.md");
            assert!(
                findings[0]
                    .message
                    .contains(&format!("required section `{name}`")),
                "{}",
                findings[0].message
            );
        }
        let no_verify = GUIDE.replace("## Verify\n### Allowed\n### Denied\n", "");
        let findings = templates(&[("docs/g.md", &no_verify)])?;
        assert_eq!(
            messages(&findings),
            ["guide is missing the required section `Verify`"]
        );
        Ok(())
    }

    #[test]
    fn out_of_order_sections_are_reported_at_the_offender() -> R {
        let swapped = GUIDE.replace(
            "## Troubleshooting\n## Next steps\n",
            "## Next steps\n## Troubleshooting\n",
        );
        let findings = templates(&[("docs/g.md", &swapped)])?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0]
            .message
            .contains("`Troubleshooting` must come before `Next steps`"));
        assert_eq!(findings[0].line, 11);
        Ok(())
    }

    #[test]
    fn roll_back_after_troubleshooting_is_rejected() -> R {
        let late = GUIDE.replace("## Next steps\n", "## Roll back\n## Next steps\n");
        let findings = templates(&[("docs/g.md", &late)])?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0]
            .message
            .contains("`Roll back` must come before `Troubleshooting`"));
        Ok(())
    }

    #[test]
    fn roll_back_before_the_steps_or_twice_is_rejected() -> R {
        let early = GUIDE.replace("## Step 1/2: First", "## Roll back\n## Step 1/2: First");
        let findings = templates(&[("docs/g.md", &early)])?;
        assert_eq!(
            messages(&findings),
            ["section `Roll back` must come after the steps"]
        );
        let twice = GUIDE.replace(
            "## Troubleshooting",
            "## Roll back\n## Roll back\n## Troubleshooting",
        );
        let findings = templates(&[("docs/g.md", &twice)])?;
        assert_eq!(messages(&findings), ["duplicate section `Roll back`"]);
        let after_next = GUIDE.replace("## Next steps\n", "## Next steps\n## Roll back\n");
        let findings = templates(&[("docs/g.md", &after_next)])?;
        assert_eq!(
            messages(&findings),
            ["section `Roll back` must come before `Troubleshooting`"]
        );
        Ok(())
    }

    #[test]
    fn steps_after_verify_are_rejected() -> R {
        let late = GUIDE.replace(
            "## Troubleshooting\n",
            "## Step 3/3: Late\n## Troubleshooting\n",
        );
        let findings = templates(&[("docs/g.md", &late)])?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0]
            .message
            .contains("`Step 3/3: Late` must come before `Verify`"));
        Ok(())
    }

    #[test]
    fn duplicate_sections_are_reported() -> R {
        let dup = GUIDE.replace("## Next steps\n", "## Next steps\n## Next steps\n");
        let findings = templates(&[("docs/g.md", &dup)])?;
        assert_eq!(messages(&findings), ["duplicate section `Next steps`"]);
        Ok(())
    }

    #[test]
    fn extra_h2_sections_and_other_levels_are_ignored() -> R {
        let extra = GUIDE.replace(
            "## Prerequisites\n",
            "## Prerequisites\n## Background\n### Verify\n",
        );
        assert!(templates(&[("docs/g.md", &extra)])?.is_empty());
        Ok(())
    }

    #[test]
    fn titles_are_matched_exactly() -> R {
        let wrong_case = GUIDE.replace("## Next steps", "## Next Steps");
        let findings = templates(&[("docs/g.md", &wrong_case)])?;
        assert_eq!(
            messages(&findings),
            ["guide is missing the required section `Next steps`"]
        );
        Ok(())
    }

    #[test]
    fn verify_needs_allowed_and_denied_unless_declared_otherwise() -> R {
        let no_denied = GUIDE.replace("### Denied\n", "");
        let findings = templates(&[("docs/g.md", &no_denied)])?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("`### Denied` subsection"));
        assert_eq!(findings[0].line, 7);
        let neither = GUIDE.replace("### Allowed\n### Denied\n", "");
        assert_eq!(templates(&[("docs/g.md", &neither)])?.len(), 2);
        let declared = GUIDE.replace(
            "### Allowed\n### Denied\n",
            "<!-- verify: no-access-grant -->\n",
        );
        assert!(templates(&[("docs/g.md", &declared)])?.is_empty());
        Ok(())
    }

    #[test]
    fn allowed_denied_must_be_inside_verify_and_the_declaration_too() -> R {
        let elsewhere = GUIDE.replace(
            "## Verify\n### Allowed\n### Denied\n",
            "### Allowed\n### Denied\n## Verify\n",
        );
        assert_eq!(templates(&[("docs/g.md", &elsewhere)])?.len(), 2);
        let wrong_place = GUIDE.replace("### Allowed\n### Denied\n", "").replace(
            "## How it works\n",
            "## How it works\n<!-- verify: no-access-grant -->\n",
        );
        assert_eq!(templates(&[("docs/g.md", &wrong_place)])?.len(), 2);
        let h4 = GUIDE.replace("### Allowed", "#### Allowed");
        assert_eq!(templates(&[("docs/g.md", &h4)])?.len(), 1);
        Ok(())
    }

    #[test]
    fn concept_pages_reject_step_headings() -> R {
        let ok = "<!-- doc: concept -->\n# Identities\n## Overview\n### Stepwise trust\n";
        assert!(templates(&[("docs/c.md", ok)])?.is_empty());
        let bad =
            "<!-- doc: concept -->\n# Joining\n## Step 1: do it\n### Steps\n#### Step-by-step\n";
        let findings = templates(&[("docs/c.md", bad)])?;
        let lines: Vec<usize> = findings.iter().map(|f| f.line).collect();
        assert_eq!(lines, [3, 4, 5]);
        assert!(findings[0]
            .message
            .contains("procedure heading `Step 1: do it`"));
        Ok(())
    }

    #[test]
    fn landing_page_must_link_to_siblings_and_child_indexes() -> R {
        let files = [
            (
                "docs/sec/index.md",
                "<!-- doc: landing -->\n# Sec\n- [A](a.md)\n- [Child](child/index.md)\n",
            ),
            ("docs/sec/a.md", ""),
            ("docs/sec/b.md", ""),
            ("docs/sec/child/index.md", ""),
            ("docs/sec/child/deep.md", ""),
            ("docs/sec/other/index.md", ""),
            ("docs/sec/other/readme.txt", ""),
            ("docs/sec/img.png", ""),
        ];
        let findings = templates(&files)?;
        let msgs = messages(&findings);
        assert_eq!(
            msgs,
            [
                "landing page does not link to `b.md`",
                "landing page does not link to `other/index.md`"
            ]
        );
        assert!(findings
            .iter()
            .all(|f| f.file == "docs/sec/index.md" && f.line == 0));
        Ok(())
    }

    #[test]
    fn landing_links_may_use_dot_segments_fragments_and_reference_style() -> R {
        let files = [
            (
                "docs/sec/index.md",
                "<!-- doc: landing -->\n# S\n[A](./a.md#x) [B][b] [C](../sec/c.md)\n\n[b]: b.md\n",
            ),
            ("docs/sec/a.md", ""),
            ("docs/sec/b.md", ""),
            ("docs/sec/c.md", ""),
        ];
        assert!(templates(&files)?.is_empty());
        Ok(())
    }

    #[test]
    fn docs_home_landing_ignores_summary_and_needs_every_section_index() -> R {
        let files = [
            (
                "docs/index.md",
                "<!-- doc: landing -->\n# Home\n[One](one/index.md)\n",
            ),
            ("docs/SUMMARY.md", ""),
            ("docs/one/index.md", ""),
            ("docs/two/index.md", ""),
        ];
        let findings = templates(&files)?;
        assert_eq!(
            messages(&findings),
            ["landing page does not link to `two/index.md`"]
        );
        Ok(())
    }

    #[test]
    fn other_kinds_have_no_template_rules() -> R {
        for kind in ["reference", "evidence", "status"] {
            let page = format!("<!-- doc: {kind} -->\n# Anything\n## Step 1\n");
            assert!(templates(&[("docs/x.md", &page)])?.is_empty(), "{kind}");
        }
        Ok(())
    }
}
