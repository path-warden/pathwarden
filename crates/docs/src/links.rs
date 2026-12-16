//! Link and anchor checks over every Markdown file in the file list.
//!
//! Scope and rules:
//!
//! * Every link, image and reference definition in every `*.md` file is checked, with these
//!   exceptions: absolute URLs (`scheme:` and `//host`, including `mailto:`) are skipped (no network);
//!   links inside code, fences and HTML comments are never seen by the scanner.
//! * A relative target resolves against the directory of the file that contains it; a leading `/`
//!   resolves against the repository root. `%XX` escapes and a `?query` are handled. The target must
//!   be a listed file or a directory that contains listed files.
//! * A `#fragment` must equal the GitHub anchor of a heading of the target file. Fragments are only
//!   verified for Markdown targets; a fragment on any other target (`main.rs#L10`) cannot be verified
//!   and is accepted. A bare `#fragment` is resolved against the same file.
//! * Links into a `vendor/` directory are skipped: vendored code is not listed (see `list_files`),
//!   so those targets cannot be verified.
//! * Slug agreement: every heading under `docs/` that is the target of a link must have the same
//!   anchor in GitHub and in mdBook. Only `docs/` is checked, because only `docs/` is built by mdBook.
//!
//! Explicit HTML anchors (`<a id="x"></a>`, `id="x"` on any tag) are accepted as targets, so a fragment
//! may be a heading anchor or an explicit anchor. Only heading anchors take part in slug agreement.

use std::collections::BTreeSet;

use crate::ctx::Ctx;
use crate::files::{exists_in, in_vendor_dir, is_external, parent_dir, percent_decode, resolve};
use crate::report::{CheckKind, EnabledChecks, Finding};

pub(crate) fn run(ctx: &Ctx, enabled: &EnabledChecks, out: &mut Vec<Finding>) {
    let mut targeted: BTreeSet<(String, usize)> = BTreeSet::new();
    let mut found: Vec<Finding> = Vec::new();

    for (path, page) in &ctx.pages {
        let doc = &page.doc;
        let from_links = doc
            .links
            .iter()
            .filter(|l| !l.reference)
            .map(|l| (l.target.as_str(), l.fragment.as_deref(), l.line));
        let from_defs = doc
            .definitions
            .iter()
            .map(|d| (d.target.as_str(), d.fragment.as_deref(), d.line));
        for (target, fragment, line) in from_links.chain(from_defs) {
            if is_external(target) {
                continue;
            }
            let written = target;
            let decoded = percent_decode(written.split('?').next().unwrap_or(written));
            let resolved = if decoded.is_empty() {
                Some(path.clone())
            } else {
                resolve(parent_dir(path), &decoded)
            };
            let Some(resolved) = resolved else {
                found.push(Finding::new(
                    CheckKind::Links,
                    path.clone(),
                    line,
                    format!("link `{written}` leaves the repository"),
                ));
                continue;
            };
            if in_vendor_dir(&resolved) {
                // Vendored third-party code is never listed, so it cannot be verified.
                continue;
            }
            if !exists_in(&ctx.files, &resolved) {
                found.push(Finding::new(
                    CheckKind::Links,
                    path.clone(),
                    line,
                    format!("link target `{written}` not found (resolved to `{resolved}`)"),
                ));
                continue;
            }
            let Some(fragment) = fragment else {
                continue;
            };
            let Some(target_page) = ctx.pages.get(&resolved) else {
                continue;
            };
            let wanted = percent_decode(fragment);
            match target_page.github.iter().position(|a| *a == wanted) {
                Some(index) => {
                    targeted.insert((resolved, index));
                }
                None if target_page.doc.html_anchors.contains(&wanted) => {}
                None => found.push(Finding::new(
                    CheckKind::Links,
                    path.clone(),
                    line,
                    format!("anchor `#{fragment}` not found in `{resolved}`"),
                )),
            }
        }
    }

    out.extend(found.into_iter().filter(|f| enabled.contains(f.check)));

    if enabled.contains(CheckKind::SlugAgreement) {
        for (path, index) in &targeted {
            if !path.starts_with("docs/") {
                continue;
            }
            let Some(page) = ctx.pages.get(path) else {
                continue;
            };
            let (Some(heading), Some(github), Some(mdbook)) = (
                page.doc.headings.get(*index),
                page.github.get(*index),
                page.mdbook.get(*index),
            ) else {
                continue;
            };
            if github != mdbook {
                out.push(Finding::new(
                    CheckKind::SlugAgreement,
                    path.clone(),
                    heading.line,
                    format!(
                        "heading `{}` is anchored `#{github}` on GitHub but `#{mdbook}` in mdBook; rename the heading so both agree",
                        heading.text
                    ),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::run;

    type R = Result<(), String>;

    fn links(files: &[(&str, &str)]) -> Result<Vec<Finding>, String> {
        run(files, &[CheckKind::Links])
    }

    #[test]
    fn valid_links_in_all_forms_pass() -> R {
        let findings = links(&[
            (
                "README.md",
                "[a](docs/a.md) [b](./docs/b.md#second-part) [c](docs/sub/) [d](docs/a.md#top)\n",
            ),
            (
                "docs/a.md",
                "# Top\n[up](../README.md) [self](#top) [sib](b.md)\n",
            ),
            ("docs/b.md", "# B\n## Second part\n"),
            ("docs/sub/x.md", ""),
        ])?;
        assert!(findings.is_empty(), "{findings:?}");
        Ok(())
    }

    #[test]
    fn links_into_vendored_code_are_not_verified() -> R {
        let findings = links(&[(
            "specs/a.md",
            "[v](../vendor/crate/src/lib.rs) [w](../vendor/crate/README.md#anything) [x](../nope.md)\n",
        )])?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("`../nope.md` not found"));
        Ok(())
    }

    #[test]
    fn missing_file_is_named_with_its_line() -> R {
        let findings = links(&[("docs/a.md", "text\n\n[gone](nope.md) and [ok](a.md)\n")])?;
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(
            (f.check, f.file.as_str(), f.line),
            (CheckKind::Links, "docs/a.md", 3)
        );
        assert!(
            f.message
                .contains("`nope.md` not found (resolved to `docs/nope.md`)"),
            "{}",
            f.message
        );
        Ok(())
    }

    #[test]
    fn missing_anchor_is_reported_for_other_files_and_the_same_file() -> R {
        let findings = links(&[
            (
                "docs/a.md",
                "# Real heading\n[x](b.md#nope) [y](#also-nope) [z](#real-heading)\n",
            ),
            ("docs/b.md", "# B\n"),
        ])?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings.iter().any(|f| f
                .message
                .contains("anchor `#nope` not found in `docs/b.md`")),
            "{findings:?}"
        );
        assert!(
            findings.iter().any(|f| f
                .message
                .contains("anchor `#also-nope` not found in `docs/a.md`")),
            "{findings:?}"
        );
        Ok(())
    }

    #[test]
    fn anchors_use_duplicate_suffixes_and_are_case_sensitive() -> R {
        let ok = links(&[("docs/a.md", "# Setup\n# Setup\n[1](#setup) [2](#setup-1)\n")])?;
        assert!(ok.is_empty(), "{ok:?}");
        let bad = links(&[("docs/a.md", "# Setup\n[1](#Setup) [2](#setup-1)\n")])?;
        assert_eq!(bad.len(), 2, "{bad:?}");
        Ok(())
    }

    #[test]
    fn explicit_html_anchors_are_valid_targets() -> R {
        let files = [
            (
                "docs/a.md",
                "<a id=\"d02\"></a>\n### D02\n[x](#d02) [y](b.md#legacy) [z](#d03)\n",
            ),
            ("docs/b.md", "<a name=\"legacy\"></a>\n# B\n"),
        ];
        let findings = links(&files)?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("`#d03`"));
        Ok(())
    }

    #[test]
    fn escapes_the_repository_are_findings() -> R {
        let findings = links(&[("docs/a.md", "[up](../../x.md)\n")])?;
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("leaves the repository"));
        Ok(())
    }

    #[test]
    fn external_links_and_code_are_skipped() -> R {
        let src = "[a](https://x.example/nope.md) [b](mailto:a@b.c) [c](//cdn/x.md) `[d](nope.md)`\n```\n[e](nope.md)\n```\n<!-- [f](nope.md) -->\n";
        assert!(links(&[("docs/a.md", src)])?.is_empty());
        Ok(())
    }

    #[test]
    fn images_and_reference_definitions_are_checked_once() -> R {
        let src = "![alt](missing.png) [t][r] [u][r]\n\n[r]: gone.md\n";
        let findings = links(&[("docs/a.md", src)])?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[1].line, 3);
        assert!(findings[1].message.contains("gone.md"));
        Ok(())
    }

    #[test]
    fn non_markdown_targets_skip_fragment_checks_but_must_exist() -> R {
        let ok = links(&[
            ("docs/a.md", "[src](../bins/x/main.rs#L10)\n"),
            ("bins/x/main.rs", ""),
        ])?;
        assert!(ok.is_empty(), "{ok:?}");
        let bad = links(&[("docs/a.md", "[src](../bins/y/main.rs#L10)\n")])?;
        assert_eq!(bad.len(), 1);
        Ok(())
    }

    #[test]
    fn query_strings_percent_escapes_and_root_relative_targets() -> R {
        let files = [
            (
                "docs/a.md",
                "[q](b.md?plain=1) [s](my%20file.md) [r](/README.md)\n",
            ),
            ("docs/b.md", ""),
            ("docs/my file.md", ""),
            ("README.md", ""),
        ];
        assert!(links(&files)?.is_empty());
        Ok(())
    }

    #[test]
    fn links_in_every_markdown_file_are_checked_not_only_docs() -> R {
        let findings = links(&[
            ("canon/x/design.md", "[a](missing.md)\n"),
            ("src/lib.rs", "[a](missing.md)"),
        ])?;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, "canon/x/design.md");
        Ok(())
    }

    #[test]
    fn unreadable_markdown_is_an_io_finding_not_an_abort() -> R {
        let source = crate::ctx::testutil::MemSource::new(&[("docs/a.md", "[x](b.md)\n")]);
        let files = vec!["docs/a.md".to_string(), "docs/b.md".to_string()];
        let report = crate::check_with(&source, &files, &EnabledChecks::only(&[CheckKind::Links]))
            .map_err(|e| e.to_string())?;
        assert_eq!(report.len(), 1);
        let finding = &report.findings()[0];
        assert_eq!(
            (finding.check, finding.file.as_str(), finding.line),
            (CheckKind::Io, "docs/b.md", 0)
        );
        assert!(finding.message.contains("could not read file"));
        Ok(())
    }

    #[test]
    fn slug_agreement_flags_only_targeted_headings_that_differ() -> R {
        let files = [(
            "docs/a.md",
            "# Über\u{a0}uns\n## Plain heading\n[x](#überuns) [y](#plain-heading)\n",
        )];
        let findings = run(&files, &[CheckKind::SlugAgreement])?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        let f = &findings[0];
        assert_eq!(
            (f.check, f.file.as_str(), f.line),
            (CheckKind::SlugAgreement, "docs/a.md", 1)
        );
        assert!(
            f.message
                .contains("`#überuns` on GitHub but `#über-uns` in mdBook"),
            "{}",
            f.message
        );
        Ok(())
    }

    #[test]
    fn slug_agreement_ignores_untargeted_headings_and_non_docs_files() -> R {
        let untargeted = run(
            &[("docs/a.md", "# Über\u{a0}uns\n")],
            &[CheckKind::SlugAgreement],
        )?;
        assert!(untargeted.is_empty());
        let outside = run(
            &[("README.md", "# Über\u{a0}uns\n[x](#überuns)\n")],
            &[CheckKind::SlugAgreement],
        )?;
        assert!(outside.is_empty());
        Ok(())
    }

    #[test]
    fn slug_agreement_follows_links_from_other_files() -> R {
        let files = [
            ("README.md", "[x](docs/a.md#überuns)\n"),
            ("docs/a.md", "# Über\u{a0}uns\n"),
        ];
        let findings = run(&files, &[CheckKind::SlugAgreement])?;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, "docs/a.md");
        Ok(())
    }

    #[test]
    fn disabled_checks_do_not_report() -> R {
        let files = [("docs/a.md", "# Über\u{a0}uns\n[x](#überuns) [y](gone.md)\n")];
        let only_slug = run(&files, &[CheckKind::SlugAgreement])?;
        assert!(only_slug
            .iter()
            .all(|f| f.check == CheckKind::SlugAgreement));
        let only_links = run(&files, &[CheckKind::Links])?;
        assert_eq!(only_links.len(), 1);
        assert_eq!(only_links[0].check, CheckKind::Links);
        Ok(())
    }
}
