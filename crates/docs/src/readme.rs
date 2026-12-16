//! The README check (REQ-358 to REQ-360) for the root `README.md`.
//!
//! * The H2 sections in [`README_REQUIRED_SECTIONS`] must be present. They follow the landing-page
//!   structure of `docs-restructure-plan.md` section 4 (product summary, product-area table,
//!   Get Started, Install, documentation map, Development, Security, License). The plan's
//!   "Contributing" part is optional because REQ-358 does not require it.
//! * A link into `docs/` must not be relative. It must be the published site URL
//!   ([`SITE_URL`]` + path`), and the equivalent repository path (`docs/<path>.md`) must appear in the
//!   same table row or the same paragraph (a list item is its own paragraph). Images are exempt so
//!   that the banner renders on github.com.
//! * No heading may start with `Step` or `Steps`: procedures belong in the docs.
//! * No fenced shell block (`sh`, `bash`, `shell`, `console`, `zsh`) may have more than three
//!   command lines. Blank lines and `#` comments do not count, and a backslash-continued command is
//!   one line. Fences with another or no info string (diagrams, YAML) are not counted.

use crate::ctx::{Ctx, Page};
use crate::files::{percent_decode, resolve};
use crate::report::{CheckKind, Finding};

/// The base URL of the published documentation site.
pub const SITE_URL: &str = "https://path-warden.github.io/pathwarden/";

/// H2 sections the README must contain.
pub const README_REQUIRED_SECTIONS: [&str; 8] = [
    "What is Pathwarden",
    "What you can do",
    "Get started",
    "Install",
    "Documentation map",
    "Development",
    "Security",
    "License",
];

const MAX_COMMANDS: usize = 3;
const SHELL_LANGUAGES: [&str; 5] = ["sh", "bash", "shell", "console", "zsh"];
const README: &str = "README.md";

pub(crate) fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    let kind = CheckKind::Readme;
    if !ctx.files.contains(README) {
        out.push(Finding::new(kind, README, 0, "README.md does not exist"));
        return;
    }
    let Some(page) = ctx.pages.get(README) else {
        return;
    };

    for required in README_REQUIRED_SECTIONS {
        if !page
            .doc
            .headings
            .iter()
            .any(|h| h.level == 2 && h.text == required)
        {
            out.push(Finding::new(
                kind,
                README,
                0,
                format!("missing required section `## {required}`"),
            ));
        }
    }
    for heading in &page.doc.headings {
        if ctx.patterns.forbidden_step_heading.is_match(&heading.text) {
            out.push(Finding::new(
                kind,
                README,
                heading.line,
                format!(
                    "heading `{}` is a procedure step; the README routes to the docs instead",
                    heading.text
                ),
            ));
        }
    }
    for fence in &page.doc.fences {
        let language = fence
            .info
            .split(|c: char| c.is_whitespace() || c == ',' || c == '{')
            .next()
            .unwrap_or("")
            .to_lowercase();
        if SHELL_LANGUAGES.contains(&language.as_str()) {
            let commands = count_commands(&fence.body);
            if commands > MAX_COMMANDS {
                out.push(Finding::new(kind, README, fence.line, format!("code block has {commands} command lines; the README allows at most {MAX_COMMANDS}")));
            }
        }
    }
    docs_links(ctx, page, out);
}

fn count_commands(body: &str) -> usize {
    let mut count = 0usize;
    let mut continued = false;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !continued {
            count += 1;
        }
        continued = trimmed.ends_with('\\');
    }
    count
}

fn docs_links(ctx: &Ctx, page: &Page, out: &mut Vec<Finding>) {
    let kind = CheckKind::Readme;
    let lines: Vec<&str> = page.text.lines().collect();
    let from_links = page
        .doc
        .links
        .iter()
        .filter(|l| !l.reference && !l.is_image)
        .map(|l| (l.target.as_str(), l.fragment.as_deref(), l.line));
    let from_defs = page
        .doc
        .definitions
        .iter()
        .map(|d| (d.target.as_str(), d.fragment.as_deref(), d.line));
    for (target, fragment, line) in from_links.chain(from_defs) {
        let full = match fragment {
            Some(f) => format!("{target}#{f}"),
            None => target.to_string(),
        };
        if let Some(rest) = full.strip_prefix(SITE_URL) {
            let expected = repository_path(rest);
            let paragraph = paragraph_at(&lines, line);
            let present = ctx
                .patterns
                .docs_path
                .find_iter(&paragraph)
                .any(|m| m.as_str().trim_end_matches('.') == expected);
            if !present {
                out.push(Finding::new(
                    kind,
                    README,
                    line,
                    format!("site link `{full}` has no repository path alongside; give `{expected}` in the same table row or paragraph"),
                ));
            }
            continue;
        }
        if target.is_empty() || crate::files::is_external(target) {
            continue;
        }
        let decoded = percent_decode(target.split('?').next().unwrap_or(target));
        if let Some(resolved) = resolve("", &decoded) {
            if resolved == "docs" || resolved.starts_with("docs/") {
                out.push(Finding::new(
                    kind,
                    README,
                    line,
                    format!("link `{full}` points into docs/; use the site URL `{SITE_URL}...` and give the repository path alongside"),
                ));
            }
        }
    }
}

/// Maps the part of a site URL after [`SITE_URL`] to the repository path of its source page.
fn repository_path(rest: &str) -> String {
    let path = rest.split(['#', '?']).next().unwrap_or("");
    if path.is_empty() {
        "docs/index.md".to_string()
    } else if path.ends_with('/') {
        format!("docs/{path}index.md")
    } else if let Some(stem) = path.strip_suffix(".html") {
        format!("docs/{stem}.md")
    } else if path.ends_with(".md") {
        format!("docs/{path}")
    } else {
        format!("docs/{path}.md")
    }
}

fn is_blank(line: &str) -> bool {
    line.trim().is_empty()
}

fn is_boundary(line: &str) -> bool {
    let t = line.trim_start();
    if t.starts_with('#') || t.starts_with("- ") || t.starts_with("* ") || t.starts_with("+ ") {
        return true;
    }
    let digits = t.chars().take_while(char::is_ascii_digit).count();
    digits > 0 && (t[digits..].starts_with(". ") || t[digits..].starts_with(") "))
}

/// The text of the table row or paragraph that contains the 1-based `line`.
fn paragraph_at(lines: &[&str], line: usize) -> String {
    let Some(index) = line.checked_sub(1).filter(|i| *i < lines.len()) else {
        return String::new();
    };
    if lines
        .get(index)
        .is_some_and(|l| l.trim_start().starts_with('|'))
    {
        return lines.get(index).map(|l| l.to_string()).unwrap_or_default();
    }
    let mut start = index;
    while start > 0
        && !is_boundary(lines.get(start).copied().unwrap_or(""))
        && !is_blank(lines.get(start - 1).copied().unwrap_or(""))
    {
        start -= 1;
    }
    let mut end = index;
    while end + 1 < lines.len()
        && !is_blank(lines.get(end + 1).copied().unwrap_or(""))
        && !is_boundary(lines.get(end + 1).copied().unwrap_or(""))
    {
        end += 1;
    }
    lines
        .get(start..=end)
        .map(|block| block.join("\n"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::run;

    type R = Result<(), String>;

    fn sections() -> String {
        README_REQUIRED_SECTIONS
            .iter()
            .map(|s| format!("## {s}\n\ntext\n\n"))
            .collect()
    }

    fn readme(extra: &str) -> String {
        format!("# Pathwarden\n\n{}{extra}", sections())
    }

    fn check(readme: &str) -> Result<Vec<Finding>, String> {
        run(&[("README.md", readme)], &[CheckKind::Readme])
    }

    #[test]
    fn minimal_readme_with_all_sections_passes() -> R {
        let findings = check(&readme(""))?;
        assert!(findings.is_empty(), "{findings:?}");
        Ok(())
    }

    #[test]
    fn required_sections_are_the_eight_from_the_plan() {
        assert_eq!(README_REQUIRED_SECTIONS.len(), 8);
        assert_eq!(README_REQUIRED_SECTIONS[2], "Get started");
        assert_eq!(README_REQUIRED_SECTIONS[4], "Documentation map");
    }

    #[test]
    fn each_missing_section_is_named() -> R {
        for section in README_REQUIRED_SECTIONS {
            let without =
                readme("").replace(&format!("## {section}\n"), &format!("### {section}\n"));
            let findings = check(&without)?;
            let mine: Vec<_> = findings
                .iter()
                .filter(|f| f.message.contains(&format!("`## {section}`")))
                .collect();
            assert_eq!(mine.len(), 1, "{section}: {findings:?}");
            assert_eq!(mine[0].line, 0);
        }
        Ok(())
    }

    #[test]
    fn missing_readme_is_a_finding() -> R {
        let findings = run(&[("docs/a.md", "")], &[CheckKind::Readme])?;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, "README.md");
        Ok(())
    }

    #[test]
    fn step_headings_are_rejected_at_any_level() -> R {
        let findings = check(&readme(
            "### Step 1: install\n#### Steps\n### Stepping stones\n",
        ))?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings[0].message.contains("`Step 1: install`"));
        assert!(findings[0].line > 0);
        Ok(())
    }

    #[test]
    fn shell_blocks_may_have_at_most_three_commands() -> R {
        let ok = readme("```sh\n# comment\ncurl -O x\n\ntar xf x \\\n  -C /opt\nls\n```\n");
        assert!(check(&ok)?.is_empty());
        let too_many = readme("```bash\na\nb\nc\nd\n```\n");
        let findings = check(&too_many)?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("4 command lines"));
        let console = readme("```console\n$ a\n$ b\n$ c\n$ d\n```\n");
        assert_eq!(check(&console)?.len(), 1);
        Ok(())
    }

    #[test]
    fn non_shell_blocks_are_not_counted() -> R {
        let diagram = readme("```\na\nb\nc\nd\ne\n```\n```yaml\na: 1\nb: 2\nc: 3\nd: 4\n```\n```mermaid\na\nb\nc\nd\n```\n");
        assert!(check(&diagram)?.is_empty());
        Ok(())
    }

    #[test]
    fn exactly_three_commands_with_info_suffix_is_fine() -> R {
        let ok = readme("```sh,no-check\na\nb\nc\n```\n");
        assert!(check(&ok)?.is_empty());
        let over = readme("```sh,no-check\na\nb\nc\nd\n```\n");
        assert_eq!(check(&over)?.len(), 1);
        Ok(())
    }

    #[test]
    fn relative_links_into_docs_are_rejected() -> R {
        let findings = check(&readme(
            "See [guide](docs/get-started/index.md) and [x](./docs/a.md#b) and [d](docs/).\n",
        ))?;
        assert_eq!(findings.len(), 3, "{findings:?}");
        assert!(findings[0].message.contains("points into docs/"));
        Ok(())
    }

    #[test]
    fn other_links_and_images_are_not_restricted() -> R {
        let extra = "![banner](docs/assets/banner.png) [arch](ARCHITECTURE.md) [x](https://example.com/docs/a.md) [t](#top) [s](deploy/helm/README.md)\n";
        let findings = check(&readme(extra))?;
        assert!(findings.is_empty(), "{findings:?}");
        Ok(())
    }

    #[test]
    fn site_links_need_the_repository_path_in_the_same_table_row() -> R {
        let good = "| Area | Link |\n|---|---|\n| ZTA | [Zero Trust Access](https://path-warden.github.io/pathwarden/zero-trust-access/) `docs/zero-trust-access/index.md` |\n";
        assert!(check(&readme(good))?.is_empty());
        let bad = "| Area | Link |\n|---|---|\n| ZTA | [Zero Trust Access](https://path-warden.github.io/pathwarden/zero-trust-access/) |\n| WI | `docs/zero-trust-access/index.md` |\n";
        let findings = check(&readme(bad))?;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0]
                .message
                .contains("give `docs/zero-trust-access/index.md`"),
            "{}",
            findings[0].message
        );
        Ok(())
    }

    #[test]
    fn site_links_need_the_repository_path_in_the_same_paragraph_or_list_item() -> R {
        let good = "Start at [Get started](https://path-warden.github.io/pathwarden/get-started/index.html)\n(`docs/get-started/index.md`).\n\n- [Concepts](https://path-warden.github.io/pathwarden/core-concepts/) (`docs/core-concepts/index.md`)\n- [Install](https://path-warden.github.io/pathwarden/installation/) (`docs/installation/index.md`)\n";
        let findings = check(&readme(good))?;
        assert!(findings.is_empty(), "{findings:?}");
        // The next list item's path does not count for this item.
        let bad = "- [Concepts](https://path-warden.github.io/pathwarden/core-concepts/)\n- [Install](https://path-warden.github.io/pathwarden/installation/) (`docs/core-concepts/index.md`)\n";
        let findings = check(&readme(bad))?;
        assert_eq!(findings.len(), 2, "{findings:?}");
        // A different paragraph does not count either.
        let separate = "[Home](https://path-warden.github.io/pathwarden/)\n\n`docs/index.md`\n";
        assert_eq!(check(&readme(separate))?.len(), 1);
        Ok(())
    }

    #[test]
    fn the_alongside_path_must_be_the_equivalent_one() -> R {
        let wrong = "[A](https://path-warden.github.io/pathwarden/a/b.html) `docs/a/c.md`\n";
        assert_eq!(check(&readme(wrong))?.len(), 1);
        let right = "[A](https://path-warden.github.io/pathwarden/a/b.html#frag) `docs/a/b.md`.\n";
        assert!(check(&readme(right))?.is_empty());
        let prefix_only =
            "[A](https://path-warden.github.io/pathwarden/a/b.html) `docs/a/b.md.bak`\n";
        assert_eq!(check(&readme(prefix_only))?.len(), 1);
        Ok(())
    }

    #[test]
    fn site_url_to_repository_path_mapping() {
        assert_eq!(repository_path(""), "docs/index.md");
        assert_eq!(repository_path("#x"), "docs/index.md");
        assert_eq!(repository_path("a/"), "docs/a/index.md");
        assert_eq!(repository_path("a/b.html"), "docs/a/b.md");
        assert_eq!(repository_path("a/b.html#c"), "docs/a/b.md");
        assert_eq!(repository_path("a/b.md"), "docs/a/b.md");
        assert_eq!(repository_path("a/b"), "docs/a/b.md");
        assert_eq!(repository_path("index.html?x=1"), "docs/index.md");
    }

    #[test]
    fn paragraph_boundaries() {
        let lines = [
            "intro",
            "[a](x) one",
            "two",
            "",
            "other",
            "- item [b](y)",
            "  continued `docs/y.md`",
            "- next",
            "## Heading",
            "after",
        ];
        assert_eq!(paragraph_at(&lines, 2), "intro\n[a](x) one\ntwo");
        assert_eq!(
            paragraph_at(&lines, 6),
            "- item [b](y)\n  continued `docs/y.md`"
        );
        assert_eq!(
            paragraph_at(&lines, 7),
            "- item [b](y)\n  continued `docs/y.md`"
        );
        assert_eq!(paragraph_at(&lines, 8), "- next");
        assert_eq!(paragraph_at(&lines, 10), "## Heading\nafter");
        assert_eq!(paragraph_at(&lines, 0), "");
        assert_eq!(paragraph_at(&lines, 99), "");
    }

    #[test]
    fn command_counting() {
        assert_eq!(count_commands(""), 0);
        assert_eq!(count_commands("# c\n\n  \n"), 0);
        assert_eq!(count_commands("a\nb"), 2);
        assert_eq!(count_commands("a \\\n  b \\\n  c\nd"), 2);
    }
}
