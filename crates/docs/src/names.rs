//! The names check: no internal work-package identifiers in paths under `docs/` (REQ-349).
//!
//! Every path segment below `docs/` (directories and file names) is tested against
//! `(?i)\bwp[0-9]+\b` and `\bP[0-9]{2}\b`. Because `\b` treats `_` as a word character, `wp6_x.md`
//! is not matched; the spec's patterns are applied as written.

use crate::ctx::Ctx;
use crate::report::{CheckKind, Finding};

pub(crate) fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    for file in ctx.files.iter().filter(|f| f.starts_with("docs/")) {
        for segment in file.split('/').skip(1) {
            for (regex, what) in [
                (&ctx.patterns.work_package, "work-package"),
                (&ctx.patterns.phase_number, "phase"),
            ] {
                if let Some(found) = regex.find(segment) {
                    out.push(Finding::new(
                        CheckKind::Names,
                        file.clone(),
                        0,
                        format!(
                            "path segment `{segment}` contains the internal {what} identifier `{}`",
                            found.as_str()
                        ),
                    ));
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

    fn names(paths: &[&str]) -> Result<Vec<Finding>, String> {
        let files: Vec<(&str, &str)> = paths.iter().map(|p| (*p, "")).collect();
        run(&files, &[CheckKind::Names])
    }

    #[test]
    fn clean_paths_pass() -> R {
        let findings = names(&[
            "docs/get-started/index.md",
            "docs/reference/cli/pathwardctl.md",
            "docs/p/pw.md",
            "docs/up2date.md",
        ])?;
        assert!(findings.is_empty(), "{findings:?}");
        Ok(())
    }

    #[test]
    fn work_package_names_are_found_case_insensitively_in_files_and_directories() -> R {
        let findings = names(&[
            "docs/wp6-clients.md",
            "docs/WP8-platform.md",
            "docs/wp9/index.md",
            "docs/a/Wp10.md",
        ])?;
        let files: Vec<&str> = findings.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(
            files,
            [
                "docs/WP8-platform.md",
                "docs/a/Wp10.md",
                "docs/wp6-clients.md",
                "docs/wp9/index.md"
            ]
        );
        assert!(
            findings[0].message.contains("`WP8`"),
            "{}",
            findings[0].message
        );
        assert!(findings[0].message.contains("work-package"));
        assert_eq!(findings[0].line, 0);
        Ok(())
    }

    #[test]
    fn phase_numbers_are_case_sensitive_and_two_digits() -> R {
        let hit = names(&["docs/P22-telemetry.md", "docs/security/okta-P22.md"])?;
        assert_eq!(hit.len(), 2, "{hit:?}");
        assert!(hit[0].message.contains("phase identifier `P22`"));
        let miss = names(&[
            "docs/p22-telemetry.md",
            "docs/P2-x.md",
            "docs/P222.md",
            "docs/XP22.md",
        ])?;
        assert!(miss.is_empty(), "{miss:?}");
        Ok(())
    }

    #[test]
    fn only_paths_under_docs_are_checked() -> R {
        let findings = names(&[
            "wp6-clients.md",
            "crates/wp6/lib.rs",
            "documentation/wp6.md",
            "README.md",
        ])?;
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn word_boundaries_are_respected() -> R {
        let findings = names(&["docs/wp6_clients.md", "docs/swp6.md", "docs/wpx.md"])?;
        assert!(findings.is_empty(), "{findings:?}");
        let hit = names(&["docs/wp6.md"])?;
        assert_eq!(hit.len(), 1);
        Ok(())
    }
}
