//! The purged-path check (REQ-419): documents removed from the public repository on 2026-12-16 must
//! not come back. The list is policy, so it is hand-maintained on purpose. A path counts as present
//! when it is in the file list (tracked, or new and not ignored).

use crate::ctx::Ctx;
use crate::report::{CheckKind, Finding};

/// The nine paths purged on 2026-12-16.
pub const PURGED_PATHS: [&str; 9] = [
    "docs/teleport-competitive-evaluation.md",
    "docs/teleport-upgrade-sso-resilience-analysis.md",
    "business-decisions.md",
    "business-model-pricing-analysis.md",
    "launch-plan.md",
    "competitive-eval-v1.0.0.md",
    "v1.0.0-gameplan.md",
    "TELEPORT-MIGRATION-ASSESSMENT.md",
    "TELEPORT-MIGRATION-PLAN.md",
];

pub(crate) fn run(ctx: &Ctx, out: &mut Vec<Finding>) {
    for path in PURGED_PATHS {
        if ctx.files.contains(path) {
            out.push(Finding::new(
                CheckKind::PurgedPaths,
                path,
                0,
                "this document was purged from the public repository on 2026-12-16 and must not be restored; cite it as a private source without a link",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::run;

    type R = Result<(), String>;

    #[test]
    fn the_list_is_exactly_the_nine_policy_paths() {
        assert_eq!(PURGED_PATHS.len(), 9);
        let mut sorted = PURGED_PATHS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 9);
        assert!(PURGED_PATHS.contains(&"docs/teleport-competitive-evaluation.md"));
        assert!(PURGED_PATHS.contains(&"TELEPORT-MIGRATION-PLAN.md"));
    }

    #[test]
    fn each_purged_path_is_reported_by_name() -> R {
        for path in PURGED_PATHS {
            let findings = run(&[(path, ""), ("README.md", "")], &[CheckKind::PurgedPaths])?;
            assert_eq!(findings.len(), 1, "{path}");
            assert_eq!(findings[0].file, path);
            assert_eq!(findings[0].check, CheckKind::PurgedPaths);
            assert!(findings[0].message.contains("2026-12-16"));
        }
        Ok(())
    }

    #[test]
    fn similar_paths_and_clean_trees_pass() -> R {
        let findings = run(
            &[
                ("docs/launch-plan.md", ""),
                ("sub/launch-plan.md", ""),
                ("docs/business-decisions.md", ""),
                ("launch-plan.md.bak", ""),
                ("README.md", ""),
            ],
            &[CheckKind::PurgedPaths],
        )?;
        assert!(findings.is_empty(), "{findings:?}");
        Ok(())
    }

    #[test]
    fn several_purged_paths_give_several_findings() -> R {
        let findings = run(
            &[("launch-plan.md", ""), ("v1.0.0-gameplan.md", "")],
            &[CheckKind::PurgedPaths],
        )?;
        assert_eq!(findings.len(), 2);
        Ok(())
    }
}
