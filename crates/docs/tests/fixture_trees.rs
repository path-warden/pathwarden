//! Runs the checks over the fixture trees in `tests/fixtures/`: one passing tree and one failing
//! tree per check. Fixture trees are walked (`walk_files`) rather than listed with git, so these
//! tests do not depend on how the fixtures are tracked.

use std::path::{Path, PathBuf};

use pw_docs::{check_files, check_repository, walk_files, CheckKind, EnabledChecks, Finding};

type R = Result<(), String>;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn run(name: &str, enabled: &EnabledChecks) -> Result<Vec<Finding>, String> {
    let root = fixture(name);
    let files = walk_files(&root).map_err(|e| e.to_string())?;
    let report = check_files(&root, &files, enabled).map_err(|e| e.to_string())?;
    Ok(report.findings().to_vec())
}

fn only(kind: CheckKind) -> EnabledChecks {
    EnabledChecks::only(&[kind])
}

/// `(file, line)` of each finding, for exact comparison.
/// Every check that works on a docs-only tree. The source-backed checks (generated pages, environment
/// variables, routes) need the auth service sources, which fixture trees do not carry.
fn all_docs_checks() -> EnabledChecks {
    EnabledChecks::all()
        .without(CheckKind::GeneratedPages)
        .without(CheckKind::EnvVars)
        .without(CheckKind::Routes)
}

fn at(findings: &[Finding]) -> Vec<(&str, usize)> {
    findings.iter().map(|f| (f.file.as_str(), f.line)).collect()
}

fn expect_message(findings: &[Finding], index: usize, needle: &str) -> R {
    let finding = findings
        .get(index)
        .ok_or_else(|| format!("no finding at index {index}: {findings:?}"))?;
    if finding.message.contains(needle) {
        Ok(())
    } else {
        Err(format!(
            "finding {index} `{}` does not contain `{needle}`",
            finding.message
        ))
    }
}

#[test]
fn passing_tree_has_no_findings_with_every_check_enabled() -> R {
    let findings = run("pass", &all_docs_checks())?;
    assert!(findings.is_empty(), "{findings:#?}");
    Ok(())
}

#[test]
fn passing_tree_is_clean_through_the_repository_entry_point_too() -> R {
    let report =
        check_repository(&fixture("pass"), &all_docs_checks()).map_err(|e| e.to_string())?;
    assert!(report.is_empty(), "{report}");
    Ok(())
}

#[test]
fn entry_points_agree_on_a_failing_tree() -> R {
    let walked = run("fail-links", &only(CheckKind::Links))?;
    let report = check_repository(&fixture("fail-links"), &only(CheckKind::Links))
        .map_err(|e| e.to_string())?;
    assert_eq!(report.findings(), walked.as_slice());
    assert_eq!(walked.len(), 4);
    Ok(())
}

#[test]
fn repository_root_listing_never_reports_fixture_files() -> R {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let report = check_repository(&root, &all_docs_checks()).map_err(|e| e.to_string())?;
    let leaked: Vec<&Finding> = report
        .findings()
        .iter()
        .filter(|f| f.file.starts_with(pw_docs::FIXTURE_PREFIX))
        .collect();
    assert!(leaked.is_empty(), "{leaked:#?}");
    Ok(())
}

#[test]
fn unreadable_root_is_the_only_error() {
    let missing = fixture("does-not-exist");
    assert!(check_repository(&missing, &EnabledChecks::all()).is_err());
    assert!(check_files(&missing, &[], &EnabledChecks::all()).is_err());
}

#[test]
fn failing_navigation_tree() -> R {
    let findings = run("fail-navigation", &only(CheckKind::Navigation))?;
    assert_eq!(
        at(&findings),
        [
            ("docs/SUMMARY.md", 8),
            ("docs/SUMMARY.md", 9),
            ("docs/SUMMARY.md", 13),
            ("docs/unlisted.md", 0)
        ],
        "{findings:#?}"
    );
    expect_message(
        &findings,
        0,
        "`docs/introduction/index.md` is listed more than once (first at line 7)",
    )?;
    expect_message(
        &findings,
        1,
        "listed path `docs/introduction/ghost.md` does not exist",
    )?;
    expect_message(
        &findings,
        2,
        "part 3 is `Concepts`; expected `Core Concepts`",
    )?;
    expect_message(&findings, 3, "page is not listed in docs/SUMMARY.md")?;
    assert!(findings.iter().all(|f| f.check == CheckKind::Navigation));
    Ok(())
}

#[test]
fn failing_links_tree() -> R {
    let findings = run("fail-links", &only(CheckKind::Links))?;
    assert_eq!(
        at(&findings),
        [
            ("README.md", 3),
            ("README.md", 3),
            ("README.md", 14),
            ("docs/a.md", 5)
        ],
        "{findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.line == 3 && f.message.contains("`docs/missing.md` not found")),
        "{findings:#?}"
    );
    assert!(
        findings.iter().any(|f| f.line == 3
            && f.message
                .contains("anchor `#no-such-heading` not found in `docs/a.md`")),
        "{findings:#?}"
    );
    expect_message(&findings, 2, "`docs/gone.md` not found")?;
    expect_message(&findings, 3, "anchor `#nope` not found in `docs/a.md`")?;
    Ok(())
}

#[test]
fn failing_slug_tree() -> R {
    let findings = run("fail-slug", &only(CheckKind::SlugAgreement))?;
    assert_eq!(at(&findings), [("docs/a.md", 1)], "{findings:#?}");
    expect_message(
        &findings,
        0,
        "`#überuns` on GitHub but `#über-uns` in mdBook",
    )?;
    Ok(())
}

#[test]
fn failing_names_tree() -> R {
    let findings = run("fail-names", &only(CheckKind::Names))?;
    assert_eq!(
        at(&findings),
        [
            ("docs/WP9/index.md", 0),
            ("docs/security/P22-telemetry.md", 0),
            ("docs/wp6-clients.md", 0)
        ],
        "{findings:#?}"
    );
    expect_message(&findings, 0, "`WP9`")?;
    expect_message(&findings, 1, "`P22`")?;
    expect_message(&findings, 2, "`wp6`")?;
    Ok(())
}

#[test]
fn failing_purged_tree() -> R {
    let findings = run("fail-purged", &only(CheckKind::PurgedPaths))?;
    assert_eq!(
        at(&findings),
        [
            ("docs/teleport-competitive-evaluation.md", 0),
            ("launch-plan.md", 0)
        ],
        "{findings:#?}"
    );
    expect_message(
        &findings,
        1,
        "purged from the public repository on 2026-12-16",
    )?;
    Ok(())
}

#[test]
fn failing_accessibility_tree() -> R {
    let findings = run("fail-accessibility", &only(CheckKind::Accessibility))?;
    assert_eq!(
        at(&findings),
        [
            ("docs/a.md", 3),
            ("docs/a.md", 5),
            ("docs/a.md", 5),
            ("docs/a.md", 9)
        ],
        "{findings:#?}"
    );
    expect_message(&findings, 0, "has no alt text")?;
    expect_message(&findings, 3, "heading level jumps from H2 to H4")?;
    Ok(())
}

#[test]
fn failing_markers_tree() -> R {
    let findings = run("fail-markers", &only(CheckKind::Markers))?;
    assert_eq!(
        at(&findings),
        [
            ("docs/flag.md", 1),
            ("docs/none.md", 1),
            ("docs/unknown.md", 1)
        ],
        "{findings:#?}"
    );
    expect_message(&findings, 0, "unknown page marker flag `caps`")?;
    expect_message(&findings, 1, "does not start with")?;
    expect_message(&findings, 2, "unknown page kind `tutorial`")?;
    Ok(())
}

#[test]
fn failing_templates_tree() -> R {
    let findings = run("fail-templates", &only(CheckKind::Templates))?;
    assert_eq!(
        at(&findings),
        [
            ("docs/concept.md", 5),
            ("docs/guide.md", 0),
            ("docs/guide.md", 17),
            ("docs/guide.md", 17),
            ("docs/index.md", 0),
            ("docs/index.md", 0),
            ("docs/index.md", 0),
        ],
        "{findings:#?}"
    );
    expect_message(&findings, 0, "procedure heading `Step 1: install`")?;
    expect_message(&findings, 1, "required section `Prerequisites`")?;
    expect_message(&findings, 2, "`Verify` must come before `Troubleshooting`")?;
    expect_message(&findings, 3, "`### Denied`")?;
    expect_message(&findings, 4, "`concept.md`")?;
    expect_message(&findings, 5, "`sibling.md`")?;
    expect_message(&findings, 6, "`sub/index.md`")?;
    Ok(())
}

#[test]
fn failing_status_tree() -> R {
    let findings = run("fail-status", &only(CheckKind::StatusLabels))?;
    assert_eq!(
        at(&findings),
        [
            ("docs/noevidence.md", 5),
            ("docs/none.md", 0),
            ("docs/twice.md", 7),
            ("docs/unknown.md", 5),
            ("docs/wrongkind.md", 5)
        ],
        "{findings:#?}"
    );
    expect_message(&findings, 0, "status `Preview` requires an evidence link")?;
    expect_message(&findings, 1, "no status line")?;
    expect_message(&findings, 2, "more than one status line (first at line 5)")?;
    expect_message(&findings, 3, "unknown status label `Shipped`")?;
    expect_message(
        &findings,
        4,
        "must be a test, a source file or a docs/reference/evidence/ page",
    )?;
    Ok(())
}

#[test]
fn failing_readme_tree() -> R {
    let findings = run("fail-readme", &only(CheckKind::Readme))?;
    assert_eq!(findings.len(), 9, "{findings:#?}");
    let missing: Vec<&str> = findings
        .iter()
        .filter(|f| f.line == 0)
        .map(|f| f.message.as_str())
        .collect();
    assert_eq!(missing.len(), 5, "{missing:?}");
    for section in [
        "What you can do",
        "Documentation map",
        "Development",
        "Security",
        "License",
    ] {
        assert!(
            missing
                .iter()
                .any(|m| m.contains(&format!("`## {section}`"))),
            "{section}: {missing:?}"
        );
    }
    assert!(
        findings
            .iter()
            .any(|f| f.line == 5 && f.message.contains("points into docs/")),
        "{findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.line == 5 && f.message.contains("give `docs/core-concepts/index.md`")),
        "{findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.line == 9 && f.message.contains("`Step 1: install`")),
        "{findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.line == 11 && f.message.contains("4 command lines")),
        "{findings:#?}"
    );
    Ok(())
}

#[test]
fn each_failing_tree_is_clean_for_the_checks_it_does_not_target() -> R {
    // A check only reports its own findings: enabling one check on another check's tree adds nothing.
    let findings = run("fail-names", &only(CheckKind::Links))?;
    assert!(findings.is_empty(), "{findings:?}");
    let findings = run("fail-purged", &only(CheckKind::Names))?;
    assert!(findings.is_empty(), "{findings:?}");
    Ok(())
}
