//! Runs the structural documentation checks over the real repository tree.

use std::path::PathBuf;

use pw_docs::{check_repository, CheckKind, EnabledChecks};

/// The repository root, two levels above this crate.
fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn docs_repository_is_consistent() -> Result<(), String> {
    let enabled = EnabledChecks::only(&[
        CheckKind::Navigation,
        CheckKind::Links,
        CheckKind::SlugAgreement,
        CheckKind::Names,
        CheckKind::PurgedPaths,
        CheckKind::Accessibility,
        CheckKind::Readme,
        CheckKind::Markers,
        CheckKind::Templates,
        CheckKind::StatusLabels,
        CheckKind::GeneratedPages,
        CheckKind::EnvVars,
        CheckKind::Routes,
    ]);
    let report = check_repository(&repository_root(), &enabled).map_err(|e| e.to_string())?;
    assert!(
        report.is_empty(),
        "documentation findings ({}):\n{report}",
        report.len()
    );
    Ok(())
}
