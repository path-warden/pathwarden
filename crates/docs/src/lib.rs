//! Documentation checks for the Pathwarden repository.
//!
//! Entry points:
//!
//! * [`check_repository`] lists the repository's files (git, with a walk fallback) and runs the
//!   enabled checks over them.
//! * [`check_files`] does the same over an explicit file list; tests use it with [`walk_files`] so
//!   fixture trees do not depend on git.
//! * [`check_with`] additionally takes a [`FileSource`], the seam that lets unit tests run in memory.
//!
//! Every check collects all of its findings. A file that cannot be read becomes a
//! [`CheckKind::Io`] finding; only an unreadable repository root is an [`Error`].

mod accessibility;
pub mod cli;
mod commands;
mod ctx;
mod drift;
mod files;
mod generated;
mod links;
mod markers;
mod names;
mod navigation;
pub mod preprocess;
mod purged;
mod readme;
mod report;
pub mod scan;
pub mod slug;
mod sources;
mod status;
mod templates;

use std::path::Path;

pub use cli::{
    bless_requested, check_reference, cli_page_path, render_cli, render_cli_for_package,
    render_flag_table, CLI_DIR,
};
pub use commands::{
    command_failures, documented_command_lines, documented_commands, extract_commands, failures_for,
    DocCommand, Extraction,
};
pub use ctx::{DiskSource, FileSource};
pub use files::{list_files, walk_files, FIXTURE_PREFIX};
pub use generated::{
    generate_pages, generate_repository, write_pages, GeneratedPage, ENV_PAGE, GENERATE_COMMAND,
    ROUTES_PAGE,
};
pub use markers::{parse_marker, Marker, MarkerError, PageKind};
pub use navigation::PARTS;
pub use purged::PURGED_PATHS;
pub use readme::{README_REQUIRED_SECTIONS, SITE_URL};
pub use report::{CheckKind, EnabledChecks, Error, Finding, Report};
pub use sources::{
    is_prefix, scan_env_vars, scan_env_vars_from, scan_harness_vars_from, scan_routes,
    scan_routes_from, Route, SourceRef, ROUTE_FILES,
};

use ctx::Ctx;

/// Runs the enabled checks over the repository at `root`.
///
/// The file list comes from [`list_files`]. Returns `Err` only when `root` cannot be read.
pub fn check_repository(root: &Path, enabled: &EnabledChecks) -> Result<Report, Error> {
    let files = list_files(root)?;
    check_with(&DiskSource::new(root), &files, enabled)
}

/// Runs the enabled checks over an explicit list of repository-relative files below `root`.
///
/// Returns `Err` only when `root` cannot be read.
pub fn check_files(
    root: &Path,
    files: &[String],
    enabled: &EnabledChecks,
) -> Result<Report, Error> {
    files::read_root(root)?;
    check_with(&DiskSource::new(root), files, enabled)
}

/// Runs the enabled checks over `files`, reading contents through `source`.
pub fn check_with(
    source: &dyn FileSource,
    files: &[String],
    enabled: &EnabledChecks,
) -> Result<Report, Error> {
    let mut findings = Vec::new();
    let ctx = Ctx::load(source, files, enabled, &mut findings)?;
    if enabled.contains(CheckKind::Navigation) {
        navigation::run(&ctx, &mut findings);
    }
    if enabled.contains(CheckKind::Links) || enabled.contains(CheckKind::SlugAgreement) {
        links::run(&ctx, enabled, &mut findings);
    }
    if enabled.contains(CheckKind::Names) {
        names::run(&ctx, &mut findings);
    }
    if enabled.contains(CheckKind::PurgedPaths) {
        purged::run(&ctx, &mut findings);
    }
    if enabled.contains(CheckKind::Accessibility) {
        accessibility::run(&ctx, &mut findings);
    }
    if enabled.contains(CheckKind::Markers)
        || enabled.contains(CheckKind::Templates)
        || enabled.contains(CheckKind::StatusLabels)
    {
        markers::run(&ctx, enabled, &mut findings);
    }
    if enabled.contains(CheckKind::Readme) {
        readme::run(&ctx, &mut findings);
    }
    if enabled.contains(CheckKind::GeneratedPages) {
        generated::run(&ctx, source, files, &mut findings);
    }
    if enabled.contains(CheckKind::EnvVars) || enabled.contains(CheckKind::Routes) {
        drift::run(&ctx, source, files, enabled, &mut findings)?;
    }
    Ok(Report::from_findings(findings))
}
