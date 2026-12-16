//! Drift checks: the docs may name only `PATHWARD_*` variables the code reads (REQ-403) and only
//! `/auth/v1/...` routes the server serves (REQ-404). Both expected sets come from the code
//! (REQ-406).

use std::collections::BTreeSet;

use regex::Regex;

use crate::ctx::{Ctx, FileSource};
use crate::report::{CheckKind, EnabledChecks, Error, Finding};
use crate::sources::{is_prefix, scan_env_vars_from, scan_harness_vars_from, scan_routes_from};

/// The documentation-only placeholder for any config override.
const PLACEHOLDER: &str = "PATHWARD_<SECTION>_<KEY>";

fn is_documentation(path: &str) -> bool {
    path.ends_with(".md") && (path == "README.md" || path.starts_with("docs/"))
}

/// What the code reads: whole variables, and prefixes (a name that starts with one is accepted).
pub(crate) struct KnownVariables {
    exact: BTreeSet<String>,
    prefixes: BTreeSet<String>,
}

impl KnownVariables {
    pub(crate) fn new(scanned: impl IntoIterator<Item = String>, overrides: &[String]) -> Self {
        let mut exact = BTreeSet::new();
        let mut prefixes = BTreeSet::new();
        for name in scanned {
            if is_prefix(&name) {
                prefixes.insert(name);
            } else {
                exact.insert(name);
            }
        }
        for name in overrides {
            match name.strip_suffix('*') {
                Some(stem) => prefixes.insert(stem.to_string()),
                None => exact.insert(name.clone()),
            };
        }
        Self { exact, prefixes }
    }

    /// `true` when `name` is read, directly or through a prefix family.
    fn reads(&self, name: &str) -> bool {
        self.exact.contains(name) || self.prefixes.iter().any(|p| name.starts_with(p.as_str()))
    }

    /// `true` when a documented family `stem*` covers at least one thing the code reads.
    fn has_family(&self, stem: &str) -> bool {
        self.exact.iter().any(|n| n.starts_with(stem))
            || self
                .prefixes
                .iter()
                .any(|p| p.starts_with(stem) || stem.starts_with(p.as_str()))
    }
}

/// The message for a documented variable token that the code does not read, if any.
pub(crate) fn env_problem(token: &str, known: &KnownVariables) -> Option<String> {
    if token == PLACEHOLDER {
        return None;
    }
    if token.contains('<') {
        return Some(format!(
            "placeholder `{token}` is not allowed; use `{PLACEHOLDER}`"
        ));
    }
    let family = token.strip_suffix('*').unwrap_or(token);
    let is_family = token.ends_with('*') || token.ends_with('_');
    let ok = if is_family {
        known.has_family(family)
    } else {
        known.reads(token)
    };
    (!ok).then(|| {
        format!("`{token}` is not read by any code; see reference/config/environment-variables.md")
    })
}

/// Segments of a route with every parameter (`{p}`, `:p`, `<p>`) replaced by `*`.
pub(crate) fn normalize_route(route: &str) -> Vec<String> {
    route
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with('{') || s.starts_with(':') || s.starts_with('<') {
                "*".to_string()
            } else {
                s.to_string()
            }
        })
        .collect()
}

pub(crate) fn run(
    ctx: &Ctx,
    source: &dyn FileSource,
    files: &[String],
    enabled: &EnabledChecks,
    findings: &mut Vec<Finding>,
) -> Result<(), Error> {
    let pages = || {
        ctx.pages
            .iter()
            .filter(|(p, _)| is_documentation(p))
            .flat_map(|(path, page)| {
                page.text
                    .lines()
                    .enumerate()
                    .map(move |(i, l)| (path.as_str(), i + 1, l))
            })
    };
    if enabled.contains(CheckKind::EnvVars) {
        match scan_env_vars_from(source, files).and_then(|scanned| {
            let harness = scan_harness_vars_from(source, files)?;
            Ok(scanned.into_keys().chain(harness).collect::<Vec<_>>())
        }) {
            Ok(scanned) => {
                let known = KnownVariables::new(scanned, &pw_config::override_variables());
                let token = Regex::new(&format!("{}(?:[A-Z0-9_*]|<[A-Za-z_]+>)+", "PATHWARD_"))?;
                for (path, line, text) in pages() {
                    for m in token.find_iter(text) {
                        if let Some(problem) = env_problem(m.as_str(), &known) {
                            findings.push(Finding::new(CheckKind::EnvVars, path, line, problem));
                        }
                    }
                }
            }
            Err(e) => findings.push(Finding::new(CheckKind::Io, "crates", 0, e.to_string())),
        }
    }
    if enabled.contains(CheckKind::Routes) {
        match scan_routes_from(source) {
            Ok(routes) => {
                let known: BTreeSet<Vec<String>> =
                    routes.iter().map(|r| normalize_route(&r.path)).collect();
                let token = Regex::new(r"/auth/v1(?:/[A-Za-z0-9_.:{}<>-]+)*")?;
                for (path, line, text) in pages() {
                    for m in token.find_iter(text) {
                        let route = m.as_str().trim_end_matches(['.', '-']);
                        let segments = normalize_route(route);
                        if segments.len() > 2 && !known.contains(&segments) {
                            findings.push(Finding::new(
                                CheckKind::Routes,
                                path,
                                line,
                                format!("`{route}` is not in the auth route table; see reference/api/auth-routes.md"),
                            ));
                        }
                    }
                }
            }
            Err(e) => findings.push(Finding::new(
                CheckKind::Io,
                "services/auth",
                0,
                e.to_string(),
            )),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::run as run_checks;

    fn known() -> KnownVariables {
        KnownVariables::new(
            ["PATHWARD_JOIN_TOKEN", "PATHWARD_QUALIFICATION_"].map(String::from),
            &[
                "PATHWARD_PROXY_LISTEN_ADDR".to_string(),
                "PATHWARD_X_*".to_string(),
            ],
        )
    }

    #[test]
    fn variables_exact_prefix_family_and_placeholder() {
        let k = known();
        assert_eq!(env_problem("PATHWARD_JOIN_TOKEN", &k), None);
        assert_eq!(env_problem("PATHWARD_PROXY_LISTEN_ADDR", &k), None);
        assert_eq!(env_problem("PATHWARD_QUALIFICATION_OKTA_URL", &k), None);
        assert_eq!(env_problem("PATHWARD_X_ANYTHING", &k), None);
        assert_eq!(env_problem("PATHWARD_QUALIFICATION_*", &k), None);
        assert_eq!(env_problem("PATHWARD_QUALIFICATION_", &k), None);
        assert_eq!(env_problem("PATHWARD_PROXY_*", &k), None);
        assert_eq!(env_problem(PLACEHOLDER, &k), None);
        assert!(env_problem("PATHWARD_JOIN_TOKENS", &k).is_some());
        assert!(env_problem("PATHWARD_PROXY_LISTEN_ADDRX", &k).is_some());
        assert!(env_problem("PATHWARD_NOPE_*", &k).is_some());
        assert!(env_problem("PATHWARD_<NAME>", &k).is_some());
    }

    #[test]
    fn route_parameters_are_equivalent() {
        assert_eq!(
            normalize_route("/auth/v1/bots/{name}"),
            normalize_route("/auth/v1/bots/:id")
        );
        assert_eq!(
            normalize_route("/auth/v1/bots/<name>"),
            normalize_route("/auth/v1/bots/:id")
        );
        assert_ne!(
            normalize_route("/auth/v1/bots/x"),
            normalize_route("/auth/v1/bots/:id")
        );
    }

    const LIB: &str =
        "fn r() { x.route(\"/auth/v1/join\", post(j)).route(\"/auth/v1/bots/:name\", get(g)) }";
    const RECOVERY: &str = "fn r() {}";

    fn findings(doc: &str) -> Result<Vec<Finding>, String> {
        run_checks(
            &[
                ("services/auth/src/lib.rs", LIB),
                ("services/auth/src/ca_recovery.rs", RECOVERY),
                ("crates/c/src/lib.rs", "const A: &str = \"PATHWARD_REAL\";"),
                ("docs/page.md", doc),
            ],
            &[CheckKind::EnvVars, CheckKind::Routes],
        )
    }

    #[test]
    fn real_names_pass_in_prose_code_and_fences() -> Result<(), String> {
        let doc = "Set `PATHWARD_REAL` and POST /auth/v1/join, then GET `/auth/v1/bots/{id}`.\n\n```sh\nPATHWARD_REAL=1 curl /auth/v1/bots/:x\n```\n\nUse PATHWARD_<SECTION>_<KEY>. See /auth/v1/.\n";
        assert_eq!(findings(doc)?, []);
        Ok(())
    }

    #[test]
    fn unknown_names_are_reported_with_file_and_line() -> Result<(), String> {
        let doc = "ok\nSet `PATHWARD_MISSING` now.\n```\ncurl /auth/v1/nope\n```\n";
        let found = findings(doc)?;
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(
            (found[0].file.as_str(), found[0].line, found[0].check),
            ("docs/page.md", 2, CheckKind::EnvVars)
        );
        assert_eq!((found[1].line, found[1].check), (4, CheckKind::Routes));
        Ok(())
    }
}
