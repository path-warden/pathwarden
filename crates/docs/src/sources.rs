//! Scans of the Rust sources for the `PATHWARD_*` variables they read and the auth routes they
//! serve (REQ-388, REQ-389, REQ-406). The scans read the real code, never a hand-kept list.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use regex::Regex;

use crate::ctx::{DiskSource, FileSource};
use crate::files::list_files;
use crate::report::Error;

/// The files that define the auth server's route table.
pub const ROUTE_FILES: [&str; 2] = [
    "services/auth/src/lib.rs",
    "services/auth/src/ca_recovery.rs",
];

/// Source roots scanned for environment variables.
const SOURCE_ROOTS: [&str; 3] = ["crates/", "services/", "bins/"];

/// A place in the source: a repository-relative path and a 1-based line.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceRef {
    pub path: String,
    pub line: usize,
}

/// One `.route(path, handlers)` registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub path: String,
    /// Upper-case HTTP methods, sorted and deduplicated.
    pub methods: Vec<String>,
    pub source: SourceRef,
}

/// `true` for a literal that is a prefix (`PATHWARD_QUALIFICATION_`) rather than a whole variable.
pub fn is_prefix(name: &str) -> bool {
    name.ends_with('_')
}

/// `true` when `path` is a non-test Rust source that the environment scan reads.
pub(crate) fn is_scanned_source(path: &str) -> bool {
    if !path.ends_with(".rs") || !SOURCE_ROOTS.iter().any(|r| path.starts_with(r)) {
        return false;
    }
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        let is_file = parts.peek().is_none();
        if !is_file && (part == "tests" || part == "test-support") {
            return false;
        }
        if is_file && part.ends_with("tests.rs") {
            return false;
        }
    }
    true
}

/// The text before the file's first `#[cfg(test)]` line, as `(line number, line)` pairs.
fn production_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .take_while(|(_, l)| !l.trim_start().starts_with("#[cfg(test)]"))
        .map(|(i, l)| (i + 1, l))
}

fn read(source: &dyn FileSource, path: &str) -> Result<String, Error> {
    source.read(path).map_err(|e| Error::Source {
        path: path.to_string(),
        source: e,
    })
}

/// Scans the repository at `root`. See [`scan_env_vars_from`].
pub fn scan_env_vars(root: &Path) -> Result<BTreeMap<String, Vec<SourceRef>>, Error> {
    scan_env_vars_from(&DiskSource::new(root), &list_files(root)?)
}

/// Collects every `"PATHWARD_[A-Z0-9_]+"` string literal in the non-test Rust sources among `files`.
///
/// Excluded: any `tests/` or `test-support` directory, files named `tests.rs` or `*tests.rs`, comment
/// lines, and everything from a file's first `#[cfg(test)]` line onward. A literal ending in `_` is a
/// prefix (see [`is_prefix`]).
pub fn scan_env_vars_from(
    source: &dyn FileSource,
    files: &[String],
) -> Result<BTreeMap<String, Vec<SourceRef>>, Error> {
    let literal = Regex::new(&format!("\"({}[A-Z0-9_]+)\"", "PATHWARD_"))?;
    let mut found: BTreeMap<String, Vec<SourceRef>> = BTreeMap::new();
    for path in files.iter().filter(|p| is_scanned_source(p)) {
        let text = read(source, path)?;
        for (line, content) in production_lines(&text) {
            if content.trim_start().starts_with("//") {
                continue;
            }
            for cap in literal.captures_iter(content) {
                found
                    .entry(cap[1].to_string())
                    .or_default()
                    .push(SourceRef {
                        path: path.clone(),
                        line,
                    });
            }
        }
    }
    Ok(found)
}

/// `true` when `path` is test or script code outside the product scan: any Rust source under the
/// scanned roots except this crate, and shell or compose files in the test and script directories.
fn is_harness_source(path: &str) -> bool {
    let rust = path.ends_with(".rs")
        && SOURCE_ROOTS.iter().any(|r| path.starts_with(r))
        && !path.starts_with("crates/docs/");
    let script = [".sh", ".yaml", ".yml"].iter().any(|e| path.ends_with(e))
        && ["test/", "scripts/", "deploy/scripts/"]
            .iter()
            .any(|d| path.starts_with(d));
    rust || script
}

/// Collects the `PATHWARD_*` names that test code and scripts read: the harness variables that
/// qualification and test documentation legitimately names but the product does not read.
///
/// Rust is matched as string literals (including test modules); scripts as bare tokens. These names
/// widen what the documentation check accepts, never what the generated page lists.
pub fn scan_harness_vars_from(
    source: &dyn FileSource,
    files: &[String],
) -> Result<BTreeSet<String>, Error> {
    let rust = Regex::new(&format!("\"({}[A-Z0-9_]+)\"", "PATHWARD_"))?;
    let script = Regex::new(&format!("{}[A-Z0-9_]+", "PATHWARD_"))?;
    let mut names = BTreeSet::new();
    for path in files.iter().filter(|p| is_harness_source(p)) {
        let text = read(source, path)?;
        if path.ends_with(".rs") {
            names.extend(rust.captures_iter(&text).map(|c| c[1].to_string()));
        } else {
            names.extend(script.find_iter(&text).map(|m| m.as_str().to_string()));
        }
    }
    Ok(names)
}

/// Scans the auth server's route files below `root`. See [`scan_routes_from`].
pub fn scan_routes(root: &Path) -> Result<Vec<Route>, Error> {
    scan_routes_from(&DiskSource::new(root))
}

/// Collects every `.route("<path>", <method>(..)...)` call in [`ROUTE_FILES`], handling chained
/// methods (`post(a).get(b)`), qualified calls (`axum::routing::get`) and multi-line calls. Routes
/// are sorted by path, then source position.
pub fn scan_routes_from(source: &dyn FileSource) -> Result<Vec<Route>, Error> {
    let call = Regex::new(r#"\.route\(\s*"([^"]+)"\s*,"#)?;
    let method = Regex::new(r"\b(get|post|put|delete|patch|head|options)\s*\(")?;
    let mut routes = Vec::new();
    for path in ROUTE_FILES {
        let text = read(source, path)?;
        let end = production_lines(&text).last().map(|(n, _)| n).unwrap_or(0);
        let production: String = text.lines().take(end).collect::<Vec<_>>().join("\n");
        for cap in call.captures_iter(&production) {
            let (Some(whole), Some(route_path)) = (cap.get(0), cap.get(1)) else {
                continue;
            };
            let args = call_arguments(&production[whole.end()..]);
            let methods: BTreeSet<String> = method
                .captures_iter(args)
                .map(|m| m[1].to_ascii_uppercase())
                .collect();
            routes.push(Route {
                path: route_path.as_str().to_string(),
                methods: methods.into_iter().collect(),
                source: SourceRef {
                    path: path.to_string(),
                    line: production[..whole.start()].matches('\n').count() + 1,
                },
            });
        }
    }
    routes.sort_by(|a, b| (&a.path, &a.source).cmp(&(&b.path, &b.source)));
    Ok(routes)
}

/// The text up to the parenthesis that closes a call whose opening parenthesis was just consumed.
fn call_arguments(rest: &str) -> &str {
    let mut depth = 1usize;
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in rest.char_indices() {
        if in_string {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &rest[..i];
                }
            }
            _ => {}
        }
    }
    rest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::testutil::MemSource;

    type R = Result<(), Error>;

    fn env(files: &[(&str, &str)]) -> Result<BTreeMap<String, Vec<SourceRef>>, Error> {
        let src = MemSource::new(files);
        scan_env_vars_from(&src, &src.paths())
    }

    #[test]
    fn collects_literals_with_file_and_line() -> R {
        let found = env(&[(
            "crates/a/src/lib.rs",
            "fn f() {\n    let _ = std::env::var(\"PATHWARD_ALPHA\");\n}\nconst B: &str = \"PATHWARD_BETA_2\";\n",
        )])?;
        let names: Vec<&str> = found.keys().map(String::as_str).collect();
        assert_eq!(names, ["PATHWARD_ALPHA", "PATHWARD_BETA_2"]);
        assert_eq!(
            found["PATHWARD_ALPHA"],
            [SourceRef {
                path: "crates/a/src/lib.rs".into(),
                line: 2
            }]
        );
        Ok(())
    }

    #[test]
    fn stops_at_cfg_test_and_skips_test_files_and_comments() -> R {
        let found = env(&[
            (
                "services/s/src/lib.rs",
                "// \"PATHWARD_COMMENT\"\nconst A: &str = \"PATHWARD_LIVE\";\n#[cfg(test)]\nmod t { const B: &str = \"PATHWARD_IN_TEST\"; }\n",
            ),
            ("services/s/tests/it.rs", "const C: &str = \"PATHWARD_IT\";"),
            ("crates/a/src/tests.rs", "const C: &str = \"PATHWARD_T\";"),
            ("crates/a/src/sso_tests.rs", "const C: &str = \"PATHWARD_T2\";"),
            ("crates/test-support/src/lib.rs", "const C: &str = \"PATHWARD_TS\";"),
            ("docs/x.rs", "const C: &str = \"PATHWARD_OUTSIDE\";"),
            ("bins/b/src/main.rs", "const C: &str = \"PATHWARD_BIN\";"),
        ])?;
        let names: Vec<&str> = found.keys().map(String::as_str).collect();
        assert_eq!(names, ["PATHWARD_BIN", "PATHWARD_LIVE"]);
        Ok(())
    }

    #[test]
    fn prefix_literals_are_kept_and_the_bare_prefix_is_not_a_variable() -> R {
        let found = env(&[(
            "crates/a/src/lib.rs",
            "const P: &str = \"PATHWARD_QUALIFICATION_\";\nconst Q: &str = \"PATHWARD_\";\n",
        )])?;
        assert!(found.contains_key("PATHWARD_QUALIFICATION_"));
        assert!(is_prefix("PATHWARD_QUALIFICATION_"));
        assert!(!is_prefix("PATHWARD_X"));
        assert_eq!(found.len(), 1);
        Ok(())
    }

    fn routes(lib: &str, recovery: &str) -> Result<Vec<Route>, Error> {
        let src = MemSource::new(&[(ROUTE_FILES[0], lib), (ROUTE_FILES[1], recovery)]);
        scan_routes_from(&src)
    }

    #[test]
    fn parses_single_line_multi_line_chained_and_qualified_routes() -> R {
        let lib = "fn r() {\n    Router::new()\n        .route(\"/auth/v1/join\", post(h::join))\n        .route(\n            \"/auth/v1/pathways/:id\",\n            get(h::get).delete(h::del),\n        )\n        .route(\"/auth/v1/issue\", post(h::x).layer(Limit::max(1)))\n        .route(\"/auth/v1/okta/:t\", get(a).post(b))\n}\n#[cfg(test)]\nmod t { fn x() { r.route(\"/auth/v1/test_only\", get(z)); } }\n";
        let recovery =
            "fn r() {\n    r.route(\"/auth/v1/ca/trust\", axum::routing::get(trust))\n}\n";
        let got = routes(lib, recovery)?;
        let summary: Vec<(String, Vec<String>, usize)> = got
            .iter()
            .map(|r| (r.path.clone(), r.methods.clone(), r.source.line))
            .collect();
        let m = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            summary,
            [
                ("/auth/v1/ca/trust".to_string(), m(&["GET"]), 2),
                ("/auth/v1/issue".to_string(), m(&["POST"]), 8),
                ("/auth/v1/join".to_string(), m(&["POST"]), 3),
                ("/auth/v1/okta/:t".to_string(), m(&["GET", "POST"]), 9),
                (
                    "/auth/v1/pathways/:id".to_string(),
                    m(&["DELETE", "GET"]),
                    4
                ),
            ]
        );
        Ok(())
    }

    #[test]
    fn harness_scan_reads_test_code_and_scripts_but_not_this_crate() -> R {
        let src = MemSource::new(&[
            ("services/s/tests/it.rs", "var(\"PATHWARD_IT\")"),
            (
                "crates/a/src/lib.rs",
                "#[cfg(test)]\nvar(\"PATHWARD_IN_TEST\")",
            ),
            ("crates/docs/src/x.rs", "var(\"PATHWARD_OWN\")"),
            ("test/okta/run.sh", "x=${PATHWARD_IMAGE:?}"),
            ("deploy/helm/t.yaml", "PATHWARD_HELM"),
        ]);
        let names = scan_harness_vars_from(&src, &src.paths())?;
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(names, ["PATHWARD_IMAGE", "PATHWARD_IN_TEST", "PATHWARD_IT"]);
        Ok(())
    }

    #[test]
    fn a_missing_route_file_is_an_error() {
        let src = MemSource::new(&[(ROUTE_FILES[0], "")]);
        assert!(matches!(scan_routes_from(&src), Err(Error::Source { .. })));
    }
}
