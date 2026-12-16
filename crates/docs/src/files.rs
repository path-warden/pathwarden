//! Which files exist: `git ls-files` with a documented walk fallback, plus path helpers.
//!
//! Paths are repository-relative strings with `/` separators, so that checks behave the same on every
//! platform and can be unit-tested with plain lists.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::report::Error;

/// Test data for this crate. Fixture trees contain deliberately broken documentation, so they are
/// never part of the repository file list. (Tests that check a fixture tree walk it with
/// [`walk_files`], which is rooted inside the fixture and never sees this prefix.)
pub const FIXTURE_PREFIX: &str = "crates/docs/tests/fixtures/";

/// Directory names the fallback walk never enters, at any depth.
const SKIPPED_DIRS: [&str; 4] = [".git", "target", "node_modules", "vendor"];

/// Lists the files of the repository at `root`.
///
/// Uses `git ls-files --cached --others --exclude-standard`, so files that are tracked and files that
/// are new but not ignored are both listed (a freshly written page is checked before it is staged).
/// Entries that no longer exist on disk are dropped. If git is not installed, `root` is not inside a
/// repository, or git lists nothing, the tree is walked instead (see [`walk_files`]).
///
/// Returns `Err` only when `root` itself cannot be read.
pub fn list_files(root: &Path) -> Result<Vec<String>, Error> {
    read_root(root)?;
    let files = match git_files(root) {
        Some(files) if !files.is_empty() => files,
        _ => walk_files(root)?,
    };
    Ok(files
        .into_iter()
        .filter(|f| !f.starts_with(FIXTURE_PREFIX) && !in_vendor_dir(f))
        .collect())
}

/// `true` when any component of `path` is `vendor`: third-party code that is not our docs. Such files
/// are never listed, so links *into* vendored code cannot be verified and the link check skips them.
pub(crate) fn in_vendor_dir(path: &str) -> bool {
    path.split('/').any(|p| p == "vendor")
}

pub(crate) fn read_root(root: &Path) -> Result<(), Error> {
    fs::read_dir(root)
        .map(|_| ())
        .map_err(|source| Error::Root {
            path: root.to_path_buf(),
            source,
        })
}

fn git_files(root: &Path) -> Option<Vec<String>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut files: Vec<String> = text
        .split('\0')
        .filter(|p| !p.is_empty())
        .filter(|p| {
            fs::symlink_metadata(root.join(p))
                .map(|m| m.is_file())
                .unwrap_or(false)
        })
        .map(str::to_string)
        .collect();
    files.sort();
    files.dedup();
    Some(files)
}

/// Walks `root` and lists every regular file.
///
/// This is the fallback when git is unavailable, and the way fixture trees are listed. It is
/// deliberately simple:
///
/// * it never enters directories named `.git`, `target`, `node_modules` or `vendor`, at any depth;
/// * it never follows or lists symbolic links;
/// * it honors only the `.gitignore` at `root` (blank lines and `#` comments skipped; `*`, `?`, `**`,
///   a leading `/`, a trailing `/` and `!` negation are understood; character classes are not).
pub fn walk_files(root: &Path) -> Result<Vec<String>, Error> {
    read_root(root)?;
    let ignore = Ignore::parse(&fs::read_to_string(root.join(".gitignore")).unwrap_or_default());
    let mut files = Vec::new();
    walk(root, "", &ignore, &mut files);
    files.sort();
    Ok(files)
}

fn walk(dir: &Path, prefix: &str, ignore: &Ignore, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            if SKIPPED_DIRS.contains(&name.as_str()) || ignore.is_ignored(&rel, true) {
                continue;
            }
            walk(&entry.path(), &rel, ignore, out);
        } else if kind.is_file() && !ignore.is_ignored(&rel, false) {
            out.push(rel);
        }
    }
}

struct Rule {
    pattern: Vec<char>,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

/// A minimal `.gitignore`: last matching rule wins.
pub(crate) struct Ignore {
    rules: Vec<Rule>,
}

impl Ignore {
    pub(crate) fn parse(text: &str) -> Self {
        let mut rules = Vec::new();
        for raw in text.lines() {
            let line = raw.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (negated, line) = match line.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, line),
            };
            let (dir_only, line) = match line.strip_suffix('/') {
                Some(rest) => (true, rest),
                None => (false, line),
            };
            let (leading_slash, line) = match line.strip_prefix('/') {
                Some(rest) => (true, rest),
                None => (false, line),
            };
            let (any_depth, line) = match line.strip_prefix("**/") {
                Some(rest) => (true, rest),
                None => (false, line),
            };
            if line.is_empty() {
                continue;
            }
            let anchored = !any_depth && (leading_slash || line.contains('/'));
            rules.push(Rule {
                pattern: line.chars().collect(),
                negated,
                dir_only,
                anchored,
            });
        }
        Self { rules }
    }

    pub(crate) fn is_ignored(&self, rel: &str, is_dir: bool) -> bool {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        let mut ignored = false;
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let subject = if rule.anchored { rel } else { name };
            let subject: Vec<char> = subject.chars().collect();
            if glob(&rule.pattern, &subject) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

/// `*` and `?` match within one path segment; `**` matches across `/`.
fn glob(pattern: &[char], text: &[char]) -> bool {
    match pattern.first() {
        None => text.is_empty(),
        Some('*') if pattern.get(1) == Some(&'*') => {
            let rest = &pattern[2..];
            (0..=text.len()).any(|i| glob(rest, &text[i..]))
        }
        Some('*') => {
            let rest = &pattern[1..];
            for i in 0..=text.len() {
                if glob(rest, &text[i..]) {
                    return true;
                }
                if text.get(i) == Some(&'/') {
                    break;
                }
            }
            false
        }
        Some('?') => {
            matches!(text.first(), Some(c) if *c != '/') && glob(&pattern[1..], &text[1..])
        }
        Some('\\') if pattern.len() > 1 => {
            text.first() == pattern.get(1) && glob(&pattern[2..], &text[1..])
        }
        Some(c) => text.first() == Some(c) && glob(&pattern[1..], &text[1..]),
    }
}

/// The directory part of a repository path (`""` for a file at the root).
pub(crate) fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("")
}

/// Resolves `rel` against the directory `base_dir`. A leading `/` resolves against the repository root.
/// Returns `None` when the result would leave the repository.
pub(crate) fn resolve(base_dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = if rel.starts_with('/') {
        Vec::new()
    } else {
        base_dir.split('/').filter(|p| !p.is_empty()).collect()
    };
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// Decodes `%XX` escapes; invalid escapes are kept literally.
pub(crate) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(v) = hex {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `true` for `scheme:` prefixes (`https:`, `mailto:`, ...) and protocol-relative `//host` targets.
pub(crate) fn is_external(target: &str) -> bool {
    if target.starts_with("//") {
        return true;
    }
    let Some((scheme, _)) = target.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
        && scheme.len() > 1
}

/// `true` when `path` is a listed file or a directory containing listed files.
pub(crate) fn exists_in(files: &std::collections::BTreeSet<String>, path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    if files.contains(path) {
        return true;
    }
    let dir = format!("{}/", path.trim_end_matches('/'));
    files
        .range(dir.clone()..)
        .next()
        .is_some_and(|f| f.starts_with(&dir))
}

#[cfg(test)]
pub(crate) mod testutil {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// A temporary directory tree, removed on drop.
    pub struct TempTree {
        root: PathBuf,
    }

    impl TempTree {
        pub fn new(files: &[(&str, &str)]) -> Result<Self, String> {
            let id = COUNTER.fetch_add(1, Ordering::SeqCst);
            let root =
                std::env::temp_dir().join(format!("pw-docs-test-{}-{id}", std::process::id()));
            fs::create_dir_all(&root).map_err(|e| e.to_string())?;
            let tree = Self { root };
            for (path, content) in files {
                let full = tree.root.join(path);
                if let Some(parent) = full.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&full, content).map_err(|e| e.to_string())?;
            }
            Ok(tree)
        }

        pub fn path(&self) -> &Path {
            &self.root
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::TempTree;
    use super::*;
    use std::collections::BTreeSet;

    type R = Result<(), String>;

    fn ignored(rules: &str, path: &str, is_dir: bool) -> bool {
        Ignore::parse(rules).is_ignored(path, is_dir)
    }

    #[test]
    fn ignore_basename_and_anchored_patterns() {
        assert!(ignored("*.log\n", "a/b/c.log", false));
        assert!(!ignored("*.log\n", "a/b/c.txt", false));
        assert!(ignored("/build\n", "build", true));
        assert!(!ignored("/build\n", "src/build", true));
        assert!(ignored("docs/gen\n", "docs/gen", true));
        assert!(!ignored("docs/gen\n", "other/docs/gen", true));
        assert!(ignored("**/cache\n", "x/y/cache", true));
        assert!(ignored("a/**/z.txt\n", "a/b/c/z.txt", false));
    }

    #[test]
    fn ignore_directory_only_comments_and_negation() {
        assert!(ignored("out/\n", "out", true));
        assert!(!ignored("out/\n", "out", false));
        assert!(!ignored("# out\n\n", "out", true));
        let rules = "specs/*\n!specs/keep/\n";
        assert!(ignored(rules, "specs/drop", true));
        assert!(!ignored(rules, "specs/keep", true));
        assert!(ignored("*.md\n!README.md\n*.md\n", "README.md", false));
    }

    #[test]
    fn glob_star_does_not_cross_slash_but_double_star_does() {
        let g = |p: &str, t: &str| {
            glob(
                &p.chars().collect::<Vec<_>>(),
                &t.chars().collect::<Vec<_>>(),
            )
        };
        assert!(g("a/*.md", "a/x.md"));
        assert!(!g("a/*.md", "a/b/x.md"));
        assert!(g("a/**.md", "a/b/x.md"));
        assert!(g("f?o", "fao"));
        assert!(!g("f?o", "f/o"));
        assert!(g("a\\*b", "a*b"));
        assert!(!g("a\\*b", "axb"));
        assert!(g("*", ""));
    }

    #[test]
    fn resolve_normalizes_and_rejects_escapes() {
        assert_eq!(resolve("docs/a", "../b.md").as_deref(), Some("docs/b.md"));
        assert_eq!(
            resolve("docs", "./x/./y.md").as_deref(),
            Some("docs/x/y.md")
        );
        assert_eq!(resolve("docs", "../../x.md"), None);
        assert_eq!(resolve("docs", "/README.md").as_deref(), Some("README.md"));
        assert_eq!(resolve("", "a/b/../c.md").as_deref(), Some("a/c.md"));
        assert_eq!(resolve("docs", "").as_deref(), Some("docs"));
        assert_eq!(parent_dir("docs/a/b.md"), "docs/a");
        assert_eq!(parent_dir("README.md"), "");
    }

    #[test]
    fn percent_decode_handles_valid_invalid_and_trailing_escapes() {
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(percent_decode("%41"), "A");
        assert_eq!(percent_decode("x%4"), "x%4");
        assert_eq!(percent_decode("%C3%A9"), "é");
    }

    #[test]
    fn external_targets_are_recognized() {
        for t in [
            "https://x.example/a",
            "http://x",
            "mailto:a@b.c",
            "tel:123",
            "//cdn.example/x",
            "data:text/plain,hi",
        ] {
            assert!(is_external(t), "{t}");
        }
        for t in [
            "a.md",
            "./a.md",
            "../a.md#x",
            "",
            "dir/file:colon.md",
            "C:\\x",
            "a:b",
        ] {
            assert!(!is_external(t), "{t}");
        }
    }

    #[test]
    fn exists_in_matches_files_and_directories() {
        let files: BTreeSet<String> = ["docs/a.md", "docs/sub/b.md", "x.md"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(exists_in(&files, "docs/a.md"));
        assert!(exists_in(&files, "docs/sub"));
        assert!(exists_in(&files, "docs/sub/"));
        assert!(exists_in(&files, "docs"));
        assert!(exists_in(&files, ""));
        assert!(!exists_in(&files, "docs/su"));
        assert!(!exists_in(&files, "docs/c.md"));
        assert!(!exists_in(&files, "doc"));
    }

    #[test]
    fn walk_lists_files_skips_special_dirs_and_honors_gitignore() -> R {
        let tree = TempTree::new(&[
            (".gitignore", "ignored/\n*.tmp\n"),
            ("a.md", ""),
            ("docs/b.md", ""),
            ("docs/skip.tmp", ""),
            ("ignored/c.md", ""),
            ("target/d.md", ""),
            ("node_modules/e.md", ""),
            ("vendor/f.md", ""),
            ("docs/vendor/g.md", ""),
            (".git/h", ""),
        ])?;
        let files = walk_files(tree.path()).map_err(|e| e.to_string())?;
        assert_eq!(files, [".gitignore", "a.md", "docs/b.md"]);
        Ok(())
    }

    #[test]
    fn walk_and_list_fail_only_when_the_root_is_unreadable() {
        let missing = std::env::temp_dir().join("pw-docs-definitely-missing-root");
        assert!(matches!(walk_files(&missing), Err(Error::Root { .. })));
        assert!(matches!(list_files(&missing), Err(Error::Root { .. })));
    }

    #[test]
    fn list_files_falls_back_to_walking_and_excludes_fixtures() -> R {
        let tree = TempTree::new(&[
            ("a.md", ""),
            ("crates/docs/tests/fixtures/bad/docs/x.md", ""),
            ("crates/docs/src/lib.rs", ""),
        ])?;
        let files = list_files(tree.path()).map_err(|e| e.to_string())?;
        assert!(files.contains(&"a.md".to_string()));
        assert!(files.contains(&"crates/docs/src/lib.rs".to_string()));
        assert!(
            !files.iter().any(|f| f.starts_with(FIXTURE_PREFIX)),
            "{files:?}"
        );
        Ok(())
    }

    #[test]
    fn vendor_directories_are_never_listed() {
        assert!(in_vendor_dir("vendor/x/README.md"));
        assert!(in_vendor_dir("a/vendor/b.md"));
        assert!(in_vendor_dir("vendor"));
        assert!(!in_vendor_dir("docs/vendored.md"));
        assert!(!in_vendor_dir("docs/vendor.md"));
    }

    #[test]
    fn git_listing_excludes_vendor_and_fixtures() -> R {
        let tree = TempTree::new(&[
            ("a.md", ""),
            ("vendor/crate/README.md", ""),
            ("crates/x/vendor/y.md", ""),
            ("crates/docs/tests/fixtures/bad/z.md", ""),
        ])?;
        let init = Command::new("git")
            .arg("-C")
            .arg(tree.path())
            .args(["init", "-q"])
            .status()
            .map_err(|e| e.to_string())?;
        if !init.success() {
            return Err("git init failed".into());
        }
        let files = list_files(tree.path()).map_err(|e| e.to_string())?;
        assert_eq!(files, ["a.md"]);
        Ok(())
    }
}
