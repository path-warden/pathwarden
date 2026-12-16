//! The mdBook preprocessor behind `pw-docs preprocess`.
//!
//! mdBook runs the command with `supports <renderer>` to ask whether it handles a renderer (exit 0 =
//! yes), then runs it with no arguments and writes `[context, book]` as JSON on stdin; the command
//! writes the (modified) `book` to stdout.
//!
//! The shape of `book` differs between mdBook versions (0.4 uses `sections`, 0.5 uses `items`), so the
//! book is handled as a generic [`serde_json::Value`]: only `Chapter.content` is touched and every
//! unknown field passes through unchanged.
//!
//! Three rewrites run on every chapter, none of them inside fenced code blocks:
//!
//! 1. Relative links (inline links, images and reference definitions) whose target resolves outside
//!    `docs/` become `https://github.com/path-warden/pathwarden/blob/main/<repo path>` (`tree` for
//!    directories). The `#fragment` is kept. Links inside `docs/`, absolute URLs, in-page anchors and
//!    root-relative (`/x`) links are untouched.
//! 2. GitHub alerts (`> [!NOTE]`, `TIP`, `IMPORTANT`, `WARNING`, `CAUTION`) become `pw-alert` divs.
//!    An unknown type, text after the marker on the same line or an alert without a body is an error.
//! 3. The `<!-- doc: ... -->` page marker line is removed.
//!
//! Limits: raw HTML (`<a href>`, `<img src>`) is not rewritten, and alerts must be written with `>`
//! prefixes at one indentation level.

use std::fmt;
use std::path::Path;

use regex::{Captures, Regex};
use serde_json::Value;

use crate::scan::{scan, Document};

/// Where outside links point.
pub const GITHUB_BLOB_BASE: &str = "https://github.com/path-warden/pathwarden/blob/main/";
const GITHUB_TREE_BASE: &str = "https://github.com/path-warden/pathwarden/tree/main/";

/// The `(marker, css class, label)` triples for the supported alert types.
const ALERTS: [(&str, &str, &str); 5] = [
    ("NOTE", "note", "Note"),
    ("TIP", "tip", "Tip"),
    ("IMPORTANT", "important", "Important"),
    ("WARNING", "warning", "Warning"),
    ("CAUTION", "caution", "Caution"),
];

/// A preprocessing failure. `chapter` names the chapter path (or the chapter name for drafts); it is
/// empty for failures that are not tied to a chapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreprocessError {
    pub chapter: String,
    pub line: Option<usize>,
    pub message: String,
}

impl PreprocessError {
    fn input(message: impl Into<String>) -> Self {
        Self {
            chapter: String::new(),
            line: None,
            message: message.into(),
        }
    }

    fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            chapter: String::new(),
            line: Some(line),
            message: message.into(),
        }
    }
}

impl fmt::Display for PreprocessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.chapter.is_empty() {
            write!(f, "{}", self.chapter)?;
            if let Some(line) = self.line {
                write!(f, ":{line}")?;
            }
            write!(f, ": ")?;
        }
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for PreprocessError {}

/// Answers `pw-docs preprocess supports <renderer>`: only the HTML renderer is supported. Other
/// renderers (for example a link checker) would receive unrewritten alerts and links, so they are
/// declined and mdBook skips this preprocessor for them.
pub fn supports(renderer: &str) -> bool {
    renderer == "html"
}

/// Runs the preprocessor over the `[context, book]` JSON mdBook sends on stdin and returns the book
/// JSON for stdout.
///
/// `is_dir` is asked whether a path (book root joined with a repo-relative path) is a directory, so
/// that links to directories point at GitHub's `tree` view instead of `blob`.
pub fn preprocess(input: &str, is_dir: &dyn Fn(&Path) -> bool) -> Result<String, PreprocessError> {
    let parsed: Value = serde_json::from_str(input)
        .map_err(|e| PreprocessError::input(format!("malformed preprocessor input: {e}")))?;
    let Value::Array(mut parts) = parsed else {
        return Err(PreprocessError::input(
            "malformed preprocessor input: expected a [context, book] array",
        ));
    };
    if parts.len() != 2 {
        return Err(PreprocessError::input(
            "malformed preprocessor input: expected exactly [context, book]",
        ));
    }
    let root = parts
        .first()
        .and_then(|c| c.get("root"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut book = parts.remove(1);
    let check = |repo_path: &str| is_dir(&Path::new(&root).join(repo_path));
    for key in ["items", "sections"] {
        if let Some(items) = book.get_mut(key) {
            rewrite_items(items, &check)?;
        }
    }
    serde_json::to_string(&book)
        .map_err(|e| PreprocessError::input(format!("could not serialize book: {e}")))
}

fn rewrite_items(items: &mut Value, is_dir: &dyn Fn(&str) -> bool) -> Result<(), PreprocessError> {
    let Value::Array(items) = items else {
        return Ok(());
    };
    for item in items {
        let Some(chapter) = item.get_mut("Chapter") else {
            continue;
        };
        let label = chapter
            .get("path")
            .and_then(Value::as_str)
            .or_else(|| chapter.get("name").and_then(Value::as_str))
            .unwrap_or("<unnamed chapter>")
            .to_string();
        let dir = chapter
            .get("path")
            .and_then(Value::as_str)
            .map(parent_dir)
            .unwrap_or_default();
        if let Some(Value::String(content)) = chapter.get("content") {
            let rewritten = rewrite_chapter(content, &dir, is_dir).map_err(|mut e| {
                e.chapter = label.clone();
                e
            })?;
            chapter["content"] = Value::String(rewritten);
        }
        if let Some(sub) = chapter.get_mut("sub_items") {
            rewrite_items(sub, is_dir)?;
        }
    }
    Ok(())
}

fn parent_dir(path: &str) -> String {
    path.rsplit_once('/')
        .map(|(dir, _)| dir.to_string())
        .unwrap_or_default()
}

/// Applies all three rewrites to one chapter. `dir` is the chapter's directory relative to `docs/`
/// (empty for top-level pages). The error's `chapter` is left empty for the caller to fill in.
pub fn rewrite_chapter(
    content: &str,
    dir: &str,
    is_dir: &dyn Fn(&str) -> bool,
) -> Result<String, PreprocessError> {
    let doc = scan(content);
    let linked = rewrite_links(content, &doc, dir, is_dir)?;
    let alerted = rewrite_alerts(&linked, &doc)?;
    Ok(strip_marker(&alerted))
}

// ---------------------------------------------------------------------------------------------
// Links

/// `](dest` of an inline link or image; `dest` is `<...>` or a run without whitespace or `)`.
const INLINE_LINK: &str = r"\]\(\s*(<[^>]*>|[^\s)<]+)";
/// A reference definition `[label]: dest`.
const DEFINITION: &str = r"^(\s{0,3}\[[^\]]+\]:\s*)(<[^>]*>|\S+)";

fn rewrite_links(
    content: &str,
    doc: &Document,
    dir: &str,
    is_dir: &dyn Fn(&str) -> bool,
) -> Result<String, PreprocessError> {
    let inline = compile(INLINE_LINK)?;
    let definition = compile(DEFINITION)?;
    let mut out: Vec<String> = Vec::new();
    for (idx, line) in content.split('\n').enumerate() {
        let no = idx + 1;
        if doc.in_fence(no) {
            out.push(line.to_string());
            continue;
        }
        let mut current = line.to_string();
        if let Some(caps) = definition.captures(line) {
            if let (Some(whole), Some(prefix), Some(dest)) = (caps.get(0), caps.get(1), caps.get(2))
            {
                let new = rewrite_destination(dest.as_str(), dir, is_dir, no)?;
                current = format!("{}{}{}", prefix.as_str(), new, &line[whole.end()..]);
            }
        }
        current = map_outside_code_spans(&current, |segment| {
            replace_inline(&inline, segment, dir, is_dir, no)
        })?;
        out.push(current);
    }
    Ok(out.join("\n"))
}

fn compile(pattern: &str) -> Result<Regex, PreprocessError> {
    Regex::new(pattern).map_err(|e| PreprocessError::input(format!("internal pattern error: {e}")))
}

fn replace_inline(
    re: &Regex,
    segment: &str,
    dir: &str,
    is_dir: &dyn Fn(&str) -> bool,
    line: usize,
) -> Result<String, PreprocessError> {
    let mut failure: Option<PreprocessError> = None;
    let replaced = re.replace_all(segment, |caps: &Captures<'_>| {
        let whole = caps.get(0).map(|m| m.as_str()).unwrap_or("");
        let Some(dest) = caps.get(1) else {
            return whole.to_string();
        };
        match rewrite_destination(dest.as_str(), dir, is_dir, line) {
            Ok(new) => format!("{}{}", &whole[..whole.len() - dest.as_str().len()], new),
            Err(e) => {
                failure.get_or_insert(e);
                whole.to_string()
            }
        }
    });
    match failure {
        Some(e) => Err(e),
        None => Ok(replaced.into_owned()),
    }
}

/// Splits a line into code spans and the text around them and maps only the text around them.
fn map_outside_code_spans(
    line: &str,
    mut f: impl FnMut(&str) -> Result<String, PreprocessError>,
) -> Result<String, PreprocessError> {
    let bytes = line.as_bytes();
    let mut out = String::new();
    let mut plain_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) != Some(&b'`') {
            i += 1;
            continue;
        }
        let run_start = i;
        while bytes.get(i) == Some(&b'`') {
            i += 1;
        }
        let run_len = i - run_start;
        // Find a closing run of exactly the same length.
        let mut j = i;
        let mut close_end = None;
        while j < bytes.len() {
            if bytes.get(j) != Some(&b'`') {
                j += 1;
                continue;
            }
            let s = j;
            while bytes.get(j) == Some(&b'`') {
                j += 1;
            }
            if j - s == run_len {
                close_end = Some(j);
                break;
            }
        }
        if let Some(end) = close_end {
            out.push_str(&f(&line[plain_start..run_start])?);
            out.push_str(&line[run_start..end]);
            plain_start = end;
            i = end;
        }
    }
    out.push_str(&f(&line[plain_start..])?);
    Ok(out)
}

/// Rewrites one link destination (possibly `<...>`-wrapped) when it resolves outside `docs/`.
fn rewrite_destination(
    dest: &str,
    dir: &str,
    is_dir: &dyn Fn(&str) -> bool,
    line: usize,
) -> Result<String, PreprocessError> {
    let (inner, wrapped) = match dest.strip_prefix('<').and_then(|d| d.strip_suffix('>')) {
        Some(inner) => (inner, true),
        None => (dest, false),
    };
    let (path_part, fragment) = match inner.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (inner, None),
    };
    if path_part.is_empty() || path_part.starts_with('/') || has_scheme(path_part) {
        return Ok(dest.to_string());
    }
    let resolved = resolve(path_part, dir).ok_or_else(|| {
        PreprocessError::at(
            line,
            format!("link `{inner}` climbs above the repository root"),
        )
    })?;
    if resolved.first().map(String::as_str) == Some("docs") {
        return Ok(dest.to_string());
    }
    let repo_path = resolved.join("/");
    let base = if path_part.ends_with('/') || is_dir(&repo_path) {
        GITHUB_TREE_BASE
    } else {
        GITHUB_BLOB_BASE
    };
    let mut url = format!("{base}{repo_path}");
    if let Some(f) = fragment {
        url.push('#');
        url.push_str(f);
    }
    Ok(if wrapped { format!("<{url}>") } else { url })
}

fn has_scheme(target: &str) -> bool {
    if target.starts_with("//") {
        return true;
    }
    match target.split_once(':') {
        Some((scheme, _)) => {
            let mut chars = scheme.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        }
        None => false,
    }
}

/// Resolves `target` against `docs/<dir>`, returning repo-relative components, or `None` when it
/// climbs above the repository root.
fn resolve(target: &str, dir: &str) -> Option<Vec<String>> {
    let mut stack: Vec<String> = vec!["docs".to_string()];
    stack.extend(dir.split('/').filter(|s| !s.is_empty()).map(String::from));
    for segment in target.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other.to_string()),
        }
    }
    Some(stack)
}

// ---------------------------------------------------------------------------------------------
// Alerts

fn rewrite_alerts(content: &str, doc: &Document) -> Result<String, PreprocessError> {
    let lines: Vec<&str> = content.split('\n').collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(&line) = lines.get(i) {
        let no = i + 1;
        let Some((indent, first)) = (!doc.in_fence(no)).then(|| quote_content(line)).flatten()
        else {
            out.push(line.to_string());
            i += 1;
            continue;
        };
        let marker = first.trim();
        if !marker.starts_with("[!") {
            out.push(line.to_string());
            i += 1;
            continue;
        }
        let (class, label) = parse_alert_marker(marker, no)?;
        let mut body: Vec<String> = Vec::new();
        let mut j = i + 1;
        while let Some(&next) = lines.get(j) {
            match quote_content(next) {
                Some((next_indent, text)) if next_indent == indent => {
                    body.push(text.to_string());
                    j += 1;
                }
                _ => break,
            }
        }
        while body.last().is_some_and(|l| l.trim().is_empty()) {
            body.pop();
        }
        while body.first().is_some_and(|l| l.trim().is_empty()) {
            body.remove(0);
        }
        if body.is_empty() {
            return Err(PreprocessError::at(
                no,
                format!("alert `{marker}` has no body; write the text on the following `>` lines"),
            ));
        }
        if out.last().is_some_and(|l| !l.trim().is_empty()) {
            out.push(String::new());
        }
        out.push(format!("{indent}<div class=\"pw-alert pw-alert-{class}\">"));
        out.push(String::new());
        out.push(format!("{indent}<p class=\"pw-alert-title\">{label}</p>"));
        out.push(String::new());
        for text in body {
            out.push(if text.is_empty() {
                text
            } else {
                format!("{indent}{text}")
            });
        }
        out.push(String::new());
        out.push(format!("{indent}</div>"));
        if lines.get(j).is_some_and(|l| !l.trim().is_empty()) {
            out.push(String::new());
        }
        i = j;
    }
    Ok(out.join("\n"))
}

/// For a block quote line returns its indentation and the text after `>` (and one optional space).
fn quote_content(line: &str) -> Option<(&str, &str)> {
    let rest = line.trim_start();
    let indent = &line[..line.len() - rest.len()];
    let after = rest.strip_prefix('>')?;
    Some((indent, after.strip_prefix(' ').unwrap_or(after)))
}

fn parse_alert_marker(
    marker: &str,
    line: usize,
) -> Result<(&'static str, &'static str), PreprocessError> {
    let name = marker
        .strip_prefix("[!")
        .and_then(|m| m.strip_suffix(']'))
        .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphabetic()));
    let Some(name) = name else {
        return Err(PreprocessError::at(
            line,
            format!("malformed alert marker `{marker}`; the marker must stand alone on the first `>` line, for example `> [!NOTE]`"),
        ));
    };
    ALERTS
        .iter()
        .find(|(m, _, _)| m.eq_ignore_ascii_case(name))
        .map(|&(_, class, label)| (class, label))
        .ok_or_else(|| {
            PreprocessError::at(
                line,
                format!(
                    "unknown alert type `[!{name}]`; use NOTE, TIP, IMPORTANT, WARNING or CAUTION"
                ),
            )
        })
}

// ---------------------------------------------------------------------------------------------
// Marker

/// Removes the `<!-- doc: ... -->` marker (the first non-blank line, when it is one).
fn strip_marker(content: &str) -> String {
    let lines: Vec<&str> = content.split('\n').collect();
    let first = lines.iter().position(|l| !l.trim().is_empty());
    let is_marker = |l: &str| {
        let t = l.trim().trim_start_matches('\u{feff}');
        t.strip_prefix("<!--")
            .is_some_and(|rest| rest.trim_start().starts_with("doc:") && t.ends_with("-->"))
    };
    match first {
        Some(idx) if lines.get(idx).is_some_and(|l| is_marker(l)) => lines
            .iter()
            .enumerate()
            .filter(|(n, _)| *n != idx)
            .map(|(_, l)| *l)
            .collect::<Vec<_>>()
            .join("\n"),
        _ => content.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn no_dirs(_: &str) -> bool {
        false
    }

    fn rewrite(content: &str, dir: &str) -> Result<String, PreprocessError> {
        rewrite_chapter(content, dir, &no_dirs)
    }

    fn book_input(path: &str, content: &str) -> String {
        json!([
            {"root": "/repo", "renderer": "html"},
            {"items": [{"Chapter": {
                "name": "T", "content": content, "number": [1],
                "sub_items": [], "path": path, "source_path": path, "parent_names": []
            }}]}
        ])
        .to_string()
    }

    /// The error of a result that must have failed.
    fn failure<T: fmt::Debug>(r: Result<T, PreprocessError>) -> Result<PreprocessError, String> {
        match r {
            Err(e) => Ok(e),
            Ok(v) => Err(format!("expected failure, got {v:?}")),
        }
    }

    fn first_content(output: &str) -> Result<String, Box<dyn std::error::Error>> {
        let book: Value = serde_json::from_str(output)?;
        book.pointer("/items/0/Chapter/content")
            .and_then(Value::as_str)
            .map(String::from)
            .ok_or_else(|| "no chapter content".into())
    }

    #[test]
    fn supports_html_only() {
        assert!(supports("html"));
        assert!(!supports("markdown"));
        assert!(!supports("linkcheck"));
    }

    // Links

    #[test]
    fn outside_link_becomes_github_blob_url() -> TestResult {
        let out = rewrite("See [arch](../ARCHITECTURE.md).", "")?;
        assert_eq!(
            out,
            "See [arch](https://github.com/path-warden/pathwarden/blob/main/ARCHITECTURE.md)."
        );
        Ok(())
    }

    #[test]
    fn outside_link_resolves_from_nested_chapter_and_keeps_fragment() -> TestResult {
        let out = rewrite(
            "[c](../../../deploy/helm/x/README.md#install) and ![i](../../../images/a.png)",
            "installation/helm",
        )?;
        assert_eq!(
            out,
            "[c](https://github.com/path-warden/pathwarden/blob/main/deploy/helm/x/README.md#install) and ![i](https://github.com/path-warden/pathwarden/blob/main/images/a.png)"
        );
        Ok(())
    }

    #[test]
    fn outside_directory_link_uses_tree() -> TestResult {
        let is_dir = |p: &str| p == "deploy/systemd";
        let out = rewrite_chapter("[d](../deploy/systemd) [e](../deploy/docker/)", "", &is_dir)?;
        assert_eq!(
            out,
            "[d](https://github.com/path-warden/pathwarden/tree/main/deploy/systemd) [e](https://github.com/path-warden/pathwarden/tree/main/deploy/docker)"
        );
        Ok(())
    }

    #[test]
    fn inside_absolute_and_anchor_links_are_untouched() -> TestResult {
        let src = "[a](other.md#x) [b](../core-concepts/index.md) [c](https://example.com/../x) [d](#frag) [e](mailto:a@b.c) [f](/abs) ![g](assets/a.png)";
        assert_eq!(rewrite(src, "installation")?, src);
        Ok(())
    }

    #[test]
    fn angle_bracket_title_and_reference_definitions_are_rewritten() -> TestResult {
        let out = rewrite(
            "[a](<../README.md#top> \"t\")\n\n[ref]: ../SECURITY.md \"title\"\n",
            "",
        )?;
        assert_eq!(
            out,
            "[a](<https://github.com/path-warden/pathwarden/blob/main/README.md#top> \"t\")\n\n[ref]: https://github.com/path-warden/pathwarden/blob/main/SECURITY.md \"title\"\n"
        );
        Ok(())
    }

    #[test]
    fn links_in_fences_and_code_spans_are_untouched() -> TestResult {
        let src = "`[a](../README.md)` text\n\n```md\n[a](../README.md)\n```\n\n[b](../README.md)";
        let out = rewrite(src, "")?;
        assert!(out.contains("`[a](../README.md)`"));
        assert!(out.contains("```md\n[a](../README.md)\n```"));
        assert!(out.ends_with("[b](https://github.com/path-warden/pathwarden/blob/main/README.md)"));
        Ok(())
    }

    #[test]
    fn link_above_repository_root_fails_with_line() -> TestResult {
        let e = failure(rewrite("ok\n[a](../../../x.md)", ""))?;
        assert_eq!(e.line, Some(2));
        assert!(e.message.contains("above the repository root"), "{e}");
        Ok(())
    }

    // Alerts

    #[test]
    fn alert_becomes_pw_alert_div_with_label_and_markdown_body() -> TestResult {
        let out = rewrite(
            "Before\n\n> [!WARNING]\n> Do **not** do this.\n>\n> - item\n\nAfter",
            "",
        )?;
        assert_eq!(
            out,
            "Before\n\n<div class=\"pw-alert pw-alert-warning\">\n\n<p class=\"pw-alert-title\">Warning</p>\n\nDo **not** do this.\n\n- item\n\n</div>\n\nAfter"
        );
        Ok(())
    }

    #[test]
    fn every_alert_type_is_supported_case_insensitively() -> TestResult {
        for (marker, class, label) in [
            ("NOTE", "note", "Note"),
            ("tip", "tip", "Tip"),
            ("Important", "important", "Important"),
            ("WARNING", "warning", "Warning"),
            ("CAUTION", "caution", "Caution"),
        ] {
            let out = rewrite(&format!("> [!{marker}]\n> body"), "")?;
            assert!(
                out.contains(&format!("pw-alert pw-alert-{class}\"")),
                "{out}"
            );
            assert!(out.contains(&format!(">{label}</p>")), "{out}");
        }
        Ok(())
    }

    #[test]
    fn plain_block_quotes_and_fenced_alerts_are_untouched() -> TestResult {
        let src = "> just a quote\n> more\n\n```md\n> [!NOTE]\n> shown literally\n```\n";
        assert_eq!(rewrite(src, "")?, src);
        Ok(())
    }

    #[test]
    fn alert_ends_at_first_line_without_quote_marker() -> TestResult {
        let out = rewrite("> [!TIP]\n> one\nlazy\n", "")?;
        assert_eq!(
            out,
            "<div class=\"pw-alert pw-alert-tip\">\n\n<p class=\"pw-alert-title\">Tip</p>\n\none\n\n</div>\n\nlazy\n"
        );
        Ok(())
    }

    #[test]
    fn alert_body_links_and_code_fences_survive() -> TestResult {
        let out = rewrite(
            "> [!NOTE]\n> see [a](../README.md)\n>\n> ```sh\n> echo hi\n> ```",
            "",
        )?;
        assert!(out.contains("blob/main/README.md"), "{out}");
        assert!(out.contains("```sh\necho hi\n```"), "{out}");
        Ok(())
    }

    #[test]
    fn unknown_alert_type_is_an_error() -> TestResult {
        let e = failure(rewrite("intro\n> [!DANGER]\n> body", ""))?;
        assert_eq!(e.line, Some(2));
        assert!(e.message.contains("unknown alert type `[!DANGER]`"), "{e}");
        Ok(())
    }

    #[test]
    fn malformed_and_empty_alerts_are_errors() {
        for src in [
            "> [!NOTE] same line text\n> body",
            "> [!NOTE]\n\ntext",
            "> [!NOTE]",
            "> [!]\n> x",
        ] {
            assert!(rewrite(src, "").is_err(), "{src:?} should fail");
        }
    }

    // Marker

    #[test]
    fn marker_line_is_stripped() -> TestResult {
        let out = rewrite(
            "<!-- doc: guide status=available -->\n# Title\n\nBody\n",
            "",
        )?;
        assert_eq!(out, "# Title\n\nBody\n");
        Ok(())
    }

    #[test]
    fn other_leading_comments_and_later_markers_are_kept() -> TestResult {
        let src = "<!-- note to self -->\n# Title\n<!-- doc: x -->\n";
        assert_eq!(rewrite(src, "")?, src);
        Ok(())
    }

    // Protocol

    #[test]
    fn nested_chapters_are_rewritten_relative_to_their_own_path() -> TestResult {
        let input = json!([
            {"root": "/repo"},
            {"items": [{"Chapter": {
                "name": "A", "content": "<!-- doc: x -->\n[x](../../README.md)", "path": "a/a.md",
                "sub_items": [{"Chapter": {
                    "name": "B", "content": "> [!NOTE]\n> hi", "path": "a/b.md", "sub_items": []
                }}]
            }}]}
        ])
        .to_string();
        let out: Value = serde_json::from_str(&preprocess(&input, &|_| false)?)?;
        assert_eq!(
            out.pointer("/items/0/Chapter/content")
                .and_then(Value::as_str),
            Some("[x](https://github.com/path-warden/pathwarden/blob/main/README.md)")
        );
        let nested = out
            .pointer("/items/0/Chapter/sub_items/0/Chapter/content")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(nested.contains("pw-alert-note"), "{nested}");
        Ok(())
    }

    #[test]
    fn chapter_directory_is_taken_from_its_path() -> TestResult {
        let out = preprocess(
            &book_input("a/b.md", "[o](../../README.md) [i](../x.md)"),
            &|_| false,
        )?;
        assert_eq!(
            first_content(&out)?,
            "[o](https://github.com/path-warden/pathwarden/blob/main/README.md) [i](../x.md)"
        );
        Ok(())
    }

    #[test]
    fn unknown_fields_and_other_items_pass_through() -> TestResult {
        let input = json!([
            {"root": "/repo"},
            {"items": [{"PartTitle": "P"}, "Separator", {"Chapter": {
                "name": "A", "content": "plain", "path": null, "extra": [1, 2], "sub_items": []
            }}], "flag": true}
        ])
        .to_string();
        let out: Value = serde_json::from_str(&preprocess(&input, &|_| false)?)?;
        assert_eq!(
            out,
            json!({"items": [{"PartTitle": "P"}, "Separator", {"Chapter": {
                "name": "A", "content": "plain", "path": null, "extra": [1, 2], "sub_items": []
            }}], "flag": true})
        );
        Ok(())
    }

    #[test]
    fn legacy_sections_key_is_handled() -> TestResult {
        let input = json!([
            {"root": "/repo"},
            {"sections": [{"Chapter": {
                "name": "A", "content": "> [!TIP]\n> hi", "path": "a.md", "sub_items": []
            }}]}
        ])
        .to_string();
        let out: Value = serde_json::from_str(&preprocess(&input, &|_| false)?)?;
        let content = out
            .pointer("/sections/0/Chapter/content")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(content.contains("pw-alert-tip"), "{content}");
        Ok(())
    }

    #[test]
    fn directory_check_uses_book_root() -> TestResult {
        let seen = std::cell::RefCell::new(Vec::new());
        let is_dir = |p: &Path| {
            seen.borrow_mut().push(p.to_path_buf());
            true
        };
        let out = preprocess(&book_input("a.md", "[d](../deploy)"), &is_dir)?;
        assert!(first_content(&out)?.contains("/tree/main/deploy"));
        assert_eq!(seen.borrow().as_slice(), [Path::new("/repo/deploy")]);
        Ok(())
    }

    #[test]
    fn failure_names_the_chapter_path() -> TestResult {
        let input = book_input("zero-trust-access/x.md", "> [!BOGUS]\n> hi");
        let e = failure(preprocess(&input, &|_| false))?;
        assert_eq!(e.chapter, "zero-trust-access/x.md");
        let text = e.to_string();
        assert!(text.starts_with("zero-trust-access/x.md:1: "), "{text}");
        Ok(())
    }

    #[test]
    fn malformed_input_is_rejected() {
        for input in ["", "{}", "[1]", "[{}, {}, {}]", "not json"] {
            assert!(preprocess(input, &|_| false).is_err(), "{input:?}");
        }
    }
}
