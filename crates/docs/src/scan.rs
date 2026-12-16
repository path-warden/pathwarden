//! A small purpose-built Markdown scanner: headings, links and fenced blocks.
//!
//! It is not a CommonMark parser. It understands exactly what the documentation checks need:
//!
//! * ATX headings (`# Title`). Setext headings (`Title` underlined with `===`) are not recognized.
//! * Inline links and images (`[t](x)`, `![alt](x)`, angle-bracket targets, titles), reference links
//!   (`[t][label]`, `[label][]`, `[label]`) and their definitions (`[label]: target "title"`).
//!   Autolinks (`<https://...>`) and raw HTML (`<a href>`, `<img src>`) are not scanned for links.
//! * Explicit HTML anchors: `id="x"` on any tag and `name="x"` on `<a>`, as link targets.
//! * Fenced code blocks with backtick or tilde fences of any length at any indentation (including
//!   inside block quotes). A closing fence must use the same character and be at least as long as
//!   the opener; an unterminated fence runs to the end of the file.
//! * HTML comments, single- or multi-line. Their content is invisible to every other scan.
//!
//! Limits, all single-line: link text, link destinations and inline code spans do not span lines.
//! Links inside fenced blocks, inline code spans and HTML comments are never reported.

use std::collections::HashMap;

/// An ATX heading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heading {
    /// 1 for `#` through 6 for `######`.
    pub level: u8,
    /// Plain text: inline links reduced to their text, code and emphasis markers removed.
    pub text: String,
    /// 1-based line number.
    pub line: usize,
}

/// A link or image, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The destination without its `#fragment`. Empty for in-page links (`#frag`) and drafts (`[t]()`).
    pub target: String,
    /// The part after the first `#`, or `None` when absent or empty.
    pub fragment: Option<String>,
    /// The link text (the alt text for images), exactly as written between the brackets.
    pub text: String,
    /// 1-based line number.
    pub line: usize,
    /// `true` for `![alt](src)`.
    pub is_image: bool,
    /// `true` when the destination came from a reference definition rather than from the link itself.
    pub reference: bool,
}

/// A reference definition, `[label]: target "title"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    /// The label as written.
    pub label: String,
    /// The destination without its `#fragment`.
    pub target: String,
    /// The part after the first `#`, or `None` when absent or empty.
    pub fragment: Option<String>,
    /// 1-based line number.
    pub line: usize,
}

/// A fenced code block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    /// The info string after the opening fence, trimmed.
    pub info: String,
    /// The lines between the fences, joined with `\n`, not re-indented.
    pub body: String,
    /// 1-based line number of the opening fence.
    pub line: usize,
    /// 1-based line number of the closing fence (the last line of the file when unterminated).
    pub end_line: usize,
}

/// An HTML comment outside fenced blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    /// The text between `<!--` and `-->`, trimmed.
    pub text: String,
    /// 1-based line of the `<!--`.
    pub line: usize,
}

/// Everything the scanner found in one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Document {
    pub headings: Vec<Heading>,
    pub links: Vec<Link>,
    pub definitions: Vec<Definition>,
    pub fences: Vec<Fence>,
    pub comments: Vec<Comment>,
    /// Explicit anchors written as HTML (`<a id="x"></a>`, `<h2 id="x">`, `<a name="x">`).
    pub html_anchors: Vec<String>,
}

impl Document {
    /// `true` when `line` is part of a fenced block (fence lines included).
    pub fn in_fence(&self, line: usize) -> bool {
        self.fences
            .iter()
            .any(|f| f.line <= line && line <= f.end_line)
    }
}

type Defs = HashMap<String, (String, usize)>;

/// One line outside fences, with HTML comments blanked to spaces (byte offsets are preserved).
struct Visible {
    no: usize,
    text: String,
}

struct OpenFence {
    ch: u8,
    len: usize,
    info: String,
    line: usize,
    body: Vec<String>,
}

/// Scans one Markdown file.
pub fn scan(source: &str) -> Document {
    let mut doc = Document::default();
    let mut visible: Vec<Visible> = Vec::new();
    let mut open: Option<OpenFence> = None;
    let mut in_comment = false;
    let mut pending = String::new();
    let mut pending_line = 0usize;
    let mut line_count = 0usize;

    for (idx, raw) in source.lines().enumerate() {
        let no = idx + 1;
        line_count = no;
        if let Some(fence) = open.as_mut() {
            if closes_fence(raw, fence.ch, fence.len) {
                if let Some(done) = open.take() {
                    doc.fences.push(Fence {
                        info: done.info,
                        body: done.body.join("\n"),
                        line: done.line,
                        end_line: no,
                    });
                }
            } else {
                fence.body.push(raw.to_string());
            }
            continue;
        }
        if !in_comment {
            if let Some((ch, len, info)) = opens_fence(raw) {
                open = Some(OpenFence {
                    ch,
                    len,
                    info,
                    line: no,
                    body: Vec::new(),
                });
                continue;
            }
        }
        let code = code_span_mask(raw);
        let mut out = String::with_capacity(raw.len());
        let mut rest_start = 0usize;
        while rest_start < raw.len() {
            let rest = &raw[rest_start..];
            if in_comment {
                if let Some(p) = rest.find("-->") {
                    pending.push_str(&rest[..p]);
                    doc.comments.push(Comment {
                        text: pending.trim().to_string(),
                        line: pending_line,
                    });
                    pending.clear();
                    in_comment = false;
                    out.push_str(&" ".repeat(p + 3));
                    rest_start += p + 3;
                } else {
                    pending.push_str(rest);
                    pending.push('\n');
                    out.push_str(&" ".repeat(rest.len()));
                    rest_start = raw.len();
                }
            } else {
                let found = find_outside_code(rest, "<!--", &code, rest_start);
                match found {
                    Some(p) => {
                        out.push_str(&rest[..p]);
                        out.push_str("    ");
                        in_comment = true;
                        pending.clear();
                        pending_line = no;
                        rest_start += p + 4;
                    }
                    None => {
                        out.push_str(rest);
                        rest_start = raw.len();
                    }
                }
            }
        }
        visible.push(Visible { no, text: out });
    }
    if let Some(done) = open.take() {
        doc.fences.push(Fence {
            info: done.info,
            body: done.body.join("\n"),
            line: done.line,
            end_line: line_count,
        });
    }
    if in_comment {
        doc.comments.push(Comment {
            text: pending.trim().to_string(),
            line: pending_line,
        });
    }

    // Pass 1: definitions, so that reference links can be resolved in pass 2.
    let mut defs: Defs = HashMap::new();
    let mut definition_lines: Vec<usize> = Vec::new();
    for v in &visible {
        if let Some((label, dest)) = parse_definition(&v.text) {
            let (target, fragment) = split_fragment(&dest);
            defs.entry(normalize_label(&label))
                .or_insert((dest.clone(), v.no));
            doc.definitions.push(Definition {
                label,
                target,
                fragment,
                line: v.no,
            });
            definition_lines.push(v.no);
        }
    }

    // Pass 2: headings and inline links.
    for v in &visible {
        if definition_lines.contains(&v.no) {
            continue;
        }
        let masked = mask_code_spans(&v.text);
        if let Some((level, content_start)) = atx_heading(&v.text) {
            let rest = &v.text[content_start..];
            let lead = rest.len() - rest.trim_start().len();
            let content = strip_closing_hashes(rest).trim_start();
            let from = content_start + lead;
            let masked_content = masked.get(from..from + content.len()).unwrap_or("");
            let text = plain_inline(content, masked_content, &defs)
                .trim()
                .to_string();
            doc.headings.push(Heading {
                level,
                text,
                line: v.no,
            });
        }
        collect_links(&v.text, &masked, v.no, &defs, &mut doc.links);
    }
    for v in &visible {
        collect_html_anchors(&mask_code_spans(&v.text), &mut doc.html_anchors);
    }
    doc
}

/// Finds `id="x"` on any tag and `name="x"` on `<a>` tags within one line.
fn collect_html_anchors(line: &str, out: &mut Vec<String>) {
    let mut rest = line;
    while let Some(open) = rest.find('<') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('>') else {
            return;
        };
        let tag = &after[..close];
        rest = &after[close + 1..];
        let name_end = tag.find(|c: char| c.is_whitespace()).unwrap_or(tag.len());
        let (name, attrs) = tag.split_at(name_end);
        if !name.starts_with(|c: char| c.is_ascii_alphabetic()) {
            continue;
        }
        let is_anchor_tag = name.eq_ignore_ascii_case("a");
        for (attr, value) in attributes(attrs) {
            if attr == "id" || (attr == "name" && is_anchor_tag) {
                out.push(value);
            }
        }
    }
}

/// Parses `key="value"` / `key='value'` pairs; keys are lowercased.
fn attributes(attrs: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = attrs.trim_start();
    while let Some(eq) = rest.find('=') {
        let key = rest[..eq]
            .trim()
            .rsplit(char::is_whitespace)
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let value_part = rest[eq + 1..].trim_start();
        let Some(quote) = value_part
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')
        else {
            rest = value_part;
            continue;
        };
        let inner = &value_part[1..];
        let Some(end) = inner.find(quote) else {
            return out;
        };
        out.push((key, inner[..end].to_string()));
        rest = inner[end + 1..].trim_start();
    }
    out
}

/// Heading text reduced to what a renderer shows: used for slugs and for matching titles.
pub fn heading_plain_text(content: &str) -> String {
    let masked = mask_code_spans(content);
    plain_inline(content, &masked, &Defs::new())
        .trim()
        .to_string()
}

fn closes_fence(raw: &str, ch: u8, len: usize) -> bool {
    let line = strip_block_prefix(raw);
    let run = line.bytes().take_while(|b| *b == ch).count();
    run >= len && line[run..].trim().is_empty()
}

fn opens_fence(raw: &str) -> Option<(u8, usize, String)> {
    let line = strip_block_prefix(raw);
    let first = *line.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let run = line.bytes().take_while(|b| *b == first).count();
    if run < 3 {
        return None;
    }
    let info = line[run..].trim();
    if first == b'`' && info.contains('`') {
        return None;
    }
    Some((first, run, info.to_string()))
}

/// Removes leading whitespace and block-quote markers so fences inside quotes and lists are found.
fn strip_block_prefix(raw: &str) -> &str {
    let mut s = raw.trim_start();
    while let Some(rest) = s.strip_prefix('>') {
        s = rest.trim_start();
    }
    s
}

fn find_outside_code(rest: &str, needle: &str, code: &[bool], base: usize) -> Option<usize> {
    let mut from = 0usize;
    while let Some(p) = rest[from..].find(needle) {
        let abs = from + p;
        if !code.get(base + abs).copied().unwrap_or(false) {
            return Some(abs);
        }
        from = abs + 1;
        while from < rest.len() && !rest.is_char_boundary(from) {
            from += 1;
        }
    }
    None
}

/// Per-byte flags: `true` inside an inline code span (backticks included).
fn code_span_mask(line: &str) -> Vec<bool> {
    let b = line.as_bytes();
    let mut mask = vec![false; b.len()];
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] != b'`' {
            i += 1;
            continue;
        }
        let start = i;
        let n = b[i..].iter().take_while(|c| **c == b'`').count();
        i += n;
        let mut j = i;
        let mut close = None;
        while j < b.len() {
            if b[j] == b'`' {
                let m = b[j..].iter().take_while(|c| **c == b'`').count();
                if m == n {
                    close = Some(j + m);
                    break;
                }
                j += m;
            } else {
                j += 1;
            }
        }
        if let Some(end) = close {
            for flag in mask.iter_mut().take(end).skip(start) {
                *flag = true;
            }
            i = end;
        }
    }
    mask
}

/// Replaces inline code spans with spaces, keeping byte offsets.
fn mask_code_spans(line: &str) -> String {
    let mask = code_span_mask(line);
    let bytes: Vec<u8> = line
        .bytes()
        .zip(mask.iter())
        .map(|(c, in_code)| if *in_code { b' ' } else { c })
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Returns the heading level and the byte offset where its content starts.
fn atx_heading(line: &str) -> Option<(u8, usize)> {
    let indent = line.bytes().take_while(|b| *b == b' ').count();
    if indent > 3 {
        return None;
    }
    let rest = &line[indent..];
    let hashes = rest.bytes().take_while(|b| *b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let after = &rest[hashes..];
    if !(after.is_empty() || after.starts_with(' ') || after.starts_with('\t')) {
        return None;
    }
    Some((u8::try_from(hashes).ok()?, indent + hashes))
}

fn strip_closing_hashes(content: &str) -> &str {
    let trimmed = content.trim_end();
    let without = trimmed.trim_end_matches('#');
    if without.len() == trimmed.len() {
        return trimmed;
    }
    if without.is_empty() || without.ends_with(' ') || without.ends_with('\t') {
        return without.trim_end();
    }
    trimmed
}

fn normalize_label(label: &str) -> String {
    label
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn split_fragment(dest: &str) -> (String, Option<String>) {
    match dest.split_once('#') {
        Some((t, f)) if !f.is_empty() => (t.to_string(), Some(f.to_string())),
        Some((t, _)) => (t.to_string(), None),
        None => (dest.to_string(), None),
    }
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(n) = chars.peek() {
                if n.is_ascii_punctuation() {
                    out.push(*n);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

/// Parses `[label]: dest "title"` at the start of a line. Returns the label and the destination.
fn parse_definition(line: &str) -> Option<(String, String)> {
    let indent = line.bytes().take_while(|b| *b == b' ').count();
    if indent > 3 {
        return None;
    }
    let rest = &line[indent..];
    if !rest.starts_with('[') {
        return None;
    }
    let b = rest.as_bytes();
    let mut i = 1usize;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'[' => return None,
            b']' => break,
            _ => i += 1,
        }
    }
    if i >= b.len() || b[i] != b']' || b.get(i + 1) != Some(&b':') {
        return None;
    }
    let label = rest[1..i].trim().to_string();
    if label.is_empty() || label.starts_with('^') {
        return None;
    }
    let after = rest[i + 2..].trim_start();
    if after.is_empty() {
        return None;
    }
    let (dest, tail) = if let Some(inner) = after.strip_prefix('<') {
        let close = inner.find('>')?;
        (inner[..close].to_string(), &inner[close + 1..])
    } else {
        let end = after.find(char::is_whitespace).unwrap_or(after.len());
        (after[..end].to_string(), &after[end..])
    };
    let tail = tail.trim();
    if !(tail.is_empty() || is_title(tail)) {
        return None;
    }
    Some((label, unescape(&dest)))
}

fn is_title(s: &str) -> bool {
    let b = s.as_bytes();
    match (b.first(), b.last()) {
        (Some(b'"'), Some(b'"')) | (Some(b'\''), Some(b'\'')) | (Some(b'('), Some(b')')) => {
            b.len() >= 2
        }
        _ => false,
    }
}

/// A link or image found by the inline scanner, as byte offsets into the scanned line.
struct Span {
    /// Offset of the opening `[`.
    open: usize,
    /// Offset just after the closing `]`.
    text_end: usize,
    /// Offset just after the whole construct.
    end: usize,
    image: bool,
    dest: String,
    reference: bool,
}

/// Finds top-level links and images in `m` (a line with code spans blanked).
fn find_spans(m: &str, defs: &Defs) -> Vec<Span> {
    let b = m.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'[' => {
                let image = i > 0 && b[i - 1] == b'!' && !(i > 1 && b[i - 2] == b'\\');
                let Some(close) = find_close(b, i) else {
                    i += 1;
                    continue;
                };
                let text = &m[i + 1..close];
                match parse_after(m, close + 1, defs, text) {
                    Some((dest, end, reference)) => {
                        spans.push(Span {
                            open: i,
                            text_end: close + 1,
                            end,
                            image,
                            dest,
                            reference,
                        });
                        i = end;
                    }
                    None => i += 1,
                }
            }
            _ => i += 1,
        }
    }
    spans
}

fn find_close(b: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = open;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 1,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// After `]`: returns the destination, the end offset and whether it came from a definition.
fn parse_after(m: &str, p: usize, defs: &Defs, text: &str) -> Option<(String, usize, bool)> {
    let b = m.as_bytes();
    match b.get(p) {
        Some(b'(') => parse_inline_dest(m, p + 1).map(|(dest, end)| (dest, end, false)),
        Some(b'[') => {
            let mut j = p + 1;
            while j < b.len() && b[j] != b']' {
                if b[j] == b'[' {
                    return None;
                }
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            if j >= b.len() {
                return None;
            }
            let label = &m[p + 1..j];
            let key = if label.trim().is_empty() {
                normalize_label(text)
            } else {
                normalize_label(label)
            };
            defs.get(&key)
                .map(|(dest, _)| (unescape(dest), j + 1, true))
        }
        _ => defs
            .get(&normalize_label(text))
            .map(|(dest, _)| (unescape(dest), p, true)),
    }
}

/// Parses `dest "title")` after the opening parenthesis; returns the destination and the offset
/// just after the closing parenthesis.
fn parse_inline_dest(m: &str, start: usize) -> Option<(String, usize)> {
    let b = m.as_bytes();
    let mut i = start;
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    let dest;
    if b.get(i) == Some(&b'<') {
        let mut j = i + 1;
        while j < b.len() && b[j] != b'>' {
            j += if b[j] == b'\\' { 2 } else { 1 };
        }
        if j >= b.len() {
            return None;
        }
        dest = unescape(&m[i + 1..j]);
        i = j + 1;
    } else {
        let mut depth = 0usize;
        let mut j = i;
        while j < b.len() {
            match b[j] {
                b'\\' => j += 1,
                b'(' => depth += 1,
                b')' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                b' ' | b'\t' => break,
                _ => {}
            }
            j += 1;
        }
        let j = j.min(b.len());
        dest = unescape(&m[i..j]);
        i = j;
    }
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    if b.get(i) == Some(&b')') {
        return Some((dest, i + 1));
    }
    let closer = match b.get(i)? {
        b'"' => b'"',
        b'\'' => b'\'',
        b'(' => b')',
        _ => return None,
    };
    let mut j = i + 1;
    while j < b.len() && b[j] != closer {
        j += if b[j] == b'\\' { 2 } else { 1 };
    }
    if j >= b.len() {
        return None;
    }
    i = j + 1;
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    if b.get(i) == Some(&b')') {
        Some((dest, i + 1))
    } else {
        None
    }
}

fn collect_links(orig: &str, masked: &str, line: usize, defs: &Defs, out: &mut Vec<Link>) {
    for span in find_spans(masked, defs) {
        let text = &orig[span.open + 1..span.text_end - 1];
        let (target, fragment) = split_fragment(&span.dest);
        out.push(Link {
            target,
            fragment,
            text: text.to_string(),
            line,
            is_image: span.image,
            reference: span.reference,
        });
        collect_links(
            text,
            &masked[span.open + 1..span.text_end - 1],
            line,
            defs,
            out,
        );
    }
}

/// Reduces inline Markdown to the text a renderer would show.
fn plain_inline(orig: &str, masked: &str, defs: &Defs) -> String {
    let mut out = String::new();
    let mut pos = 0usize;
    for span in find_spans(masked, defs) {
        let lead = if span.image { span.open - 1 } else { span.open };
        if lead >= pos {
            out.push_str(&strip_markup(&orig[pos..lead]));
        }
        out.push_str(&plain_inline(
            &orig[span.open + 1..span.text_end - 1],
            &masked[span.open + 1..span.text_end - 1],
            defs,
        ));
        pos = span.end;
    }
    if pos <= orig.len() {
        out.push_str(&strip_markup(&orig[pos..]));
    }
    out
}

fn strip_markup(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some(n) if n.is_ascii_punctuation() => {
                    out.push(*n);
                    chars.next();
                }
                _ => out.push(c),
            },
            '`' | '*' => {}
            '<' => {
                let looks_like_tag =
                    matches!(chars.peek(), Some(n) if n.is_ascii_alphabetic() || *n == '/');
                if looks_like_tag {
                    let mut tag = String::from("<");
                    let mut closed = false;
                    for t in chars.by_ref() {
                        tag.push(t);
                        if t == '>' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        out.push_str(&tag);
                    }
                } else {
                    out.push(c);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    type R = Result<(), String>;

    fn at<T>(items: &[T], index: usize) -> Result<&T, String> {
        items
            .get(index)
            .ok_or_else(|| format!("no item at index {index} (len {})", items.len()))
    }

    #[test]
    fn headings_levels_text_and_lines() -> R {
        let doc = scan("# One\n\ntext\n## Two ##\n###### Six\n####### seven\n#hash\n    # indented code\n   ### three spaces\n");
        let got: Vec<(u8, &str, usize)> = doc
            .headings
            .iter()
            .map(|h| (h.level, h.text.as_str(), h.line))
            .collect();
        assert_eq!(
            got,
            [
                (1, "One", 1),
                (2, "Two", 4),
                (6, "Six", 5),
                (3, "three spaces", 9)
            ]
        );
        Ok(())
    }

    #[test]
    fn heading_with_markup_is_reduced_to_plain_text() -> R {
        let doc = scan("## The `code` and *emphasis* [link](x.md) end\n## ![img alt](a.png) title\n## Escaped \\* star <b>tag</b>\n");
        assert_eq!(at(&doc.headings, 0)?.text, "The code and emphasis link end");
        assert_eq!(at(&doc.headings, 1)?.text, "img alt title");
        assert_eq!(at(&doc.headings, 2)?.text, "Escaped * star tag");
        Ok(())
    }

    #[test]
    fn empty_heading_and_closing_hash_only() -> R {
        let doc = scan("#\n## \n### C#\n#### x #\n");
        let got: Vec<&str> = doc.headings.iter().map(|h| h.text.as_str()).collect();
        assert_eq!(got, ["", "", "C#", "x"]);
        Ok(())
    }

    #[test]
    fn inline_links_images_and_fragments() -> R {
        let doc =
            scan("See [guide](a/b.md#top) and ![logo](img.png) and [self](#frag) and [draft]().\n");
        assert_eq!(doc.links.len(), 4);
        let guide = at(&doc.links, 0)?;
        assert_eq!(
            (
                guide.target.as_str(),
                guide.fragment.as_deref(),
                guide.text.as_str()
            ),
            ("a/b.md", Some("top"), "guide")
        );
        assert!(!guide.is_image && !guide.reference);
        assert_eq!(guide.line, 1);
        let logo = at(&doc.links, 1)?;
        assert!(logo.is_image);
        assert_eq!(
            (logo.target.as_str(), logo.text.as_str()),
            ("img.png", "logo")
        );
        let own = at(&doc.links, 2)?;
        assert_eq!(
            (own.target.as_str(), own.fragment.as_deref()),
            ("", Some("frag"))
        );
        assert_eq!(at(&doc.links, 3)?.target, "");
        Ok(())
    }

    #[test]
    fn empty_fragment_is_none() -> R {
        let doc = scan("[a](x.md#)\n");
        let link = at(&doc.links, 0)?;
        assert_eq!(
            (link.target.as_str(), link.fragment.as_deref()),
            ("x.md", None)
        );
        Ok(())
    }

    #[test]
    fn titled_and_angle_bracket_links() -> R {
        let doc = scan("[a](x.md \"The title\") [b](<my file.md> 'single') [c](<y.md#sec>) [d](z.md (paren title))\n");
        let got: Vec<(&str, Option<&str>)> = doc
            .links
            .iter()
            .map(|l| (l.target.as_str(), l.fragment.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("x.md", None),
                ("my file.md", None),
                ("y.md", Some("sec")),
                ("z.md", None)
            ]
        );
        Ok(())
    }

    #[test]
    fn parentheses_in_targets_balance() -> R {
        let doc = scan("[a](x_(1).md) and [b](y.md)\n");
        assert_eq!(at(&doc.links, 0)?.target, "x_(1).md");
        assert_eq!(at(&doc.links, 1)?.target, "y.md");
        Ok(())
    }

    #[test]
    fn malformed_links_are_ignored() {
        let doc =
            scan("[a](unclosed.md\n[b] (spaced.md)\n[c]\n- [ ] task\n- [x] done\n[^1] footnote\n");
        assert!(doc.links.is_empty(), "{:?}", doc.links);
    }

    #[test]
    fn reference_links_resolve_through_definitions() -> R {
        let src = "Use [the guide][g], [G][] and [g] or [other][missing].\n\n[g]: guide.md#intro \"Title\"\n[unused]: <spaced name.md>\n";
        let doc = scan(src);
        let got: Vec<(&str, Option<&str>, &str, bool)> = doc
            .links
            .iter()
            .map(|l| {
                (
                    l.target.as_str(),
                    l.fragment.as_deref(),
                    l.text.as_str(),
                    l.reference,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("guide.md", Some("intro"), "the guide", true),
                ("guide.md", Some("intro"), "G", true),
                ("guide.md", Some("intro"), "g", true),
            ]
        );
        let defs: Vec<(&str, &str, usize)> = doc
            .definitions
            .iter()
            .map(|d| (d.label.as_str(), d.target.as_str(), d.line))
            .collect();
        assert_eq!(
            defs,
            [("g", "guide.md", 3), ("unused", "spaced name.md", 4)]
        );
        assert!(at(&doc.links, 0)?.line == 1);
        Ok(())
    }

    #[test]
    fn definition_lines_are_not_reported_as_links() {
        let doc = scan("[a]: x.md\n[b]: y.md \"t\"\n");
        assert!(doc.links.is_empty());
        assert_eq!(doc.definitions.len(), 2);
    }

    #[test]
    fn footnote_definitions_are_not_link_definitions() {
        let doc = scan("[^1]: a note\n");
        assert!(doc.definitions.is_empty());
    }

    #[test]
    fn image_inside_link_reports_both() -> R {
        let doc = scan("[![badge](b.svg)](https://x.example/)\n");
        assert_eq!(doc.links.len(), 2);
        let outer = at(&doc.links, 0)?;
        assert!(!outer.is_image);
        assert_eq!(outer.target, "https://x.example/");
        assert_eq!(outer.text, "![badge](b.svg)");
        let inner = at(&doc.links, 1)?;
        assert!(inner.is_image);
        assert_eq!(
            (inner.target.as_str(), inner.text.as_str()),
            ("b.svg", "badge")
        );
        Ok(())
    }

    #[test]
    fn links_in_code_spans_are_skipped() -> R {
        let doc = scan("`[a](x.md)` and ``[b](`y.md`)`` and [c](z.md) and `unclosed [d](w.md)\n");
        let got: Vec<&str> = doc.links.iter().map(|l| l.target.as_str()).collect();
        assert_eq!(got, ["z.md", "w.md"]);
        Ok(())
    }

    #[test]
    fn code_in_link_text_is_kept_in_text() -> R {
        let doc = scan("[`pathwardctl` guide](x.md)\n");
        assert_eq!(at(&doc.links, 0)?.text, "`pathwardctl` guide");
        Ok(())
    }

    #[test]
    fn fenced_blocks_hide_links_and_headings() -> R {
        let src = "# Real\n```sh\n# not a heading\n[x](nope.md)\n```\nafter [y](yes.md)\n";
        let doc = scan(src);
        assert_eq!(doc.headings.len(), 1);
        assert_eq!(doc.links.len(), 1);
        assert_eq!(at(&doc.links, 0)?.target, "yes.md");
        let fence = at(&doc.fences, 0)?;
        assert_eq!(
            (fence.info.as_str(), fence.line, fence.end_line),
            ("sh", 2, 5)
        );
        assert_eq!(fence.body, "# not a heading\n[x](nope.md)");
        Ok(())
    }

    #[test]
    fn longer_fence_is_not_closed_by_a_shorter_one() -> R {
        let src = "````md\n```sh\ninner [x](a.md)\n```\n````\n[out](b.md)\n";
        let doc = scan(src);
        assert_eq!(doc.fences.len(), 1);
        let fence = at(&doc.fences, 0)?;
        assert_eq!(fence.body, "```sh\ninner [x](a.md)\n```");
        assert_eq!((fence.line, fence.end_line), (1, 5));
        assert_eq!(doc.links.len(), 1);
        assert_eq!(at(&doc.links, 0)?.line, 6);
        Ok(())
    }

    #[test]
    fn tilde_fences_and_mixed_characters() -> R {
        let src = "~~~text\n```\nstill inside\n~~~\n[a](a.md)\n";
        let doc = scan(src);
        assert_eq!(doc.fences.len(), 1);
        assert_eq!(at(&doc.fences, 0)?.body, "```\nstill inside");
        assert_eq!(doc.links.len(), 1);
        Ok(())
    }

    #[test]
    fn closing_fence_may_be_longer_but_not_carry_text() -> R {
        let src = "```\na\n``` not a close\n`````\n[x](x.md)\n";
        let doc = scan(src);
        let fence = at(&doc.fences, 0)?;
        assert_eq!(fence.body, "a\n``` not a close");
        assert_eq!(fence.end_line, 4);
        assert_eq!(doc.links.len(), 1);
        Ok(())
    }

    #[test]
    fn unterminated_fence_runs_to_end_of_file() -> R {
        let doc = scan("text\n```sh\nls\n[x](a.md)\n");
        let fence = at(&doc.fences, 0)?;
        assert_eq!((fence.line, fence.end_line), (2, 4));
        assert!(doc.links.is_empty());
        Ok(())
    }

    #[test]
    fn indented_and_quoted_fences_are_recognized() -> R {
        let src =
            "- item\n\n    ```sh\n    [x](a.md)\n    ```\n> ```\n> [y](b.md)\n> ```\n[z](c.md)\n";
        let doc = scan(src);
        assert_eq!(doc.fences.len(), 2);
        assert_eq!(doc.links.len(), 1);
        assert_eq!(at(&doc.links, 0)?.target, "c.md");
        Ok(())
    }

    #[test]
    fn backtick_fence_info_may_not_contain_backticks() {
        let doc = scan("```code``` is inline [x](a.md)\n");
        assert!(doc.fences.is_empty());
        assert_eq!(doc.links.len(), 1);
    }

    #[test]
    fn fence_info_string_is_trimmed() -> R {
        let doc = scan("```  sh,no-check  \nx\n```\n");
        assert_eq!(at(&doc.fences, 0)?.info, "sh,no-check");
        Ok(())
    }

    #[test]
    fn in_fence_covers_fence_lines() {
        let doc = scan("a\n```\nb\n```\nc\n");
        assert!(!doc.in_fence(1));
        assert!(doc.in_fence(2));
        assert!(doc.in_fence(3));
        assert!(doc.in_fence(4));
        assert!(!doc.in_fence(5));
    }

    #[test]
    fn html_comments_hide_content_and_are_reported() -> R {
        let src = "<!-- doc: guide -->\n# T\n<!-- [x](a.md)\n## hidden\n-->\n[y](b.md) <!-- [z](c.md) --> [w](d.md)\n`<!-- not a comment -->` [v](e.md)\n";
        let doc = scan(src);
        let targets: Vec<&str> = doc.links.iter().map(|l| l.target.as_str()).collect();
        assert_eq!(targets, ["b.md", "d.md", "e.md"]);
        assert_eq!(doc.headings.len(), 1);
        let comments: Vec<(&str, usize)> = doc
            .comments
            .iter()
            .map(|c| (c.text.as_str(), c.line))
            .collect();
        assert_eq!(comments.len(), 3);
        assert_eq!(*at(&comments, 0)?, ("doc: guide", 1));
        assert_eq!(at(&comments, 1)?.1, 3);
        assert_eq!(*at(&comments, 2)?, ("[z](c.md)", 6));
        Ok(())
    }

    #[test]
    fn fence_markers_inside_comments_do_not_open_fences() {
        let doc = scan("<!--\n```\n-->\n[a](a.md)\n");
        assert!(doc.fences.is_empty());
        assert_eq!(doc.links.len(), 1);
    }

    #[test]
    fn unicode_text_around_links_keeps_offsets_valid() -> R {
        let doc = scan("日本語 [テキスト](ページ.md#節) é `コード` [b](b.md)\n");
        assert_eq!(doc.links.len(), 2);
        let first = at(&doc.links, 0)?;
        assert_eq!(
            (
                first.target.as_str(),
                first.fragment.as_deref(),
                first.text.as_str()
            ),
            ("ページ.md", Some("節"), "テキスト")
        );
        assert_eq!(at(&doc.links, 1)?.target, "b.md");
        Ok(())
    }

    #[test]
    fn escaped_brackets_are_not_links() {
        let doc = scan("\\[a](x.md) and [b\\](y.md) and [c](z.md)\n");
        let got: Vec<&str> = doc.links.iter().map(|l| l.target.as_str()).collect();
        assert_eq!(got, ["z.md"]);
    }

    #[test]
    fn links_in_headings_and_tables_are_found() -> R {
        let doc = scan("## See [x](x.md)\n| a | b |\n|---|---|\n| [c](c.md) | ![d](d.png) |\n");
        assert_eq!(doc.links.len(), 3);
        assert_eq!(at(&doc.links, 0)?.line, 1);
        assert_eq!(at(&doc.links, 1)?.line, 4);
        assert!(at(&doc.links, 2)?.is_image);
        Ok(())
    }

    #[test]
    fn explicit_html_anchors_are_collected() {
        let src = "<a id=\"d02\"></a>\n### D02\n<a name='old'>x</a> <h2 ID=\"big\" class=\"c\">T</h2> <p name=\"no\">\n`<a id=\"code\">`\n```\n<a id=\"fenced\">\n```\n<!-- <a id=\"commented\"> -->\n<span data-id=\"no\"> <a href=\"x\">\n";
        let doc = scan(src);
        assert_eq!(
            doc.html_anchors,
            ["d02", "old", "big"],
            "{:?}",
            doc.html_anchors
        );
    }

    #[test]
    fn heading_plain_text_is_exposed() {
        assert_eq!(heading_plain_text("Use `x` [here](a.md)"), "Use x here");
    }

    #[test]
    fn crlf_line_endings_are_handled() -> R {
        let doc = scan("# T\r\n[a](a.md)\r\n```\r\nx\r\n```\r\n");
        assert_eq!(at(&doc.headings, 0)?.text, "T");
        assert_eq!(at(&doc.links, 0)?.target, "a.md");
        assert_eq!(doc.fences.len(), 1);
        Ok(())
    }
}
