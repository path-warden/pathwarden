//! Command lines that the documentation shows (REQ-405).
//!
//! The Markdown scanner finds the fenced shell blocks; this module turns each block into the
//! commands of one program, with prompts, continuations, pipes and redirects handled, and with
//! `<placeholder>` and `$VAR` replaced by `x` so a parser can check the shape of the command.

use std::path::Path;

use crate::ctx::{DiskSource, FileSource};
use crate::files::list_files;
use crate::report::Error;

/// One command line found in a documentation page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocCommand {
    pub file: String,
    /// 1-based line of the first physical line of the command.
    pub line: usize,
    /// The words of the command, starting with the program name (even when the page used a path).
    /// Empty when `problem` is set.
    pub argv: Vec<String>,
    /// Set when the line mentions the program but cannot be parsed statically.
    pub problem: Option<String>,
}

/// What a scan found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extraction {
    pub commands: Vec<DocCommand>,
    /// Shell blocks that were skipped because their info string contains `no-check`.
    pub skipped_blocks: usize,
}

/// Fence languages whose blocks are read as shell.
const SHELL_LANGUAGES: [&str; 5] = ["sh", "bash", "shell", "console", "zsh"];
/// Words that may precede a command without changing which program runs.
const LEADING_WORDS: [&str; 8] = ["sudo", "do", "then", "else", "if", "while", "until", "!"];

/// Extracts the commands of `program` from one Markdown source.
pub fn extract_commands(file: &str, source: &str, program: &str) -> Extraction {
    let mut found = Extraction::default();
    for fence in &crate::scan::scan(source).fences {
        let language = fence
            .info
            .split(|c: char| c == ',' || c == '{' || c.is_whitespace())
            .next()
            .unwrap_or("");
        if !SHELL_LANGUAGES.contains(&language) {
            continue;
        }
        if fence.info.contains("no-check") {
            found.skipped_blocks += 1;
            continue;
        }
        extract_block(file, fence, language == "console", program, &mut found.commands);
    }
    found
}

fn extract_block(
    file: &str,
    fence: &crate::scan::Fence,
    console: bool,
    program: &str,
    out: &mut Vec<DocCommand>,
) {
    let lines: Vec<&str> = fence.body.split('\n').collect();
    let mut heredoc_end: Option<String> = None;
    let mut i = 0;
    while let Some(raw) = lines.get(i) {
        let line_no = fence.line + 1 + i;
        i += 1;
        if let Some(end) = &heredoc_end {
            if raw.trim() == end {
                heredoc_end = None;
            }
            continue;
        }
        let trimmed = raw.trim_start();
        let start = match trimmed.strip_prefix("$ ") {
            Some(rest) => rest,
            None if console => continue,
            None => trimmed,
        };
        if start.trim().is_empty() || start.starts_with('#') {
            continue;
        }
        let mut buffer = start.to_string();
        let lexed = loop {
            let continued = buffer.trim_end().ends_with('\\');
            if continued {
                buffer = buffer.trim_end().trim_end_matches('\\').to_string();
            }
            let attempt = if continued { Err(LexError::Unterminated) } else { lex(&buffer) };
            match (attempt, lines.get(i)) {
                (Ok(lexed), _) => break Some(lexed),
                (Err(_), Some(next)) => {
                    let next = next.trim_start();
                    let next = if console { next.strip_prefix("> ").unwrap_or(next) } else { next };
                    buffer.push(' ');
                    buffer.push_str(next);
                    i += 1;
                }
                (Err(_), None) => break None,
            }
        };
        let Some(lexed) = lexed else {
            if mentions(&buffer, program) {
                out.push(problem(file, line_no, "the command has an unterminated quote or continuation"));
            }
            continue;
        };
        heredoc_end = lexed.heredoc.clone();
        if lexed.substitution {
            // A whole-value capture reduces to one invocation, so check it instead of refusing it.
            let unwrapped = whole_value_capture(&buffer)
                .and_then(|inner| lex(&inner).ok())
                .filter(|inner| !inner.substitution);
            let Some(inner) = unwrapped else {
                if mentions(&buffer, program) {
                    out.push(problem(
                        file,
                        line_no,
                        "the command uses `$(...)` or backticks, which cannot be checked; \
                         write a literal command, or mark the block `no-check` if it is illustrative",
                    ));
                }
                continue;
            };
            for segment in &inner.segments {
                if let Some(argv) = program_argv(segment, program) {
                    out.push(DocCommand {
                        file: file.to_string(),
                        line: line_no,
                        argv,
                        problem: None,
                    });
                }
            }
            continue;
        }
        for segment in &lexed.segments {
            if let Some(argv) = program_argv(segment, program) {
                out.push(DocCommand {
                    file: file.to_string(),
                    line: line_no,
                    argv,
                    problem: None,
                });
            }
        }
    }
}

fn problem(file: &str, line: usize, message: &str) -> DocCommand {
    DocCommand {
        file: file.to_string(),
        line,
        argv: Vec::new(),
        problem: Some(message.to_string()),
    }
}

/// `true` when some word of `text` names `program`, alone or at the end of a path.
fn mentions(text: &str, program: &str) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')))
        .any(|piece| basename(piece) == program)
}

fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && !name.starts_with(|c: char| c.is_ascii_digit())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

/// The argv of `segment` when its command is `program`, after prefixes such as `sudo` and `X=y`.
fn program_argv(segment: &[String], program: &str) -> Option<Vec<String>> {
    let first = segment
        .iter()
        .position(|w| !is_assignment(w) && !LEADING_WORDS.contains(&w.as_str()))?;
    let name = segment.get(first)?;
    if basename(name) != program {
        return None;
    }
    let mut argv = vec![program.to_string()];
    argv.extend(segment.iter().skip(first + 1).cloned());
    Some(argv)
}

/// The command inside `NAME=$(…)` or `NAME="$(…)"` when the substitution is the whole value.
///
/// Such a line reduces to exactly one invocation, so it is checked rather than refused; the
/// design only refuses a line that cannot be reduced to one invocation. Returns `None` when
/// anything follows the capture, when it nests another substitution, or when it uses backticks,
/// so those stay findings.
fn whole_value_capture(line: &str) -> Option<String> {
    let rest = line.trim();
    let rest = rest.strip_prefix("export ").unwrap_or(rest).trim_start();
    let eq = rest.find('=')?;
    let name = rest.get(..eq)?;
    if name.is_empty()
        || name.starts_with(|c: char| c.is_ascii_digit())
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    let value = rest.get(eq + 1..)?;
    let (body, quoted) = match value.strip_prefix('"') {
        Some(body) => (body, true),
        None => (value, false),
    };
    let inner = body.strip_prefix("$(")?;

    // Find the parenthesis that closes this substitution.
    let mut depth = 1usize;
    let mut end = None;
    for (idx, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end?;

    // The capture must be the whole value: nothing may follow its closing parenthesis.
    if inner.get(end + 1..)? != if quoted { "\"" } else { "" } {
        return None;
    }
    let command = inner.get(..end)?;
    if command.contains("$(") || command.contains('`') {
        return None;
    }
    Some(command.to_string())
}

enum LexError {
    Unterminated,
}

#[derive(Default)]
struct Lexed {
    /// Words of each command, split at `&&`, `||`, `;`, `|` and `&`, cut at redirects.
    segments: Vec<Vec<String>>,
    /// The line contains `$(` or a backtick outside single quotes.
    substitution: bool,
    /// The terminator of a here-document that starts on this line.
    heredoc: Option<String>,
}

#[derive(Default)]
struct Lexer {
    out: Lexed,
    words: Vec<String>,
    word: String,
    has_word: bool,
    redirected: bool,
    heredoc_pending: bool,
    /// The current word contains an array expansion (`${A[@]}`), which stands for any number of words.
    array_seen: bool,
}

impl Lexer {
    fn end_word(&mut self) {
        if !self.has_word {
            return;
        }
        let word = std::mem::take(&mut self.word);
        self.has_word = false;
        if std::mem::take(&mut self.array_seen) && word.is_empty() {
            return;
        }
        if !self.redirected {
            self.words.push(word);
        } else if self.heredoc_pending {
            self.heredoc_pending = false;
            self.out.heredoc = Some(word);
        }
    }

    fn end_segment(&mut self) {
        self.end_word();
        let words = std::mem::take(&mut self.words);
        if !words.is_empty() {
            self.out.segments.push(words);
        }
        self.redirected = false;
        self.heredoc_pending = false;
    }

    /// A redirect ends the current word (dropping a file-descriptor number such as the `2` of `2>`)
    /// and everything up to the next separator.
    fn redirect(&mut self) {
        if self.has_word && self.word.chars().all(|c| c.is_ascii_digit()) {
            self.word.clear();
            self.has_word = false;
        } else {
            self.end_word();
        }
        self.redirected = true;
    }

    fn push(&mut self, c: char) {
        self.word.push(c);
        self.has_word = true;
    }
}

/// The index of the `>` that closes a `<placeholder>` starting at `chars[at]`.
fn placeholder_end(chars: &[char], at: usize, allow_space: bool) -> Option<usize> {
    let mut j = at + 1;
    while let Some(&c) = chars.get(j) {
        match c {
            '>' => return (j > at + 1).then_some(j),
            '<' | '"' | '\'' | '|' | '&' | ';' | '$' | '`' | '\\' => return None,
            c if c.is_whitespace() && !allow_space => return None,
            _ => j += 1,
        }
    }
    None
}

/// Handles a `$` at `chars[*i]`. Variables become `x`; `$(` marks the line as a substitution.
fn dollar(chars: &[char], i: &mut usize, lexer: &mut Lexer) {
    match chars.get(*i + 1) {
        Some('(') => {
            lexer.out.substitution = true;
            lexer.push('$');
        }
        Some('{') => match chars.iter().skip(*i + 2).position(|&c| c == '}') {
            Some(close) => {
                let name: String = chars.iter().skip(*i + 2).take(close).collect();
                if name.ends_with("[@]") || name.ends_with("[*]") {
                    lexer.array_seen = true;
                } else {
                    lexer.push('x');
                }
                *i += 2 + close;
            }
            None => lexer.push('$'),
        },
        Some(&c) if c.is_ascii_alphabetic() || c == '_' => {
            let run = chars
                .iter()
                .skip(*i + 1)
                .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
                .count();
            lexer.push('x');
            *i += run;
        }
        Some(&c) if c.is_ascii_digit() || matches!(c, '?' | '@' | '*' | '#' | '!' | '$') => {
            lexer.push('x');
            *i += 1;
        }
        _ => lexer.push('$'),
    }
}

fn lex(line: &str) -> Result<Lexed, LexError> {
    let chars: Vec<char> = line.chars().collect();
    let mut lx = Lexer::default();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        match c {
            ' ' | '\t' => lx.end_word(),
            '\'' => {
                let close = chars
                    .iter()
                    .skip(i + 1)
                    .position(|&q| q == '\'')
                    .ok_or(LexError::Unterminated)?;
                lx.has_word = true;
                lx.word.extend(chars.iter().skip(i + 1).take(close));
                i += close + 1;
            }
            '"' => {
                lx.has_word = true;
                i += 1;
                loop {
                    let Some(&q) = chars.get(i) else {
                        return Err(LexError::Unterminated);
                    };
                    match q {
                        '"' => break,
                        '\\' => match chars.get(i + 1) {
                            Some(&n) if matches!(n, '"' | '\\' | '$' | '`') => {
                                lx.word.push(n);
                                i += 1;
                            }
                            _ => lx.word.push('\\'),
                        },
                        '$' => dollar(&chars, &mut i, &mut lx),
                        '`' => lx.out.substitution = true,
                        '<' => match placeholder_end(&chars, i, true) {
                            Some(end) => {
                                lx.word.push('x');
                                i = end;
                            }
                            None => lx.word.push('<'),
                        },
                        other => lx.word.push(other),
                    }
                    i += 1;
                }
            }
            '\\' => {
                if let Some(&n) = chars.get(i + 1) {
                    lx.push(n);
                    i += 1;
                }
            }
            '#' if !lx.has_word => break,
            '$' => dollar(&chars, &mut i, &mut lx),
            '`' => {
                lx.out.substitution = true;
                lx.has_word = true;
            }
            '<' => {
                if let Some(end) = placeholder_end(&chars, i, false) {
                    lx.push('x');
                    i = end;
                } else {
                    let heredoc = chars.get(i + 1) == Some(&'<') && chars.get(i + 2) != Some(&'<');
                    lx.redirect();
                    if heredoc {
                        lx.heredoc_pending = true;
                        i += 1;
                        if chars.get(i + 1) == Some(&'-') {
                            i += 1;
                        }
                    }
                }
            }
            '>' => {
                lx.redirect();
                if matches!(chars.get(i + 1), Some('>' | '&')) {
                    i += 1;
                }
            }
            '&' => match chars.get(i + 1) {
                Some('&') => {
                    lx.end_segment();
                    i += 1;
                }
                Some('>') => {
                    lx.redirect();
                    i += 1;
                }
                _ => lx.end_segment(),
            },
            '|' => {
                lx.end_segment();
                if chars.get(i + 1) == Some(&'|') {
                    i += 1;
                }
            }
            ';' => lx.end_segment(),
            other => lx.push(other),
        }
        i += 1;
    }
    lx.end_segment();
    Ok(lx.out)
}

/// Scans `README.md` and every `docs/**/*.md` below `root`.
pub fn documented_commands(root: &Path, program: &str) -> Result<Extraction, Error> {
    let source = DiskSource::new(root);
    let mut found = Extraction::default();
    for path in list_files(root)? {
        let is_doc = path == "README.md" || (path.starts_with("docs/") && path.ends_with(".md"));
        if !is_doc {
            continue;
        }
        let text = source.read(&path).map_err(|source| Error::Source {
            path: path.clone(),
            source,
        })?;
        let one = extract_commands(&path, &text, program);
        found.commands.extend(one.commands);
        found.skipped_blocks += one.skipped_blocks;
    }
    Ok(found)
}

/// The commands of `program` documented below `root`, in file order.
pub fn documented_command_lines(root: &Path, program: &str) -> Result<Vec<DocCommand>, Error> {
    Ok(documented_commands(root, program)?.commands)
}

/// Runs `parse` over every command and describes each failure as `file:line: kind: message`.
///
/// Help and version requests count as success: a documented `--help` is a valid invocation.
pub fn failures_for<F>(commands: &[DocCommand], parse: F) -> Vec<String>
where
    F: Fn(&[String]) -> Result<(), clap::Error>,
{
    let mut failures = Vec::new();
    for command in commands {
        if let Some(message) = &command.problem {
            failures.push(format!("{}:{}: {message}", command.file, command.line));
            continue;
        }
        let Err(error) = parse(&command.argv) else {
            continue;
        };
        // A placeholder stands for any value, including a number: when `x` fails a value parser,
        // accept the command if the same command parses with `1` in its place. Everything else
        // (unknown flags, missing arguments, literal values that fail) is still a failure.
        if error.kind() == clap::error::ErrorKind::ValueValidation {
            let numeric: Vec<String> = command
                .argv
                .iter()
                .map(|w| if w == "x" { "1".to_string() } else { w.clone() })
                .collect();
            if numeric != command.argv && parse(&numeric).is_ok() {
                continue;
            }
        }
        if matches!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
        ) {
            continue;
        }
        let rendered = error.to_string();
        let detail = rendered
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim_start_matches("error: ");
        failures.push(format!(
            "{}:{}: {:?}: {detail} (command: {})",
            command.file,
            command.line,
            error.kind(),
            command.argv.join(" ")
        ));
    }
    failures
}

/// [`documented_commands`] followed by [`failures_for`].
pub fn command_failures<F>(root: &Path, program: &str, parse: F) -> Result<Vec<String>, Error>
where
    F: Fn(&[String]) -> Result<(), clap::Error>,
{
    let found = documented_commands(root, program)?;
    Ok(failures_for(&found.commands, parse))
}

#[cfg(test)]
mod tests {
    use super::*;

    type R = Result<(), String>;

    /// Extracts from one Markdown source and returns each command's argv as `&str` words.
    fn argvs(source: &str, program: &str) -> Vec<Vec<String>> {
        extract_commands("t.md", source, program)
            .commands
            .into_iter()
            .map(|c| c.argv)
            .collect()
    }

    fn sh(body: &str) -> String {
        format!("# T\n\n```sh\n{body}\n```\n")
    }

    fn one(body: &str) -> Vec<String> {
        argvs(&sh(body), "pathwardctl").into_iter().next().unwrap_or_default()
    }

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn simple_command_keeps_its_file_and_line() {
        let found = extract_commands("docs/a.md", &sh("pathwardctl login --proxy host:443"), "pathwardctl");
        assert_eq!(found.commands.len(), 1);
        let c = &found.commands[0];
        assert_eq!(c.file, "docs/a.md");
        assert_eq!(c.line, 4);
        assert_eq!(c.argv, words(&["pathwardctl", "login", "--proxy", "host:443"]));
        assert_eq!(c.problem, None);
    }

    #[test]
    fn prompts_are_stripped() {
        assert_eq!(one("$ pathwardctl status"), words(&["pathwardctl", "status"]));
    }

    #[test]
    fn continuations_are_joined_and_report_the_first_line() {
        let src = sh("pathwardctl role create \\\n  --name ops \\\n  --verbs read");
        let found = extract_commands("t.md", &src, "pathwardctl");
        assert_eq!(found.commands.len(), 1);
        assert_eq!(found.commands[0].line, 4);
        assert_eq!(
            found.commands[0].argv,
            words(&["pathwardctl", "role", "create", "--name", "ops", "--verbs", "read"])
        );
    }

    #[test]
    fn separators_split_commands() {
        let got = argvs(
            &sh("cd x && pathwardctl a ; pathwardctl b || pathwardctl c | jq . & pathwardctl d"),
            "pathwardctl",
        );
        assert_eq!(
            got,
            [
                words(&["pathwardctl", "a"]),
                words(&["pathwardctl", "b"]),
                words(&["pathwardctl", "c"]),
                words(&["pathwardctl", "d"]),
            ]
        );
    }

    #[test]
    fn a_pipe_into_the_program_is_found() {
        assert_eq!(
            argvs(&sh("cat f | pathwardctl import --apply"), "pathwardctl"),
            [words(&["pathwardctl", "import", "--apply"])]
        );
    }

    #[test]
    fn redirects_stop_the_command() {
        assert_eq!(one("pathwardctl a > out.txt"), words(&["pathwardctl", "a"]));
        assert_eq!(one("pathwardctl a >> out.txt"), words(&["pathwardctl", "a"]));
        assert_eq!(one("pathwardctl a 2> err.txt"), words(&["pathwardctl", "a"]));
        assert_eq!(one("pathwardctl a 2>&1"), words(&["pathwardctl", "a"]));
        assert_eq!(one("pathwardctl a &> all.txt"), words(&["pathwardctl", "a"]));
        assert_eq!(one("pathwardctl a < in.txt"), words(&["pathwardctl", "a"]));
        assert_eq!(one("pathwardctl a > out --ignored"), words(&["pathwardctl", "a"]));
        assert_eq!(
            argvs(&sh("pathwardctl a > out && pathwardctl b"), "pathwardctl"),
            [words(&["pathwardctl", "a"]), words(&["pathwardctl", "b"])]
        );
    }

    #[test]
    fn heredoc_bodies_are_not_commands() {
        let src = sh("cat <<EOF > f\npathwardctl not-a-command\nEOF\npathwardctl real");
        assert_eq!(argvs(&src, "pathwardctl"), [words(&["pathwardctl", "real"])]);
    }

    #[test]
    fn sudo_assignments_and_paths_are_recognised() {
        assert_eq!(one("sudo pathwardctl a"), words(&["pathwardctl", "a"]));
        assert_eq!(one("X=1 Y=two pathwardctl a"), words(&["pathwardctl", "a"]));
        assert_eq!(one("sudo X=1 pathwardctl a"), words(&["pathwardctl", "a"]));
        assert_eq!(
            one("./target/release/pathwardctl a"),
            words(&["pathwardctl", "a"])
        );
        assert_eq!(one("target/release/pathwardctl a"), words(&["pathwardctl", "a"]));
        assert_eq!(one("/usr/local/bin/pathwardctl a"), words(&["pathwardctl", "a"]));
        assert_eq!(one("do pathwardctl a"), words(&["pathwardctl", "a"]));
    }

    #[test]
    fn other_programs_are_not_matched() {
        assert!(argvs(&sh("pathwardctl-extra a\nmy-pathwardctl a\necho pathwardctl a\ncd pathwardctl"), "pathwardctl").is_empty());
        assert!(argvs(&sh("pathward-server --dev"), "pathward").is_empty());
        assert_eq!(argvs(&sh("pathward-server --dev"), "pathward-server").len(), 1);
    }

    #[test]
    fn quoting_is_shell_like() {
        assert_eq!(
            one(r#"pathwardctl a --name "two words" --x 'it''s' --y a\ b --z """#),
            words(&["pathwardctl", "a", "--name", "two words", "--x", "its", "--y", "a b", "--z", ""])
        );
        assert_eq!(
            one(r#"pathwardctl a "say \"hi\" \$HOME" '{"k": "v | w; x"}'"#),
            words(&["pathwardctl", "a", "say \"hi\" $HOME", "{\"k\": \"v | w; x\"}"])
        );
    }

    #[test]
    fn placeholders_become_x() {
        assert_eq!(
            one("pathwardctl a --proxy <proxy-addr> --u=<host>:443 \"<your token>\""),
            words(&["pathwardctl", "a", "--proxy", "x", "--u=x:443", "x"])
        );
    }

    #[test]
    fn variables_become_x_except_in_single_quotes() {
        assert_eq!(
            one("pathwardctl a $TOKEN ${TOKEN} \"$token\" --u=$HOST/p ${A:-b}z '$LIT' $1"),
            words(&["pathwardctl", "a", "x", "x", "x", "--u=x/p", "xz", "$LIT", "x"])
        );
    }

    #[test]
    fn array_expansions_contribute_no_words() {
        assert_eq!(
            one("pathwardctl --proxy-addr \"$ROOT\" \"${ADMIN[@]}\" ${OTHER[*]} a --n=${ADMIN[@]}"),
            words(&["pathwardctl", "--proxy-addr", "x", "a", "--n="])
        );
    }

    #[test]
    fn comments_are_dropped() {
        assert!(argvs(&sh("# pathwardctl a"), "pathwardctl").is_empty());
        assert_eq!(one("pathwardctl a # why"), words(&["pathwardctl", "a"]));
        assert_eq!(one("pathwardctl a#b"), words(&["pathwardctl", "a#b"]));
    }

    #[test]
    fn only_shell_fences_are_read() {
        let src = "```text\npathwardctl a\n```\n```yaml\npathwardctl: b\n```\n```bash\npathwardctl c\n```\n```shell\npathwardctl d\n```\n```zsh\npathwardctl e\n```\n```sh title=x\npathwardctl f\n```\n";
        let got: Vec<String> = argvs(src, "pathwardctl").into_iter().filter_map(|a| a.get(1).cloned()).collect();
        assert_eq!(got, ["c", "d", "e", "f"]);
    }

    #[test]
    fn console_blocks_only_take_prompted_lines() {
        let src = "```console\n$ pathwardctl a \\\n> --b\noutput pathwardctl nope\n$ pathwardctl c\n```\n";
        assert_eq!(
            argvs(src, "pathwardctl"),
            [words(&["pathwardctl", "a", "--b"]), words(&["pathwardctl", "c"])]
        );
    }

    #[test]
    fn quotes_may_span_lines() {
        let src = sh("pathwardctl a --json '{\n  \"k\": 1\n}' --z");
        assert_eq!(
            argvs(&src, "pathwardctl"),
            [words(&["pathwardctl", "a", "--json", "{ \"k\": 1 }", "--z"])]
        );
    }

    #[test]
    fn no_check_blocks_are_skipped_and_counted() {
        let src = "```sh,no-check\npathwardctl bogus\n```\n```sh no-check\npathwardctl bogus\n```\n```sh\npathwardctl ok\n```\n```text,no-check\nx\n```\n";
        let found = extract_commands("t.md", src, "pathwardctl");
        assert_eq!(found.commands.len(), 1);
        assert_eq!(found.skipped_blocks, 2);
    }

    #[test]
    fn substitutions_on_a_program_line_are_findings_not_skipped() {
        let src = sh("X=`pathwardctl y`\npathwardctl a --t \"$(cat f)\"\necho $(date)\nT=\"$(pathwardctl a $(b))\"\nT=\"$(pathwardctl a)\" pathwardctl b");
        let found = extract_commands("t.md", &src, "pathwardctl");
        assert_eq!(found.commands.len(), 4);
        assert!(found.commands.iter().all(|c| c.argv.is_empty() && c.problem.is_some()));
        assert_eq!(found.commands[0].line, 4);
        assert_eq!(found.commands[1].line, 5);
        assert_eq!(found.commands[2].line, 7);
        assert_eq!(found.commands[3].line, 8);
    }

    #[test]
    fn a_whole_value_capture_is_checked_as_one_command() {
        let src = sh("TOKEN=$(pathwardctl token create)\nexport J=\"$(pathwardctl --proxy-addr \"$ROOT\" \"${ADMIN[@]}\" federation token --ttl-secs 600)\"\nN=$(other x)");
        let found = extract_commands("t.md", &src, "pathwardctl");
        assert_eq!(found.commands.len(), 2);
        assert_eq!(found.commands[0].argv, words(&["pathwardctl", "token", "create"]));
        assert_eq!(found.commands[0].line, 4);
        assert_eq!(
            found.commands[1].argv,
            words(&["pathwardctl", "--proxy-addr", "x", "federation", "token", "--ttl-secs", "600"])
        );
        assert!(found.commands.iter().all(|c| c.problem.is_none()));
    }

    #[test]
    fn an_unterminated_quote_on_a_program_line_is_a_finding() {
        let found = extract_commands("t.md", &sh("pathwardctl a 'oops"), "pathwardctl");
        assert_eq!(found.commands.len(), 1);
        assert!(found.commands[0].problem.as_deref().is_some_and(|p| p.contains("quote")));
        assert!(extract_commands("t.md", &sh("echo 'oops"), "pathwardctl").commands.is_empty());
    }

    #[test]
    fn failures_name_file_line_and_kind_and_accept_help() -> R {
        use clap::{Arg, Command};
        let cmd = Command::new("pathwardctl").version("1").arg(Arg::new("name").long("name").num_args(1));
        let parse = |argv: &[String]| cmd.clone().try_get_matches_from(argv).map(|_| ());
        let good = DocCommand { file: "a.md".into(), line: 3, argv: words(&["pathwardctl", "--name", "x"]), problem: None };
        let bad = DocCommand { file: "b.md".into(), line: 9, argv: words(&["pathwardctl", "--nope"]), problem: None };
        let help = DocCommand { file: "c.md".into(), line: 1, argv: words(&["pathwardctl", "--help"]), problem: None };
        let version = DocCommand { file: "c.md".into(), line: 2, argv: words(&["pathwardctl", "--version"]), problem: None };
        let unparseable = DocCommand { file: "d.md".into(), line: 5, argv: vec![], problem: Some("uses $(…)".into()) };
        let failures = failures_for(&[good, bad, help, version, unparseable], parse);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures[0].starts_with("b.md:9: UnknownArgument"), "{}", failures[0]);
        assert!(failures[0].contains("--nope"));
        assert!(failures[1].starts_with("d.md:5: "));
        Ok(())
    }

    #[test]
    fn a_placeholder_may_stand_for_a_number() {
        use clap::{Arg, Command};
        let cmd = Command::new("p")
            .arg(Arg::new("rev").long("rev").value_parser(clap::value_parser!(u64)))
            .arg(Arg::new("name").long("name"));
        let parse = |argv: &[String]| cmd.clone().try_get_matches_from(argv).map(|_| ());
        let placeholder = DocCommand { file: "a.md".into(), line: 1, argv: words(&["p", "--rev", "x", "--name", "x"]), problem: None };
        let literal = DocCommand { file: "a.md".into(), line: 2, argv: words(&["p", "--rev", "abc"]), problem: None };
        let wrong_flag = DocCommand { file: "a.md".into(), line: 3, argv: words(&["p", "--rev", "x", "--nope"]), problem: None };
        let failures = failures_for(&[placeholder, literal, wrong_flag], parse);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures[0].starts_with("a.md:2: ValueValidation"));
        assert!(failures[1].starts_with("a.md:3: UnknownArgument"));
    }

    #[test]
    fn the_repository_scan_reads_readme_and_docs_only() -> R {
        let root = std::env::temp_dir().join(format!("pw-docs-cmds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |p: &str, body: &str| -> R {
            let path = root.join(p);
            std::fs::create_dir_all(path.parent().ok_or("no parent")?).map_err(|e| e.to_string())?;
            std::fs::write(path, body).map_err(|e| e.to_string())
        };
        let block = "```sh\npathwardctl a\n```\n";
        write("README.md", block)?;
        write("docs/g/p.md", block)?;
        write("specs/x/design.md", block)?;
        write("docs/notes.txt", block)?;
        let found = documented_commands(&root, "pathwardctl").map_err(|e| e.to_string())?;
        let files: Vec<&str> = found.commands.iter().map(|c| c.file.as_str()).collect();
        assert_eq!(files, ["README.md", "docs/g/p.md"]);
        let lines = documented_command_lines(&root, "pathwardctl").map_err(|e| e.to_string())?;
        assert_eq!(lines.len(), 2);
        std::fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }
}
