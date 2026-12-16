//! The generated command-line reference (REQ-386, REQ-387, REQ-390).
//!
//! [`render_cli`] turns a `clap::Command` into deterministic Markdown. [`render_flag_table`] does the
//! same for `pathward-server`, which has no parser and so describes its flags in a table. Both pages
//! share one header, and [`check_reference`] compares the committed page with the rendering (or
//! writes it when `DOCS_BLESS=1`).

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

use clap::{Arg, Command};

/// Repository directory that holds the generated CLI pages.
pub const CLI_DIR: &str = "docs/reference/cli";

/// Renders `cmd` and its subcommands, naming the binary's own package in the regeneration command.
///
/// The page is deterministic: commands and arguments appear in the order clap keeps them, hidden
/// commands and arguments are left out, and nothing depends on the terminal width. Every command is a
/// level-2 heading whose text is its full path, so GitHub and mdBook derive the same anchor.
pub fn render_cli_for_package(cmd: &Command, package: &str) -> String {
    let mut root = cmd.clone();
    root.build();
    let mut out = header(root.get_name(), package, "command-line parser");
    out.push_str(
        "Every command also accepts `-h` and `--help`, which print the same usage that this page shows.\n\n",
    );
    render_command(&root, root.get_name(), &BTreeSet::new(), &mut out);
    out
}

/// Renders `cmd` with the command name standing in for the package name.
pub fn render_cli(cmd: &Command) -> String {
    render_cli_for_package(cmd, cmd.get_name())
}

/// Renders a page for a binary that matches its flags by hand: `(name, value name, help)` rows.
pub fn render_flag_table(
    bin: &str,
    package: &str,
    intro: &str,
    flags: &[(&str, Option<&str>, &str)],
) -> String {
    let mut out = header(bin, package, "flag table in the source");
    out.push_str(intro.trim());
    out.push_str("\n\n| Flag | Value | Description |\n|---|---|---|\n");
    for (name, value, help) in flags {
        out.push_str(&format!(
            "| `{name}` | {} | {} |\n",
            value.map_or_else(|| "-".to_string(), |v| format!("`{v}`")),
            text(help)
        ));
    }
    out
}

fn header(bin: &str, package: &str, origin: &str) -> String {
    format!(
        "<!-- doc: reference -->\n# {bin} command reference\n\nGenerated from the {origin} by `DOCS_BLESS=1 cargo test -p {package} cli_reference_is_current`; do not edit by hand.\n\n"
    )
}

/// Escapes text for a Markdown paragraph or table cell: pipes, line breaks, and angle brackets outside
/// code spans (GitHub would otherwise read `<name>` as an HTML tag and drop it).
fn text(raw: &str) -> String {
    let mut out = String::new();
    let mut in_code = false;
    for ch in raw.chars() {
        match ch {
            '`' => {
                in_code = !in_code;
                out.push(ch);
            }
            '|' => out.push_str("\\|"),
            '\n' | '\r' => {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            '<' if !in_code => out.push_str("&lt;"),
            '>' if !in_code => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out.trim().to_string()
}

fn render_command(cmd: &Command, path: &str, inherited: &BTreeSet<String>, out: &mut String) {
    out.push_str(&format!("## {path}\n\n"));
    if let Some(about) = cmd.get_about().or_else(|| cmd.get_long_about()) {
        out.push_str(&text(&about.to_string()));
        out.push_str("\n\n");
    }
    let usage = cmd.clone().render_usage().to_string();
    out.push_str(&format!("```text\n{}\n```\n\n", usage.trim_end()));

    let args = visible_args(cmd, inherited);
    if !args.is_empty() {
        out.push_str(
            "| Argument | Value | Required | Default | Environment | Description |\n|---|---|---|---|---|---|\n",
        );
        for arg in &args {
            out.push_str(&arg_row(arg));
        }
        out.push('\n');
    }
    if !inherited.is_empty() {
        let root = path.split(' ').next().unwrap_or(path);
        out.push_str(&format!("Also accepts the global options of `{root}`.\n\n"));
    }

    let subcommands: Vec<&Command> = cmd
        .get_subcommands()
        .filter(|s| !s.is_hide_set() && s.get_name() != "help")
        .collect();
    if !subcommands.is_empty() {
        out.push_str("| Subcommand | Description |\n|---|---|\n");
        for sub in &subcommands {
            let about = sub.get_about().map(|a| text(&a.to_string()));
            out.push_str(&format!(
                "| `{}` | {} |\n",
                sub.get_name(),
                about.unwrap_or_else(|| "-".into())
            ));
        }
        out.push('\n');
    }

    let mut inherited_here = inherited.clone();
    inherited_here.extend(
        cmd.get_arguments()
            .filter(|a| a.is_global_set())
            .map(|a| a.get_id().to_string()),
    );
    for sub in subcommands {
        render_command(
            sub,
            &format!("{path} {}", sub.get_name()),
            &inherited_here,
            out,
        );
    }
}

/// The arguments to document: positionals first, then options, without hidden ones, the automatic
/// `--help` and `--version`, or global options that an ancestor already documents.
fn visible_args<'a>(cmd: &'a Command, inherited: &BTreeSet<String>) -> Vec<&'a Arg> {
    let keep = |a: &&Arg| {
        !a.is_hide_set()
            && !inherited.contains(a.get_id().as_str())
            && !is_automatic(cmd, a)
    };
    let positionals = cmd.get_positionals().filter(keep);
    let options = cmd.get_arguments().filter(|a| !a.is_positional()).filter(keep);
    positionals.chain(options).collect()
}

/// clap adds `help` and `version` arguments by itself; they have no `Arg` of the author's making.
fn is_automatic(cmd: &Command, arg: &Arg) -> bool {
    match arg.get_id().as_str() {
        "help" => arg.get_long() == Some("help"),
        "version" => cmd.get_version().is_some() && arg.get_long() == Some("version"),
        _ => false,
    }
}

fn arg_row(arg: &Arg) -> String {
    let id = arg.get_id().as_str();
    let upper = id.to_uppercase();
    let takes_value = arg.get_action().takes_values();
    let value_name = arg
        .get_value_names()
        .map(|names| {
            names
                .iter()
                .map(|n| n.as_str().to_string())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or(upper);
    let (name, value) = if arg.is_positional() {
        (format!("`<{value_name}>`"), "-".to_string())
    } else {
        let mut names = Vec::new();
        if let Some(short) = arg.get_short() {
            names.push(format!("-{short}"));
        }
        if let Some(long) = arg.get_long() {
            names.push(format!("--{long}"));
        }
        let value = if takes_value {
            format!("`{value_name}`")
        } else {
            "-".to_string()
        };
        (format!("`{}`", names.join(", ")), value)
    };
    // Switches carry an implicit `false` default that is not worth documenting.
    let defaults: Vec<String> = if takes_value {
        arg.get_default_values()
            .iter()
            .map(|d| d.to_string_lossy().into_owned())
            .collect()
    } else {
        Vec::new()
    };
    let default = match defaults.join(", ").as_str() {
        _ if defaults.is_empty() => "-".to_string(),
        "" => "`\"\"`".to_string(),
        joined => format!("`{joined}`"),
    };
    let env = arg
        .get_env()
        .map_or_else(|| "-".to_string(), |e| format!("`{}`", e.to_string_lossy()));
    let mut help = arg
        .get_help()
        .or_else(|| arg.get_long_help())
        .map(|h| h.to_string())
        .unwrap_or_default();
    let values: Vec<String> = arg
        .get_possible_values()
        .iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| format!("`{}`", v.get_name()))
        .collect();
    if !values.is_empty() && takes_value {
        if !help.is_empty() {
            help.push(' ');
        }
        help.push_str(&format!("Possible values: {}.", values.join(", ")));
    }
    format!(
        "| {name} | {value} | {} | {default} | {env} | {} |\n",
        if arg.is_required_set() { "yes" } else { "no" },
        if help.is_empty() { "-".to_string() } else { text(&help) }
    )
}

/// Path of the reference page for `bin`, relative to the repository root.
pub fn cli_page_path(bin: &str) -> String {
    format!("{CLI_DIR}/{bin}.md")
}

/// Compares the committed page for `bin` with `rendered`; with `bless` set, writes it instead.
///
/// The failure message names the page and the command that regenerates it.
pub fn check_reference(
    root: &Path,
    bin: &str,
    package: &str,
    rendered: &str,
    bless: bool,
) -> Result<(), String> {
    let relative = cli_page_path(bin);
    let target = root.join(&relative);
    if bless {
        return write_atomic(&target, rendered)
            .map_err(|e| format!("could not write {relative}: {e}"));
    }
    let regenerate =
        format!("run `DOCS_BLESS=1 cargo test -p {package} cli_reference_is_current` to regenerate it");
    match fs::read_to_string(&target) {
        Ok(committed) if committed == rendered => Ok(()),
        Ok(_) => Err(format!("{relative} is stale; {regenerate}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Err(format!("{relative} is missing; {regenerate}"))
        }
        Err(e) => Err(format!("could not read {relative}: {e}")),
    }
}

/// Writes through a temporary file in the same directory and a rename.
fn write_atomic(target: &Path, content: &str) -> io::Result<()> {
    let dir = target
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "page has no directory"))?;
    fs::create_dir_all(dir)?;
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "page".into());
    let temp = dir.join(format!(".{name}.tmp"));
    fs::write(&temp, content)?;
    if let Err(e) = fs::rename(&temp, target) {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    Ok(())
}

/// `true` when the `DOCS_BLESS` environment variable is `1`.
pub fn bless_requested() -> bool {
    std::env::var("DOCS_BLESS").is_ok_and(|v| v == "1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::scan;
    use crate::slug::{github_anchors, mdbook_anchors};
    use clap::{Arg, ArgAction};

    type R = Result<(), String>;

    fn sample() -> Command {
        Command::new("demo")
            .about("Demo tool")
            .version("1.2.3")
            .arg(
                Arg::new("proxy")
                    .long("proxy")
                    .env("DEMO_PROXY")
                    .default_value("localhost:443")
                    .global(true)
                    .help("Proxy address (host:port)"),
            )
            .arg(Arg::new("secret").long("secret").hide(true))
            .subcommand(
                Command::new("login")
                    .about("Log in <now>")
                    .arg(Arg::new("user").required(true).help("User name"))
                    .arg(
                        Arg::new("force")
                            .short('f')
                            .long("force")
                            .action(ArgAction::SetTrue)
                            .help("Pick | choose"),
                    )
                    .subcommand(Command::new("token").about("Token login")),
            )
            .subcommand(Command::new("hidden").hide(true))
    }

    #[test]
    fn page_has_the_required_header() {
        let page = render_cli_for_package(&sample(), "demo-bin");
        let mut lines = page.lines();
        assert_eq!(lines.next(), Some("<!-- doc: reference -->"));
        assert_eq!(lines.next(), Some("# demo command reference"));
        assert_eq!(lines.next(), Some(""));
        assert_eq!(
            lines.next(),
            Some("Generated from the command-line parser by `DOCS_BLESS=1 cargo test -p demo-bin cli_reference_is_current`; do not edit by hand.")
        );
    }

    #[test]
    fn every_visible_command_gets_a_heading_with_its_full_path() {
        let page = render_cli(&sample());
        let doc = scan(&page);
        let headings: Vec<&str> = doc.headings.iter().map(|h| h.text.as_str()).collect();
        assert_eq!(
            headings,
            [
                "demo command reference",
                "demo",
                "demo login",
                "demo login token"
            ]
        );
        assert!(!page.contains("hidden"));
        assert!(!page.contains("secret"));
        assert!(!page.contains("demo help"));
    }

    #[test]
    fn usage_is_a_text_fence_and_the_argument_table_is_complete() {
        let page = render_cli(&sample());
        let doc = scan(&page);
        let usage: Vec<&str> = doc
            .fences
            .iter()
            .filter(|f| f.info == "text")
            .map(|f| f.body.as_str())
            .collect();
        assert_eq!(usage.len(), 3);
        assert!(usage[1].starts_with("Usage: demo login"), "{usage:?}");
        assert!(page.contains("| Argument | Value | Required | Default | Environment | Description |"));
        assert!(page.contains(
            "| `--proxy` | `PROXY` | no | `localhost:443` | `DEMO_PROXY` | Proxy address (host:port) |"
        ));
        assert!(page.contains("| `-f, --force` | - | no | - | - | Pick \\| choose |"));
        assert!(page.contains("| `<USER>` | - | yes | - | - | User name |"), "{page}");
    }

    #[test]
    fn global_options_are_listed_once_and_angle_brackets_are_escaped() {
        let page = render_cli(&sample());
        assert_eq!(page.matches("`--proxy`").count(), 1);
        assert!(page.contains("Log in &lt;now&gt;"));
        assert!(page.contains("Also accepts the global options of `demo`."));
    }

    #[test]
    fn an_empty_default_is_shown_as_empty_quotes() {
        let cmd = Command::new("d").arg(Arg::new("groups").long("groups").default_value(""));
        assert!(render_cli(&cmd).contains("| `--groups` | `GROUPS` | no | `\"\"` | - | - |"));
    }

    #[test]
    fn rendering_is_deterministic() {
        assert_eq!(render_cli(&sample()), render_cli(&sample()));
    }

    #[test]
    fn headings_slug_the_same_on_github_and_mdbook() {
        let page = render_cli(&sample());
        let doc = scan(&page);
        let texts: Vec<&str> = doc.headings.iter().map(|h| h.text.as_str()).collect();
        assert_eq!(github_anchors(texts.clone()), mdbook_anchors(texts));
    }

    #[test]
    fn flag_table_page_uses_the_same_header_layout() {
        let page = render_flag_table(
            "srv",
            "srv-pkg",
            "Intro text.",
            &[("--dev", None, "Dev mode."), ("--config", Some("PATH"), "Config | file.")],
        );
        assert!(page.starts_with("<!-- doc: reference -->\n# srv command reference\n\nGenerated from the flag table in the source by `DOCS_BLESS=1 cargo test -p srv-pkg cli_reference_is_current`; do not edit by hand.\n"));
        assert!(page.contains("Intro text."));
        assert!(page.contains("| `--dev` | - | Dev mode. |"));
        assert!(page.contains("| `--config` | `PATH` | Config \\| file. |"));
    }

    fn temp_root(name: &str) -> Result<std::path::PathBuf, String> {
        let root = std::env::temp_dir().join(format!("pw-docs-cli-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).map_err(|e| e.to_string())?;
        Ok(root)
    }

    #[test]
    fn check_reference_blesses_then_compares_and_names_the_fix() -> R {
        let root = temp_root("bless")?;
        let missing = check_reference(&root, "demo", "demo-pkg", "one\n", false);
        let message = missing.err().ok_or("missing page must fail")?;
        assert!(message.contains("docs/reference/cli/demo.md"), "{message}");
        assert!(message.contains("DOCS_BLESS=1 cargo test -p demo-pkg cli_reference_is_current"));

        check_reference(&root, "demo", "demo-pkg", "one\n", true)?;
        check_reference(&root, "demo", "demo-pkg", "one\n", false)?;
        let stale = check_reference(&root, "demo", "demo-pkg", "two\n", false);
        assert!(stale.err().ok_or("stale page must fail")?.contains("stale"));

        let leftovers: Vec<_> = fs::read_dir(root.join(CLI_DIR))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();
        assert_eq!(leftovers.len(), 1, "no temp file may remain");
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }
}
