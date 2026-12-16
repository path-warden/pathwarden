//! `pw-docs`: documentation tooling for Pathwarden.
//!
//! * `pw-docs generate`: rewrites the generated reference pages (environment variables, auth routes)
//!   from the source, from the repository root or `--root`.
//! * `pw-docs preprocess supports <renderer>`: mdBook preprocessor handshake. Exits 0 for `html`.
//! * `pw-docs preprocess`: mdBook preprocessor. Reads `[context, book]` JSON on stdin and writes the
//!   rewritten book JSON to stdout; exits non-zero, naming the chapter, on any failure.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "pw-docs", about = "Documentation tooling for Pathwarden")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Regenerate the environment-variable and auth-route reference pages from the source.
    Generate {
        /// The repository root.
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
    /// Run as the mdBook preprocessor (alert, outside-link and page-marker rewrites).
    Preprocess {
        #[command(subcommand)]
        action: Option<PreprocessAction>,
    },
}

#[derive(Subcommand)]
enum PreprocessAction {
    /// mdBook handshake: exit 0 when the renderer is supported (only `html` is).
    Supports { renderer: String },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Generate { root } => run_generate(&root),
        Command::Preprocess {
            action: Some(PreprocessAction::Supports { renderer }),
        } => {
            if pw_docs::preprocess::supports(&renderer) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Command::Preprocess { action: None } => run_preprocessor(),
    }
}

fn run_preprocessor() -> ExitCode {
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("pw-docs preprocess: could not read stdin: {e}");
        return ExitCode::FAILURE;
    }
    match pw_docs::preprocess::preprocess(&input, &|p| p.is_dir()) {
        Ok(book) => {
            let mut stdout = std::io::stdout().lock();
            if let Err(e) = stdout
                .write_all(book.as_bytes())
                .and_then(|()| stdout.flush())
            {
                eprintln!("pw-docs preprocess: could not write stdout: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("pw-docs preprocess: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_generate(root: &Path) -> ExitCode {
    let pages = match pw_docs::generate_repository(root) {
        Ok(pages) => pages,
        Err(e) => {
            eprintln!("pw-docs generate: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = pw_docs::write_pages(root, &pages) {
        eprintln!("pw-docs generate: could not write pages: {e}");
        return ExitCode::FAILURE;
    }
    for page in &pages {
        println!("wrote {}", page.path);
    }
    ExitCode::SUCCESS
}
