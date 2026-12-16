//! The `pathward-server` command line.
//!
//! The server has no argument parser: it looks for a few exact tokens in the process arguments and
//! ignores everything else, so a misspelled flag has no effect. This module holds that matching as
//! pure functions over the argument list, and names every flag in one place (`ServerFlag`). The
//! reference page `docs/reference/cli/pathward-server.md` is generated from that table, and the tests
//! below fail when a flag is used that the table does not list.

use pw_errs::{Error, Result};
use std::fmt;

/// One flag that the server recognises.
pub(crate) struct ServerFlag {
    /// The exact token, `--like-this`.
    pub(crate) name: &'static str,
    /// The value's name when the flag takes the next argument as its value.
    pub(crate) value: Option<&'static str>,
    /// What the flag does, as the reference page states it.
    pub(crate) help: &'static str,
}

impl fmt::Display for ServerFlag {
    /// `--name <VALUE>: help`, the form used in test failure messages.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.value {
            Some(value) => write!(f, "{} <{value}>: {}", self.name, self.help),
            None => write!(f, "{}: {}", self.name, self.help),
        }
    }
}

pub(crate) const ACTIVATE_WORKLOAD_ISSUER: ServerFlag = ServerFlag {
    name: "--activate-workload-issuer",
    value: None,
    help: "Record activation of the workload issuer for the configured trust domain in the durable backend, then exit without starting services; restart Auth afterwards to serve the domain. Refused with `--dev`, with `--pathways-inspect`, and during an explicit restore.",
};

pub(crate) const CONFIG: ServerFlag = ServerFlag {
    name: "--config",
    value: Some("PATH"),
    help: "Load the base configuration from this YAML file instead of the built-in defaults. The next argument is the path, whatever it is, so `--config --dev` reads a file named `--dev`; `--config` as the last argument is an error. The `--config=PATH` form is not recognised.",
};

pub(crate) const DEV: ServerFlag = ServerFlag {
    name: "--dev",
    value: None,
    help: "Development mode: an in-memory backend, an ephemeral encryption key and CA, and trusted clusters disabled. `PATHWARD_DEV=true` has the same effect. Cannot be combined with `--pathways-qualify`.",
};

pub(crate) const PATHWAYS_INSPECT: ServerFlag = ServerFlag {
    name: "--pathways-inspect",
    value: None,
    help: "Print `pathways-executable-sha256`, `pathways-configuration-sha256` and `pathways-configuration-revision` for the effective configuration to standard output, then exit without starting services. Cannot be combined with `--activate-workload-issuer`.",
};

pub(crate) const PATHWAYS_QUALIFY: ServerFlag = ServerFlag {
    name: "--pathways-qualify",
    value: None,
    help: "Run isolated Pathways qualification. Requires `PATHWARD_PATHWAYS_ENABLED=true`, loopback listeners, no federation join token and tunnel readiness, and loads the capability profile named by `PATHWARD_QUALIFICATION_PROFILE`. Cannot be combined with `--dev` or `PATHWARD_DEV=true`.",
};

pub(crate) const PRINT_PUBLIC_CA: ServerFlag = ServerFlag {
    name: "--print-public-ca",
    value: None,
    help: "Print the PEM public CA bundle named by `PATHWARD_PUBLIC_CA_FILE` to standard output, then exit before any configuration is loaded. The file must contain certificates only; the command fails when the variable is unset or the file is invalid.",
};

pub(crate) const REPLACE_SESSION_POLICY: ServerFlag = ServerFlag {
    name: "--replace-session-policy",
    value: Some("FINGERPRINT"),
    help: "Replace the accepted web-session policy at startup. The value is the fingerprint of the policy that is accepted now, which the server reports when a different policy is refused; startup fails when it does not match or when no accepted policy exists. As the last argument, with no value, it is ignored.",
};

/// The process arguments, program name first.
pub(crate) fn process_argv() -> Vec<String> {
    std::env::args().collect()
}

/// `true` when `name` appears anywhere in `args` (the program name included, as `std::env::args()`
/// yields it). Flags are matched exactly; unknown arguments are ignored.
pub(crate) fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}

/// `true` when `name` appears among the arguments after the program name.
pub(crate) fn has_flag_after_program(args: &[String], name: &str) -> bool {
    args.iter().skip(1).any(|arg| arg == name)
}

/// The argument after `--config`. Everything up to and including the first `--config` is consumed,
/// so the value is whatever follows it, even another flag; `--config` last is an error.
pub(crate) fn config_path(args: &[String]) -> Result<Option<String>> {
    let mut rest = args.iter().skip(1);
    if rest.any(|arg| arg == CONFIG.name) {
        let path = rest
            .next()
            .ok_or_else(|| Error::bad_parameter(format!("{} needs a YAML path", CONFIG.name)))?;
        return Ok(Some(path.clone()));
    }
    Ok(None)
}

/// The argument after the first occurrence of `name` that has a following argument. A `name` in the
/// last position has no value and is ignored without an error.
pub(crate) fn value_after(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .skip(1)
        .collect::<Vec<_>>()
        .windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
}

/// How the server runs: `--dev` (or `PATHWARD_DEV=true`), `--pathways-qualify`, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathwaysMode {
    Development,
    Production,
    Qualification,
}

impl PathwaysMode {
    pub(crate) fn selected() -> Result<Self> {
        let dev_env = std::env::var("PATHWARD_DEV").unwrap_or_else(|_| "false".to_string()) == "true";
        Self::from_args(&process_argv(), dev_env)
    }

    /// The mode for `args` (the whole argv) when `PATHWARD_DEV=true` is `dev_env`.
    pub(crate) fn from_args(args: &[String], dev_env: bool) -> Result<Self> {
        let dev = has_flag(args, DEV.name) || dev_env;
        let qualification = has_flag(args, PATHWAYS_QUALIFY.name);
        if dev && qualification {
            return Err(Error::bad_parameter(format!(
                "{} cannot be combined with {} or PATHWARD_DEV=true",
                PATHWAYS_QUALIFY.name, DEV.name
            )));
        }
        Ok(if qualification {
            Self::Qualification
        } else if dev {
            Self::Development
        } else {
            Self::Production
        })
    }

    pub(crate) fn is_development(self) -> bool {
        matches!(self, Self::Development)
    }
}

/// Every flag, in name order. The reference page is generated from this table.
#[cfg(test)]
pub(crate) const SERVER_FLAGS: &[ServerFlag] = &[
    ACTIVATE_WORKLOAD_ISSUER,
    CONFIG,
    DEV,
    PATHWAYS_INSPECT,
    PATHWAYS_QUALIFY,
    PRINT_PUBLIC_CA,
    REPLACE_SESSION_POLICY,
];

/// The flag called `name`, if the table lists it.
#[cfg(test)]
pub(crate) fn lookup(name: &str) -> Option<&'static ServerFlag> {
    SERVER_FLAGS.iter().find(|flag| flag.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    fn argv(list: &[&str]) -> Vec<String> {
        std::iter::once("pathward-server")
            .chain(list.iter().copied())
            .map(str::to_string)
            .collect()
    }

    // Characterization of the hand-matched command line (task 8.3). These pin today's behavior.

    #[test]
    fn flag_characterization_print_public_ca_is_matched_anywhere_after_the_program_name() {
        assert!(has_flag_after_program(&argv(&["--print-public-ca"]), "--print-public-ca"));
        assert!(has_flag_after_program(
            &argv(&["--dev", "--bogus", "--print-public-ca"]),
            "--print-public-ca"
        ));
        // The program name itself is not a flag.
        let first = vec!["--print-public-ca".to_string()];
        assert!(!has_flag_after_program(&first, "--print-public-ca"));
        // Exact match only: no prefixes, no `=value` form, no case folding.
        assert!(!has_flag_after_program(&argv(&["--print-public-ca=1"]), "--print-public-ca"));
        assert!(!has_flag_after_program(&argv(&["--print-public"]), "--print-public-ca"));
        assert!(!has_flag_after_program(&argv(&["--PRINT-PUBLIC-CA"]), "--print-public-ca"));
        assert!(!has_flag_after_program(&argv(&[]), "--print-public-ca"));
    }

    #[test]
    fn flag_characterization_dev_comes_from_the_flag_or_the_environment() -> TestResult {
        assert_eq!(PathwaysMode::from_args(&argv(&[]), false)?, PathwaysMode::Production);
        assert_eq!(PathwaysMode::from_args(&argv(&["--dev"]), false)?, PathwaysMode::Development);
        assert_eq!(PathwaysMode::from_args(&argv(&[]), true)?, PathwaysMode::Development);
        assert_eq!(
            PathwaysMode::from_args(&argv(&["--x", "--dev", "--y"]), false)?,
            PathwaysMode::Development
        );
        // `--dev=true` and `-dev` are not the flag; unknown arguments are ignored.
        assert_eq!(
            PathwaysMode::from_args(&argv(&["--dev=true", "-dev", "dev"]), false)?,
            PathwaysMode::Production
        );
        // A flag's value is matched like any other argument.
        assert_eq!(
            PathwaysMode::from_args(&argv(&["--config", "--dev"]), false)?,
            PathwaysMode::Development
        );
        Ok(())
    }

    #[test]
    fn flag_characterization_pathways_qualify_selects_qualification_and_refuses_dev() -> TestResult {
        assert_eq!(
            PathwaysMode::from_args(&argv(&["--pathways-qualify"]), false)?,
            PathwaysMode::Qualification
        );
        let flag_and_flag = PathwaysMode::from_args(&argv(&["--dev", "--pathways-qualify"]), false);
        let flag_and_env = PathwaysMode::from_args(&argv(&["--pathways-qualify"]), true);
        for refused in [flag_and_flag, flag_and_env] {
            let message = refused.err().map(|e| e.to_string()).unwrap_or_default();
            assert!(message.contains("--pathways-qualify cannot be combined with --dev"), "{message}");
        }
        Ok(())
    }

    #[test]
    fn flag_characterization_config_takes_the_next_argument() -> TestResult {
        assert_eq!(config_path(&argv(&[]))?, None);
        assert_eq!(config_path(&argv(&["--dev"]))?, None);
        assert_eq!(config_path(&argv(&["--config", "a.yaml"]))?, Some("a.yaml".to_string()));
        assert_eq!(
            config_path(&argv(&["--dev", "--config", "a.yaml", "--config", "b.yaml"]))?,
            Some("a.yaml".to_string())
        );
        // The value is whatever follows, even another flag.
        assert_eq!(config_path(&argv(&["--config", "--dev"]))?, Some("--dev".to_string()));
        // `--config=a.yaml` is not the flag.
        assert_eq!(config_path(&argv(&["--config=a.yaml"]))?, None);
        // `--config` last has no value: an error that names the flag.
        let message = config_path(&argv(&["--dev", "--config"]))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(message.contains("--config needs a YAML path"), "{message}");
        Ok(())
    }

    #[test]
    fn flag_characterization_replace_session_policy_takes_the_next_argument() {
        let name = "--replace-session-policy";
        assert_eq!(value_after(&argv(&[name, "policy-a"]), name), Some("policy-a".to_string()));
        assert_eq!(
            value_after(&argv(&["--dev", name, "policy-a", name, "policy-b"]), name),
            Some("policy-a".to_string())
        );
        assert_eq!(value_after(&argv(&[name, "--dev"]), name), Some("--dev".to_string()));
        // Last position, absent, or `=value`: silently no value.
        assert_eq!(value_after(&argv(&["--dev", name]), name), None);
        assert_eq!(value_after(&argv(&[]), name), None);
        assert_eq!(value_after(&argv(&["--replace-session-policy=p"]), name), None);
        // The program name is not part of the search.
        let first = vec![name.to_string(), "p".to_string()];
        assert_eq!(value_after(&first, name), None);
    }

    #[test]
    fn flag_characterization_activate_and_inspect_are_plain_switches() {
        for name in ["--activate-workload-issuer", "--pathways-inspect"] {
            assert!(has_flag(&argv(&[name]), name));
            assert!(has_flag(&argv(&["--dev", "--bogus", name]), name));
            let with_value = format!("{name}=true");
            assert!(!has_flag(&argv(&[with_value.as_str()]), name));
            assert!(!has_flag(&argv(&[]), name));
        }
        // They are independent switches.
        let both = argv(&["--activate-workload-issuer", "--pathways-inspect"]);
        assert!(has_flag(&both, "--activate-workload-issuer"));
        assert!(has_flag(&both, "--pathways-inspect"));
    }

    #[test]
    fn flag_characterization_unknown_flags_are_ignored_everywhere() -> TestResult {
        let unknown = argv(&["--no-such-flag", "value", "-x", "--help", "--version"]);
        assert_eq!(config_path(&unknown)?, None);
        assert_eq!(value_after(&unknown, "--replace-session-policy"), None);
        assert_eq!(PathwaysMode::from_args(&unknown, false)?, PathwaysMode::Production);
        for name in ["--print-public-ca", "--activate-workload-issuer", "--pathways-inspect"] {
            assert!(!has_flag(&unknown, name));
        }
        Ok(())
    }

    // The flag table (task 8.3, 8.4).

    #[test]
    fn the_table_lists_every_flag_once_in_name_order() {
        let names: Vec<&str> = SERVER_FLAGS.iter().map(|f| f.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted, "SERVER_FLAGS must be sorted by name, without duplicates");
        for flag in SERVER_FLAGS {
            assert!(flag.name.starts_with("--") && flag.name.len() > 2, "{}", flag.name);
            assert!(flag.name.chars().all(|c| c.is_ascii_lowercase() || c == '-'), "{}", flag.name);
            assert!(!flag.help.is_empty() && flag.help.ends_with('.'), "{}", flag.name);
            assert!(!flag.value.is_some_and(str::is_empty), "{}", flag.name);
        }
    }

    #[test]
    fn lookup_finds_listed_flags_only() {
        for flag in SERVER_FLAGS {
            assert!(lookup(flag.name).is_some_and(|found| found.name == flag.name));
        }
        assert!(lookup("--no-such-flag").is_none());
        assert!(lookup("--dev=true").is_none());
    }

    /// Every flag constant declared in this file is in the table.
    #[test]
    fn every_declared_flag_constant_is_in_the_table() {
        let source = include_str!("flags.rs");
        let declared: Vec<&str> = source
            .lines()
            .filter_map(|line| line.trim().strip_prefix("name: \""))
            .filter_map(|rest| rest.split('"').next())
            .filter(|name| name.starts_with("--"))
            .collect();
        assert_eq!(declared.len(), SERVER_FLAGS.len(), "{declared:?}");
        for name in declared {
            assert!(lookup(name).is_some(), "{name} is declared but not in SERVER_FLAGS");
        }
    }

    /// No flag is compared by a literal outside the table: every exact `"--flag"` string literal in
    /// the server sources is a table entry, and no source compares an argument with a literal.
    #[test]
    fn sources_name_flags_only_through_the_table() {
        let sources = [
            ("main.rs", include_str!("main.rs")),
            ("public_ca.rs", include_str!("public_ca.rs")),
            ("recovery.rs", include_str!("recovery.rs")),
            ("egress.rs", include_str!("egress.rs")),
            ("normal_identity.rs", include_str!("normal_identity.rs")),
            ("leaf_tunnel.rs", include_str!("leaf_tunnel.rs")),
        ];
        for (file, source) in sources {
            assert!(
                !source.contains("== \"--") && !source.contains("!= \"--"),
                "{file} compares an argument with a literal flag; use the constants in flags.rs"
            );
            assert!(
                !source.contains("env::args"),
                "{file} reads the process arguments; only flags.rs may"
            );
            for (index, piece) in source.split('"').enumerate() {
                let is_literal = index % 2 == 1;
                let looks_like_flag = piece.starts_with("--")
                    && piece.len() > 2
                    && piece.chars().all(|c| c.is_ascii_lowercase() || c == '-');
                assert!(
                    !(is_literal && looks_like_flag) || lookup(piece).is_some(),
                    "{file}: \"{piece}\" is not in SERVER_FLAGS"
                );
            }
        }
    }

    #[test]
    fn value_flags_are_the_two_that_read_the_next_argument() {
        let with_value: Vec<&str> = SERVER_FLAGS
            .iter()
            .filter(|f| f.value.is_some())
            .map(|f| f.name)
            .collect();
        assert_eq!(with_value, ["--config", "--replace-session-policy"]);
    }
}

/// The generated reference page and the documented-command check (REQ-386, REQ-387, REQ-405).
#[cfg(test)]
mod docs {
    use super::*;
    use std::path::PathBuf;

    const BIN: &str = "pathward-server";

    const INTRO: &str = "`pathward-server` has no command-line parser. It reads its configuration from the environment (see [environment variables](../config/environment-variables.md)) and looks for the flags below by exact match, anywhere on the command line. Every other argument is ignored without an error, so a misspelled flag has no effect. A flag that takes a value reads the next argument; the `--flag=value` form is not recognised. There is no `--help`.";

    fn repository_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn rendered() -> String {
        let rows: Vec<(&str, Option<&str>, &str)> = SERVER_FLAGS
            .iter()
            .map(|flag| (flag.name, flag.value, flag.help))
            .collect();
        pw_docs::render_flag_table(BIN, BIN, INTRO, &rows)
    }

    #[test]
    fn cli_reference_is_current() -> std::result::Result<(), String> {
        pw_docs::check_reference(
            &repository_root(),
            BIN,
            BIN,
            &rendered(),
            pw_docs::bless_requested(),
        )
    }

    /// Why `argv` (program name first) is not a command the server understands, if it is not.
    fn rejection(argv: &[String]) -> Option<String> {
        let mut tokens = argv.iter().skip(1);
        while let Some(token) = tokens.next() {
            if !token.starts_with('-') {
                continue;
            }
            let Some(flag) = lookup(token) else {
                return Some(format!("`{token}` is not a flag of {BIN}"));
            };
            if flag.value.is_some() && tokens.next().is_none() {
                return Some(format!("`{token}` needs a value ({flag})"));
            }
        }
        None
    }

    #[test]
    fn rejection_names_unknown_flags_and_missing_values() {
        let argv = |list: &[&str]| -> Vec<String> {
            std::iter::once(BIN).chain(list.iter().copied()).map(str::to_string).collect()
        };
        assert_eq!(rejection(&argv(&["--dev", "--config", "a.yaml"])), None);
        assert_eq!(rejection(&argv(&[])), None);
        assert!(rejection(&argv(&["--nope"])).is_some_and(|m| m.contains("--nope")));
        assert!(rejection(&argv(&["--config=a.yaml"])).is_some());
        assert!(rejection(&argv(&["-d"])).is_some());
        assert!(rejection(&argv(&["--help"])).is_some());
        assert!(rejection(&argv(&["--dev", "--config"])).is_some_and(|m| m.contains("needs a value")));
        // A value is consumed even when it looks like a flag, as the server does.
        assert_eq!(rejection(&argv(&["--config", "--dev"])), None);
    }

    #[test]
    fn documented_commands_parse() -> std::result::Result<(), String> {
        let found = pw_docs::documented_commands(&repository_root(), BIN).map_err(|e| e.to_string())?;
        let failures: Vec<String> = found
            .commands
            .iter()
            .filter_map(|command| {
                let why = match &command.problem {
                    Some(problem) => Some(problem.clone()),
                    None => rejection(&command.argv),
                };
                why.map(|why| format!("{}:{}: {why}", command.file, command.line))
            })
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "{} documented `{BIN}` command(s) are not valid:\n{}",
                failures.len(),
                failures.join("\n")
            ))
        }
    }
}
