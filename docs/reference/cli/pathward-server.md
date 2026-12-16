<!-- doc: reference -->
# pathward-server command reference

Generated from the flag table in the source by `DOCS_BLESS=1 cargo test -p pathward-server cli_reference_is_current`; do not edit by hand.

`pathward-server` has no command-line parser. It reads its configuration from the environment (see [environment variables](../config/environment-variables.md)) and looks for the flags below by exact match, anywhere on the command line. Every other argument is ignored without an error, so a misspelled flag has no effect. A flag that takes a value reads the next argument; the `--flag=value` form is not recognised. There is no `--help`.

| Flag | Value | Description |
|---|---|---|
| `--activate-workload-issuer` | - | Record activation of the workload issuer for the configured trust domain in the durable backend, then exit without starting services; restart Auth afterwards to serve the domain. Refused with `--dev`, with `--pathways-inspect`, and during an explicit restore. |
| `--config` | `PATH` | Load the base configuration from this YAML file instead of the built-in defaults. The next argument is the path, whatever it is, so `--config --dev` reads a file named `--dev`; `--config` as the last argument is an error. The `--config=PATH` form is not recognised. |
| `--dev` | - | Development mode: an in-memory backend, an ephemeral encryption key and CA, and trusted clusters disabled. `PATHWARD_DEV=true` has the same effect. Cannot be combined with `--pathways-qualify`. |
| `--pathways-inspect` | - | Print `pathways-executable-sha256`, `pathways-configuration-sha256` and `pathways-configuration-revision` for the effective configuration to standard output, then exit without starting services. Cannot be combined with `--activate-workload-issuer`. |
| `--pathways-qualify` | - | Run isolated Pathways qualification. Requires `PATHWARD_PATHWAYS_ENABLED=true`, loopback listeners, no federation join token and tunnel readiness, and loads the capability profile named by `PATHWARD_QUALIFICATION_PROFILE`. Cannot be combined with `--dev` or `PATHWARD_DEV=true`. |
| `--print-public-ca` | - | Print the PEM public CA bundle named by `PATHWARD_PUBLIC_CA_FILE` to standard output, then exit before any configuration is loaded. The file must contain certificates only; the command fails when the variable is unset or the file is invalid. |
| `--replace-session-policy` | `FINGERPRINT` | Replace the accepted web-session policy at startup. The value is the fingerprint of the policy that is accepted now, which the server reports when a different policy is refused; startup fails when it does not match or when no accepted policy exists. As the last argument, with no value, it is ignored. |
