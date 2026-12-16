<!-- doc: reference -->
# relay command reference

Generated from the command-line parser by `DOCS_BLESS=1 cargo test -p pw-relay-bin cli_reference_is_current`; do not edit by hand.

Every command also accepts `-h` and `--help`, which print the same usage that this page shows.

## relay

pathwarden reverse-tunnel relay

```text
Usage: relay [OPTIONS]
       relay [OPTIONS] <COMMAND>
```

| Argument | Value | Required | Default | Environment | Description |
|---|---|---|---|---|---|
| `--expected-proxy-addr` | `EXPECTED_PROXY_ADDR` | no | - | - | Require the operator document to name this single proxy; never override its address |
| `--readiness-addr` | `READINESS_ADDR` | no | - | - | Expose only read-only GET /readyz, derived from authenticated supervisor health |
| `--renew-on-start` | - | no | - | `PATHWARD_RENEW_ON_START` | Request authenticated renewal after restoring a durable identity. No effect on initial join |
| `--config` | `CONFIG` | no | - | - | Path to a YAML config file (the source of truth; CLI flags below override individual fields) |
| `--proxy-addr` | `PROXY_ADDR` | no | - | - | Proxy address (host:port) — the single connection point. Overrides config `proxy_addr` |
| `--proxy-sni` | `PROXY_SNI` | no | - | - | SNI / hostname to present to the proxy (must match its server cert). Overrides `proxy_sni` |
| `--ca` | `CA` | no | - | `PATHWARD_ROOT_CA` | Root CA PEM file used to verify the proxy before enrollment |
| `--token` | `TOKEN` | no | - | `PATHWARD_JOIN_TOKEN` | Join token (secret — never read from the config file) |
| `--k8s-token-file` | `K8S_TOKEN_FILE` | no | - | `PATHWARD_JOIN_K8S_TOKEN_FILE` | Projected Kubernetes ServiceAccount JWT file, read only during initial bootstrap |
| `--node-name` | `NODE_NAME` | no | - | - | Node name to register as. Overrides config `node_name` |
| `--app-name` | `APP_NAME` | no | - | - | Single application name to serve (with --app-uri, replaces config `apps`) |
| `--app-uri` | `APP_URI` | no | - | - | Upstream URI for --app-name, e.g. tcp://127.0.0.1:8080 |
| `--identity-dir` | `IDENTITY_DIR` | no | `/var/lib/pathwarden/relay` | `PATHWARD_IDENTITY_DIR` | Durable relay identity directory. The join token is never persisted |
| `--kube-upstream` | `KUBE_UPSTREAM` | no | - | - | Upstream Kubernetes API server (host:port). When set, the relay runs as a KUBE relay instead of an app relay: it forwards proxied kube connections here with identity impersonation (Requirement 12; the pathward-proxy-kube path). Requires joining with the `kube-relay` role |
| `--kube-cluster` | `KUBE_CLUSTER` | no | `pathwarden` | - | Kube cluster name this relay serves (impersonation identity + audit). Only with --kube-upstream |
| `--kube-role` | `KUBE_ROLE` | no | `kube-user` | - | Role that grants kube access; its bearer's certificate may reach this cluster. Only with --kube-upstream |
| `--kube-role-groups` | `KUBE_ROLE_GROUPS` | no | `""` | - | Role→group impersonation map, e.g. "kube-user=viewers;admin=system:masters". Only with --kube-upstream |

| Subcommand | Description |
|---|---|
| `identity-cert` | Print only the current public relay leaf PEM; never starts enrollment |

## relay identity-cert

Print only the current public relay leaf PEM; never starts enrollment

```text
Usage: relay identity-cert [OPTIONS]
```

Also accepts the global options of `relay`.

