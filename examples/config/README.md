# Configuring a server and an app agent

Start from the **Pathwarden** column. These are inputs to the programs, not inputs to a converter. The Teleport files illustrate the same deployment intent at the assessed Teleport revision; they are not accepted by Pathwarden.

Installing with Helm and Okta? Start with the [fresh-install operator exercise](../../docs/reference/evidence/fresh-install-saml.md). The [supported profiles and pilot reversal](../../docs/reference/teleport-compatibility/migration-release-boundaries.md) distinguish local fixtures from live vendor evidence.

| Configure | Pathwarden input and owner | Teleport comparison |
|---|---|---|
| Control plane | [`pathwarden.yaml`](pathwarden.yaml), `pathward-server --config` | [`server.yaml`](teleport/server.yaml), one daemon with independently enabled services |
| App agent | [`agent.yaml`](agent.yaml), `relay --config` and `pathwardctl relay create --config` | [`agent.yaml`](teleport/agent.yaml), `teleport` instance and `app_service` |
| Okta SAML candidate | [`resources/okta-saml.yaml`](resources/okta-saml.yaml), `pathwardctl sso plan` or `sso draft --file` | [`okta-saml.yaml`](teleport/resources/okta-saml.yaml), a `tctl` resource, **not** a daemon file |

## Server: bind and advertise separately

| Pathwarden v2 key | Type and destination default | Teleport counterpart or difference |
|---|---|---|
| `version` | String, required: `v2` | The source daemon example uses `v3`. Versions are product-specific. |
| `auth_service.cluster_name` | Nonempty string, required | Same key; Teleport can generate a name. Choose a stable name on the destination. |
| `auth_service.workload_issuer_enabled` | Defaults on at fresh bootstrap. Set `false` to install without a trust domain or workload keys. | Retained storage is not a fresh install. |
| `auth_service.workload_trust_domain` | Canonical domain selected by the operator; required on a fresh install unless explicitly disabled. Creates separate X.509 and JWT signers, not workload grants. | Every Auth replica must use the same pinned domain. See [Kubernetes enrollment and role binding](../../docs/installation/configuration/server.md#kubernetes-workload-projection-profile). |
| `proxy_service.web_listen_addr` | Bind address and port, required | Same key. Do not assume the listener port is the port clients use. |
| `proxy_service.public_addr` | One advertised host and port, required | Same key. Teleport can derive a public name; specify the external endpoint here, including any load-balancer port. |
| `proxy_service.data_dir` | Optional path string; SQLite defaults to `/var/lib/pathwarden` | Destination storage for the single-node installation; not a Teleport data directory to reuse. |
| `proxy_service.admin_ui_enabled` | Optional boolean, default `false` | Enables the Pathwarden admin console on the proxy; does not turn the proxy itself on or off. |

The server runs Auth and Proxy together. There is no server `teleport:` stanza, service `enabled` flag, or pass-through for unsupported services. Do not add an agent or a SAML resource to this file. The older [v1 server](server.yaml) is still the appropriate file for v1-only sections. Server section environment overrides and accepted backend policy are distinct: the file initializes the canonical settings, recognized `PATHWARD_*` environment inputs override bootstrap values, and restored, accepted policy takes precedence for the fields it governs. Editing a file does not revoke an accepted policy. See [configuration ownership](../../docs/installation/configuration/server.md#1-configuration-model).

Use canonical environment names even with a v2 file: `PATHWARD_PROXY_LISTEN_ADDR`,
`PATHWARD_PROXY_PUBLIC_ADDR`, `PATHWARD_PROXY_DATA_DIR`, `PATHWARD_PROXY_ADMIN_UI_ENABLED`
and `PATHWARD_DEBUG_LISTEN_ADDR`. There are no `PATHWARD_PROXY_SERVICE_*` aliases. Set the cluster
name in the file; `PATHWARD_CLUSTER_NAME` configures environment-only startup. Persisted policy uses
canonical paths such as `proxy.public_addr`, not authoring paths such as `proxy_service.public_addr`.

## Agent: one app list for provisioning and serving

| Pathwarden v2 key | Type and destination default | Teleport counterpart or difference |
|---|---|---|
| `version` | String, required: `v2` | Source daemon uses `v3`. The older [flat relay](relay.yaml) has **no** version key. |
| `pathwarden.nodename` | String; `relay-1` if omitted | `teleport.nodename`; Teleport ordinarily uses the host name. Give each enrolled agent an explicit unique identity. |
| `pathwarden.proxy_server` | Endpoint string; `127.0.0.1:443` if omitted | `teleport.proxy_server`; use a name reachable from the workload, not a cluster-internal bind address. |
| `pathwarden.proxy_sni` | TLS server-name string; `localhost` if omitted | Set to a name covered by the destination certificate. It is not a CA or an instruction to skip verification. |
| `app_service.apps` | Required nonempty list | Same list location. Teleport uses `app_service.enabled`; Pathwarden selects the workload by running `relay`. |
| `apps[].name`, `apps[].uri` (under `app_service`) | Unique nonempty names and static `http://`, `https://` or `tcp://` upstreams; no credentials in URI authority | Loopback is relative to the relay host or Pod. Native database, Kubernetes API, SFTP and dynamic discovery are [separate migration decisions](../../docs/reference/teleport-compatibility/configuration-mapping.md), not additional URI schemes. |
| `apps[].tcp_ports`, `apps[].tls_ca_pems` | Optional list of unsigned 16-bit ports and list of PEM certificate strings, respectively; both default to `[]` | Pathwarden extensions. Upstream HTTPS trust is separate from cluster enrollment trust. |

Relay precedence is **CLI flags > file > built-in defaults**. `--app-name` and `--app-uri` must be supplied together and replace the list; omit them to consume the registered list. `pathwardctl relay create --config` rejects separate `--node-name`/`--app` arguments. The v2 agent is for apps, not `--kube-upstream`. Unknown fields, mixed flat/service hierarchies, duplicate declarations, and unsupported versions are errors, not warnings. Use the diagnostic's file and field (for example `app_service.apps[1].name`) to fix the owning document.

## Run and provision

For an isolated local control plane, `pathward-server --dev --config examples/config/pathwarden.yaml` uses development-only ephemeral state. For a durable installation, supply the stable `PATHWARD_ENCRYPTION_KEY` and persistent storage, private bootstrap credentials, and appropriate public DNS/TLS; never rely on development tokens. See the [admin guide](../../docs/installation/configuration/server.md). The local examples intentionally use loopback.

1. Authenticate `pathwardctl` to the destination as an authorized administrator. Run `pathwardctl … relay create --config examples/config/agent.yaml --role node,app`. Protect the returned single-use token; do not commit the output or store the token in the YAML.
2. Deliver that token as `PATHWARD_JOIN_TOKEN` and independently verify the cluster's **public** bootstrap CA. Start `relay --config examples/config/agent.yaml --ca /etc/pathwarden/cluster-ca.pem --identity-dir /var/lib/pathwarden/relay`. Persist the identity privately. Do not give the agent an administrator's private key.
3. For Kubernetes, use the [standalone installation walkthrough](../../docs/get-started/1-deploy-a-cluster.md): install Auth/Proxy with `deploy/helm/pathwarden-cluster`, then install the relay with `deploy/helm/pathwarden-kube-agent`. Use the [agent chart's values and immutable ConfigMap example](../../deploy/helm/pathwarden-kube-agent/examples/). Register the exact `relay.yaml` bytes the Pod will mount, with a proxy address reachable from the workload. The server and agent configuration files in this directory are not Helm values.

With local binaries built, run `bash test/config-parity.sh <binary-directory>` from the repository root for an isolated server startup, two-app provisioning and enrolled relay connection. It uses temporary credentials and ports; no Okta tenant or Kubernetes cluster is required.

## SAML resource boundary

[`resources/okta-saml.yaml`](resources/okta-saml.yaml) is a directly authored `kind: saml`, `version: v2` resource. It is read by `pathwardctl sso plan` and `sso draft`, not discovered by a daemon or Helm. The source and destination share the envelope and literal attribute mappings. The destination additionally requires a named callback, independent metadata signer pins and an immutable subject. It does not accept unsolicited login or inline private keys.

Pair the resource with the deployment owner's [scoped registration grant](grants/okta-saml.json) and the referenced material on each server. Set up a **separate** IdP application. [Draft, export the actual SP metadata, test and publish](../../docs/zero-trust-access/sso/saml.md#stage-a-v2-saml-resource). The flat v1 connector remains available to existing deployments.
