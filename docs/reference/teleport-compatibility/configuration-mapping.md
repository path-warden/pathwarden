<!-- doc: reference -->
# Workload agent and protocol boundaries

The [source agent](../../../examples/config/teleport/agent.yaml) and [destination agent](../../../examples/config/agent.yaml) are independently authored static app examples. The destination workload chart installs an application relay **in** Kubernetes. It does not give a user access **to** Kubernetes. Install it only for `roles: app`. For any row below that an estate relies on, retain the source workflow; do not migrate its users on the strength of an app smoke test.

| Teleport declaration or workflow | Pathwarden behavior today | Evidence required before moving that dependency |
|---|---|---|
| `kubernetes_service`, workload `roles: kube` | v2 rejects the service declaration and the workload chart rejects the role, including mixed roles. Native Kubernetes forwarding exists, but the [forwarder](../../../services/kube/src/forward.rs) opens a TCP connection to its upstream. Relay-to-proxy mTLS is not authenticated HTTPS to the API server. The app chart mounts no ServiceAccount token and grants no impersonation RBAC. | A distinct kube agent must verify the API server CA/name and authenticate with a scoped ServiceAccount. Against a stock API server prove allowed and denied verbs/namespaces, exec and port-forward; observe the mapped user/groups, reject untrusted CA/credentials, and verify audit and expiry. Do not disable TLS or grant cluster-admin to make a fixture pass. |
| `discovery_service`, `app_service.resources`, workload `roles: discovery` | No dynamic selector reconciliation. A named app under `app_service.apps` can be registered explicitly; it is **not** a selector, watch or automatic deregistration. v2 rejects a service or selector even if the same file contains a usable static app. | Implement scoped list/watch, reconciliation on restart, access removal on relabel/delete and audit. Observe add, update, delete and watch interruption against the actual source of inventory; ensure stale entries no longer authorize access. |
| `db_service.databases`, `roles: db`, or native database login | No supported DB chart profile. The [proxy's database dispatch](../../../services/proxy/src/lib.rs) rejects the connection while its native coordinator is unwired. A PostgreSQL URI is not a relay app URI. A manually declared `tcp://` tunnel carries bytes, not a database user, query policy or database audit trail. | Wire protocol-specific admission, authenticated upstream TLS and identity, database/user selection and audit. Demonstrate a native client query, denial for the wrong identity/DB, and session expiry without a generic TCP fallback. Qualify each advertised database protocol. |
| SSH `sftp` subsystem / file transfer | The [SSH service](../../../services/ssh/src/server.rs) rejects subsystem requests. A shell certificate or a successful SSH command proves neither SFTP nor per-file access. `sftp://` is not an application URI. Do not replace a file-transfer policy with shell access. | Implement an authorized file-transfer endpoint with scoped path/operation checks; exercise a native client read/write, a denied operation, revocation/expiry and file-operation audit. |

**What fails, and when.** For `version: v2`, the server and relay name the unsupported section (`kubernetes_service`, `db_service`, `discovery_service`, `ssh_service` or `app_service.resources`). The app relay names `app_service.apps[N].uri` for an unsupported target. Registration checks the complete app list *before* minting a join token or replacing the catalog generation. Use `http://`, `https://` or `tcp://` only for actual static application targets; using `https://` to reach a database or API server does not confer that protocol's authorization model. No source passwords, tokens or private keys belong in app URIs. Existing enrollments and their trust policy are not rewritten.

**Repeatable checks** (repository root, no cluster credentials):

```sh
cargo test --locked -p pw-config --lib relay::tests
cargo test --locked -p pw-adminops --lib native_protocol_in_mixed_app_list_leaves_catalog_and_tokens_untouched
bash deploy/scripts/tests/kube-agent-chart.sh
```

These checks cover authoring, registration and Helm render/schema rejection. They do not qualify any of the four native workflows above.
