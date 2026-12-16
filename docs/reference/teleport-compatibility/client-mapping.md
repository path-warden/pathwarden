<!-- doc: reference -->
# Client workflow mapping

For readers coming from Teleport: the Pathwarden counterpart of each client workflow, and what counts as evidence that the counterpart actually works.

None of the Teleport commands is a prerequisite for Pathwarden. They appear here only to identify which workflow is being replaced. The [User Guides](../../user-guides/index.md) describe each Pathwarden workflow on its own terms, without reference to Teleport.

## The mapping

| Teleport workflow | Pathwarden counterpart | Acceptance evidence |
|---|---|---|
| Web UI; `tsh login --proxy=… --auth=…` | `/web/login`, and `pathward login --browser --auth <name>` | A named, signed login obtains a session. Removing the required group denies a fresh login. An unassigned application request fails even when the login succeeded. |
| `tsh ssh ubuntu@node-a` | `pathward ssh ubuntu@node-a`, **then OpenSSH** | The approved command runs as the intended OS user on the verified host. Another principal, or an independently issued SSH certificate, fails. |
| `tsh kube login workloads`, then `kubectl` | A running `pathward kube` loopback bridge and its own kubeconfig | The approved target receives the verified user and mapped groups. Another target is denied, and client impersonation headers cannot replace them. |
| Machine ID `tbot start -c …` | `connector --config …` with a separately authorized bot identity | A real consumer reaches the intended application after renewal. Expired credentials cannot keep an existing forward alive or open a new one. |

## What does not carry across

**Enrolment and output formats are not interchangeable.** A connector is not a `tbot` replacement at the file level. Its credential outputs are not SPIFFE identities and not drop-in `tbot` outputs, and `pathwardctl relay create` emits a node or relay token rather than a bot token.

**A successful login is not authorization.** This is the difference that most often produces a false positive during a migration. Authentication establishes identity; the role decides what is reachable. Prove both with a matching allow and denial.

**Profiles do not migrate.** Never load `.tsh`, Teleport roots, cookies, recordings, sealing keys or relay tokens into a Pathwarden installation. Use independent destination DNS, provider registration, keys, client profiles and audit, and keep the source login and locks intact while migrating.

## Two commands, not one, for SSH and Kubernetes

Both SSH and Kubernetes are two-step in Pathwarden, which surprises people expecting a single `tsh` invocation:

- For SSH, the first command requests **principals** and writes a certificate; OpenSSH then makes the connection, and the host enforces the decision. The hostname printed by the first command is not an authorization result.
- For Kubernetes, a local bridge process must stay running. The kubeconfig points at that loopback bridge, not at a reusable cluster credential, so stopping the process breaks subsequent requests.

## Related

- [User Guides](../../user-guides/index.md) — each workflow described without Teleport terms.
- [Capability comparison](capability-comparison.md) — the component-by-component comparison.
- [Migrate from Teleport](../../get-started/migrate-from-teleport.md) — the migration procedure.
- [Configuration mapping](configuration-mapping.md) — protocol and agent boundaries.
