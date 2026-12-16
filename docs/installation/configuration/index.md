<!-- doc: landing -->
# Configuration

Pathwarden's effective configuration has three layers, applied in this order:

1. **A YAML file.** The [configuration examples](../../../examples/config/README.md) show the `v2` service sections. Existing `v1` files retain their own section names. Do not mix document versions.
2. **Environment variables**, which override the file. There are two forms: direct-read operational variables such as `PATHWARD_PG_URL`, and section overrides of the form `PATHWARD_<SECTION>_<KEY>`. Unknown keys in a recognized section fail at startup, and not every `PATHWARD_*` name is a section override.
3. **Accepted backend policy changes.** Audited, runtime-mutable patches override bootstrap values across replicas and survive a restart.

The third layer is the one that surprises people. Editing a configuration file does **not** discard an accepted policy override; changing it requires submitting another audited patch. A patch that is not runtime-mutable stays staged until restart and does not change the running policy early.

- [Server configuration](server.md) — the control plane's configuration surface.
- [Relay configuration](relay.md) — the document a relay enrols and runs with.
- [Connector configuration](connector.md) — the caller-side agent's configuration.

The generated [environment variable reference](../../reference/config/environment-variables.md) lists every variable the code actually reads, including the names that are rejected as legacy.
