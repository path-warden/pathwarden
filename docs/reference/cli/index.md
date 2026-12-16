<!-- doc: landing -->
# CLI reference

- [pathward](pathward.md) — the end-user CLI: log in, request application, SSH and Kubernetes access, and manage local credential profiles.
- [pathwardctl](pathwardctl.md) — the administrator CLI: SSO connectors, roles, relays, federation, upgrades, workload identity and the Teleport import.
- [pathward-server](pathward-server.md) — the server binary: the few flags it recognises. It has no argument parser.
- [relay](relay.md) — the reverse-tunnel relay agent for applications and Kubernetes upstreams.
- [connector](connector.md) — the machine-identity connector agent.

The `pathward`, `pathwardctl`, `relay` and `connector` pages are generated from each binary's command-line parser. The `pathward-server` page is generated from the flag table in its source. A test fails when a committed page differs from its generator, and another test parses every command that the documentation shows against the real parser.
