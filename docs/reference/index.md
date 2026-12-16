<!-- doc: landing -->
# Reference

Generated command, configuration and API material, the resource schemas, the version policy, compatibility mappings and qualification evidence.

## Generated from the source

These pages are regenerated from the code and a test fails when a committed page goes stale, so they cannot drift from what the binaries actually accept.

- [CLI reference](cli/index.md) — the generated command reference for `pathward`, `pathwardctl`, `pathward-server`, `relay` and `connector`.
- [Configuration reference](config/index.md) — the environment variables the code reads, and the Helm values each chart requires.
- [API reference](api/index.md) — the auth service routes, generated from the route table.

## Written and maintained by hand

- [Resource reference](resources/index.md) — the role, SSO connector and workload identity schemas.
- [Audit event reference](audit-event-reference.md) — the event kinds in the durable stream, grouped by what they record.
- [Versioning and skew](versioning-and-skew.md) — what MAJOR, MINOR and PATCH mean per surface, the supported skew, and how the auto-upgrade path enforces it.
- [Release notes](release-notes.md) — how to read a release before upgrading.
- [Desktop access](desktop-access.md) — why remote desktop access does not exist, and what `bins/pathward-desktop` actually is.

## Comparison and evidence

- [Teleport compatibility](teleport-compatibility/index.md) — the capability comparison and the configuration, client, SSO, platform, recording-history and migration-boundary mappings.
- [Evidence](evidence/index.md) — qualification records, and how to read what each evidence grade establishes.

Before upgrading, read the [versioning and upgrade policy](versioning-and-skew.md).
