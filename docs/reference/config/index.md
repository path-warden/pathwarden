<!-- doc: landing -->
# Configuration reference

- [Environment variables](environment-variables.md) — every `PATHWARD_*` variable the code reads, generated from the source, including the names rejected as legacy.
- [Helm values](helm-values.md) — the values each operator chart requires, and the ones that are hard to reverse.

The environment-variable page is **generated** and a test fails when the committed page goes stale, so it cannot drift from what the loader accepts. The Helm values page is written by hand; each chart's README remains the complete and authoritative values reference.

For the configuration model itself — the three layers and the order they apply in — see [Configuration](../../installation/configuration/index.md), which also covers the server, relay and connector surfaces.
