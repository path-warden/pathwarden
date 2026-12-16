<!-- doc: landing -->
# Operations

Running a Pathwarden deployment after it is installed.

- [Upgrades](upgrades.md) — registering a signed artifact, advertising a version, and the writer drain that has to happen first.
- [Backup and restore](backup-and-restore.md) — the cold SQLite restore, and why a restore needs two artifacts rather than one.
- [Availability](availability.md) — what pod-loss and replica testing has actually qualified, and the boundary of each result.
- [Certificate authority rotation](ca-rotation.md) — rotating the TLS, SSH and JWT authorities within the grace period.
- [Monitoring](monitoring.md) — the localhost health, readiness, metrics and log-level endpoints, and what readiness does not mean.
- [Load testing](load-testing.md) — the load and soak harness, its measurement matrix and thresholds.

Two things on this page are worth stating once rather than per page. The supported topology is **one writer**, whatever the backend. And a Helm rollback is **not** a restore: it does not undo a backend change, and it does not revoke anything.
