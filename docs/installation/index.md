<!-- doc: landing -->
# Installation and Configuration

How to install Pathwarden, how to configure it, and how to run it afterwards.

## Installing

- [Install binaries](install-binaries.md) — published releases and source builds.
- [Helm charts](helm/index.md) — the three operator charts: the control plane, the application relay and the caller-side connector.
- [Storage backends](storage-backends.md) — SQLite, PostgreSQL and DynamoDB, and why the supported topology is one writer either way.
- [Networking and TLS](networking-and-tls.md) — the single ALPN-routed port, the load-balancer requirement, and the two independent trust paths.

## Configuring and operating

- [Configuration](configuration/index.md) — the three-layer configuration model and the server, relay and connector surfaces.
- [Operations](operations/index.md) — upgrades, backup and restore, availability limits, authority rotation, monitoring and load testing.
- [Production checklist](production-checklist.md) — what to settle before relying on a deployment.

## Build prerequisites

Installed release binaries have no build prerequisites. Building from source requires Rust 1.96 or newer, a Unix-like system and a C toolchain. The connector build also requires `protoc` with the standard Protobuf includes, packaged as `protobuf-compiler` on Debian and Ubuntu. The SAML integration tests use the `openssl` executable.

For Kubernetes, [Deploy a cluster](../get-started/1-deploy-a-cluster.md) lists the Helm, storage, DNS and TLS requirements.
