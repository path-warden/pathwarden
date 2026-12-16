<!-- doc: landing -->
# Installation and Configuration

This section covers how to configure a Pathwarden deployment and how to run it afterwards.

- [Configuration](configuration/index.md) — the server configuration model and its reference.
- [Operations](operations/index.md) — availability limits, backup and restore, and load testing.

## Build prerequisites

Installed release binaries have no build prerequisites. Building from source requires Rust 1.96 or newer, a Unix-like system and a C toolchain. The connector build also requires `protoc` with the standard Protobuf includes, packaged as `protobuf-compiler` on Debian and Ubuntu. The SAML integration tests use the `openssl` executable.

For Kubernetes, [Deploy a cluster](../get-started/1-deploy-a-cluster.md) lists the Helm, storage, DNS and TLS requirements.
