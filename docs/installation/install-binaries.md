<!-- doc: guide -->
# Install binaries

Obtain `pathward-server`, `relay`, `connector`, `pathward` and `pathwardctl`, either from a published release or by building from source.

## How it works

Published releases ship signed native binaries for Linux on amd64 and arm64, built and attested by the release workflow. Container images and OCI charts are published to the `ghcr.io/path-warden` namespace.

A source build produces the same binaries from the workspace. The release images are built statically against musl and shipped on a minimal base, so an installed binary has no runtime dependency on the build toolchain.

Every component must come from one revision. The private PKI uses ML-DSA-87, and a client that supports TLS 1.3 but not that algorithm fails against it, so a mismatched client does not degrade gracefully — it fails at the handshake.

Chart versions advance independently of the product version. Identify a chart by its own `version`, never by `appVersion` or a container tag.

## Prerequisites

For a published release, none beyond `curl` and a way to verify signatures.

For a source build:

- Rust 1.96 or newer, a Unix-like system and a C toolchain.
- `protoc` with the standard Protobuf includes, packaged as `protobuf-compiler` on Debian and Ubuntu. Only the connector build needs it; installed release binaries do not.
- The `openssl` executable, used by the SAML integration tests.

Cross-architecture container builds are refused by design. The image build fails fast when the build and target architectures differ, so build on the architecture you are targeting.

## Step 1 Choose a release or a source build

Use a published release unless you need to run unreleased code. A release gives you signed artifacts and a digest-pinned image you did not build yourself.

Check the [package list for your release](../../RELEASING.md#install-a-published-version) before assuming an artifact exists. A Git tag alone does not mean a chart or an image was published for it.

## Step 2 Download a published release

Fetch the archive for your architecture from the [releases page](https://github.com/path-warden/pathwarden/releases):

```sh
curl -LO https://github.com/path-warden/pathwarden/releases/latest/download/pathwarden-linux-amd64.tar.gz
tar xf pathwarden-linux-amd64.tar.gz
```

Verify the signature against the release's published digest before installing anything. The archive digest is also recorded as a label on the corresponding container image, so the two can be cross-checked.

## Step 3 Or build from source

From the repository root:

```sh
cargo build --locked --release
```

The binaries are written to `target/release/`, unless `CARGO_TARGET_DIR` is set. `--locked` is not optional in practice: it is what makes the build reproduce the dependency set the release was tested with.

To build only the clients:

```sh
cargo build --locked --release -p pathward -p pathwardctl
```

## Step 4 Build container images, if you need them

The image build is a harness over the workspace, producing five targets: `server`, `relay`, `connector`, `mock` and `ctl`.

```sh
IMAGE_PREFIX=pathwarden IMAGE_TAG=0.1.0-local deploy/scripts/build-images.sh
```

It builds and tags only. It does not push, does not run a container and does not deploy anything. For a shared cluster, set `IMAGE_PREFIX` to a registry namespace you control, push the images, and use the resulting `repository@sha256:…` references.

The chart schemas accept digest references, or tags beginning with a digit. They reject `:dev` and `:latest`, which is deliberate: a floating tag makes the deployed revision unknowable.

## Verify

<!-- verify: no-access-grant -->

Confirm the binaries on your path are the ones you intend to use, rather than an older installed copy:

```sh
command -v pathward pathwardctl pathward-server
```

None of the three binaries exposes a `--version` flag, so the version cannot be read from the command line. Establish identity from the release archive digest or the container image label instead. The archive digest is recorded as a label on the corresponding image, which lets the two be cross-checked, and that digest is what should match the charts you intend to deploy.

Confirm a client actually runs by asking it for help, which needs no cluster:

```sh
pathwardctl --help
```

## Troubleshooting

**The connector build fails on a Protobuf error.** `protoc` is missing or lacks the standard includes. Install `protobuf-compiler`. Only the connector needs it.

**The image build exits immediately with an architecture error.** Cross-architecture builds are refused. Build on the target architecture.

**A client rejects the server's certificate at the handshake.** The client does not support ML-DSA-87. Rebuild or redownload it from the same revision as the server.

**`helm install` rejects the image reference.** Tags like `:latest` and `:dev` are refused by the chart schema. Use a digest, or a tag starting with a digit.

**A chart version does not exist for your tag.** Chart versions advance separately from the product. Select the chart's own version from the tagged source or from the registry.

## Next steps

- [Helm charts](helm/index.md) covers installing the control plane and the agents.
- [Deploy a cluster](../get-started/1-deploy-a-cluster.md) is the end-to-end first install.
- [Versioning and skew](../reference/versioning-and-skew.md) covers which component versions may run together.
