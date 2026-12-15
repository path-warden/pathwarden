# syntax=docker/dockerfile:1
#
# Multi-stage build for the three pathwarden deployables. One shared `builder` stage compiles all
# three binaries in a single `cargo build` (so workspace dependencies compile exactly once), then
# three thin `distroless/static` final stages each copy a single static binary. Select one with:
#   docker build -f deploy/docker/Dockerfile --target server    -t pathwarden/pathward-server:dev .
#   docker build -f deploy/docker/Dockerfile --target relay     -t pathwarden/relay:dev .
#   docker build -f deploy/docker/Dockerfile --target connector -t pathwarden/connector:dev .
# BuildKit caches the `builder` stage, so the second and third builds reuse the compiled binaries.

# --- Frontend stage: compile the SvelteKit admin console SPA from source (Node), so the image is
# reproducible without relying on the committed ui/build. Its output is copied into the Rust build
# below and embedded by rust-embed. No Node ends up in the runtime image. ---
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS frontend
WORKDIR /ui
COPY services/webadmin/ui/package.json services/webadmin/ui/package-lock.json ./
RUN npm ci
COPY services/webadmin/ui/ ./
RUN npm run build

# Digest-pinned (multi-arch index) for reproducible builds.
FROM --platform=$BUILDPLATFORM rust:1.96-bookworm@sha256:5e2214abe154fe26e39f64488952e5c991eeed1d6d6da7cc8381ae83927f0cfc AS builder
# The repository's `stable` override is intentionally developer-facing and can advance beyond this
# digest-pinned image. Keep release builds on the toolchain shipped by the builder image.
ENV RUSTUP_TOOLCHAIN=1.96.0
ARG BUILDARCH
ARG TARGETARCH
# Native-arch builds only. musl-tools provides musl-gcc for the BUILDER's architecture, so forcing a
# different target arch (e.g. `docker build --platform linux/amd64` on an arm64 host) would link the
# wrong C objects. Fail fast with a clear message instead of a confusing linker error.
RUN if [ "$BUILDARCH" != "$TARGETARCH" ]; then \
      echo "ERROR: cross-arch build unsupported (builder=$BUILDARCH target=$TARGETARCH); build natively" >&2; \
      exit 1; \
    fi
# musl-tools provides musl-gcc, the C compiler ring/rustls need to link statically against musl.
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools protobuf-compiler \
 && rm -rf /var/lib/apt/lists/*
# Map Docker's TARGETARCH to the Rust musl triple so the image matches the kind node architecture
# (amd64 -> x86_64-unknown-linux-musl, arm64 -> aarch64-unknown-linux-musl).
RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-musl  > /triple ;; \
      arm64) echo aarch64-unknown-linux-musl > /triple ;; \
      *) echo "unsupported TARGETARCH=$TARGETARCH" >&2; exit 1 ;; \
    esac \
 && rustup target add "$(cat /triple)"
WORKDIR /src
COPY . .
# Overlay the freshly built SPA so rust-embed (pw-webadmin #[folder = "ui/build"]) embeds it.
COPY --from=frontend /ui/build services/webadmin/ui/build
# Build all three binaries in one invocation. The target dir and cargo caches are BuildKit cache
# mounts (not persisted in the layer), so the produced binaries are copied to /out within this same
# RUN to make them part of the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,id=pathwarden-cargo-target-rust-1.96-${TARGETARCH},target=/src/target \
    TRIPLE="$(cat /triple)" \
 && export CC_"$(echo "$TRIPLE" | tr '-' '_')"=musl-gcc \
 && cargo build --locked --release --target "$TRIPLE" \
      -p pathward-server -p pw-relay-bin -p pw-connector-bin -p pw-mock-bin -p pathwardctl \
 && mkdir -p /out \
 && cp "target/$TRIPLE/release/pathward-server" /out/ \
 && cp "target/$TRIPLE/release/relay" /out/ \
 && cp "target/$TRIPLE/release/connector" /out/ \
 && cp "target/$TRIPLE/release/pathward-mock" /out/ \
 && cp "target/$TRIPLE/release/pathwardctl" /out/

# --- Final images: one static binary each on distroless/static (no shell, no libc, nonroot). ---

FROM gcr.io/distroless/static-debian12:nonroot AS server
COPY --from=builder /out/pathward-server /usr/local/bin/pathward-server
USER nonroot
ENTRYPOINT ["/usr/local/bin/pathward-server"]

FROM gcr.io/distroless/static-debian12:nonroot AS relay
COPY --from=builder /out/relay /usr/local/bin/relay
USER nonroot
ENTRYPOINT ["/usr/local/bin/relay"]

FROM gcr.io/distroless/static-debian12:nonroot AS connector
COPY --from=builder /out/connector /usr/local/bin/connector
USER nonroot
ENTRYPOINT ["/usr/local/bin/connector"]

FROM gcr.io/distroless/static-debian12:nonroot AS mock
COPY --from=builder /out/pathward-mock /usr/local/bin/pathward-mock
USER nonroot
ENTRYPOINT ["/usr/local/bin/pathward-mock"]

FROM gcr.io/distroless/static-debian12:nonroot AS ctl
COPY --from=builder /out/pathwardctl /usr/local/bin/pathwardctl
USER nonroot
ENTRYPOINT ["/usr/local/bin/pathwardctl"]
