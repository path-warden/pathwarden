# syntax=docker/dockerfile:1
# Runtime-only image: the release workflow extracts a verified native archive into the
# build context. No source checkout or compiler is involved in this image build.
ARG WOLFI_BASE_DIGEST
FROM cgr.dev/chainguard/wolfi-base@${WOLFI_BASE_DIGEST} AS runtime
ARG WOLFI_BASE_DIGEST
ARG RELEASE_REVISION
ARG ARCHIVE_SHA256
LABEL org.opencontainers.image.base.name="cgr.dev/chainguard/wolfi-base" \
      org.opencontainers.image.base.digest=$WOLFI_BASE_DIGEST \
      org.opencontainers.image.source="https://github.com/path-warden/pathwarden" \
      org.opencontainers.image.revision=$RELEASE_REVISION \
      org.pathwarden.release.archive.sha256=$ARCHIVE_SHA256
RUN apk add --no-cache ca-certificates libgcc \
 && mkdir -p /var/lib/pathwarden \
 && chown 65532:65532 /var/lib/pathwarden
USER 65532:65532

FROM runtime AS server
COPY --chmod=0555 pathward-server /usr/local/bin/pathward-server
RUN PATHWARD_PUBLIC_CA_FILE=/etc/ssl/certs/ca-certificates.crt /usr/local/bin/pathward-server --print-public-ca >/dev/null
ENTRYPOINT ["/usr/local/bin/pathward-server"]

FROM runtime AS relay
COPY --chmod=0555 relay /usr/local/bin/relay
RUN /usr/local/bin/relay --help >/dev/null
ENTRYPOINT ["/usr/local/bin/relay"]

FROM runtime AS connector
COPY --chmod=0555 connector /usr/local/bin/connector
RUN /usr/local/bin/connector --help >/dev/null
ENTRYPOINT ["/usr/local/bin/connector"]
