# pw-kube — Design

## Purpose

Authenticate and authorize Kubernetes access, map permitted roles to impersonation headers, and own HTTP/upgrade forwarding under live source authority.

## Admission boundaries

`KubeAuthorizer` combines backend authority, roles, locks, cluster selection, and the role-to-Kubernetes-group mapping. It produces trusted impersonation headers and admission checks from an authenticated identity.

`forward::serve_kube_http_guarded` takes an owned downstream stream, upstream address, authorizer, immutable `AuthContext`, serving `SessionRuntime`, optional audit context, and optional parent guard. Authorization and guard enrollment occur before the first upstream dial. A forwarded session composes the parent's source guard with the local Kubernetes authority using `require_authority`; local and remote acknowledgements therefore share one physical transport cleanup boundary.

`relay::KubeChannelHandler` consumes authenticated `pw_identity::forwarded` channels and installs the `pw_session::forwarded` protocol before Kubernetes work. Raw certificate decoding is not a serving authentication API; the obsolete standalone certificate verifier and unguarded HTTP entry point have been removed.

## Impersonation

`impersonation_groups` returns the sorted, deduplicated union of groups mapped from the caller's roles. Unmapped roles contribute no groups. `impersonation_headers` emits `Impersonate-User` and one `Impersonate-Group` per resulting group.

The forwarder strips all inbound `Impersonate-*` headers before adding the trusted values. This includes user, group, UID, and extra headers; a caller cannot override its authenticated identity through HTTP metadata. The upstream Kubernetes API remains the final authority for that impersonated identity.

## HTTP and upgraded streams

The current forwarding implementation handles HTTP/1.1 requests and Content-Length-framed bodies. It checks authority at request boundaries, including keep-alive reuse. A successful `101 Switching Protocols` switches to bidirectional raw forwarding for exec/port-forward protocols rather than interpreting upgraded frames as HTTP.

The guard owns the complete downstream/upstream future, including the upgraded copy. Credential expiry, lock/policy invalidation, continuity failure, and runtime shutdown cancel that ownership. Both directions are dropped before stopped acknowledgement. With a forwarded parent, remote `STOPPED` additionally waits for local authority cleanup; observing EOF alone is not sufficient source-side proof.

Exec and port-forward paths carry operation-specific audit context. This lifecycle cutover does not replace the existing HTTP parser or add upstream TLS policy.

## Verification

Tests cover group union and trusted header injection, removal of caller impersonation, request/response forwarding, and upgraded byte streams. Guarded fixtures use possession-derived transport contexts and exercise live authority invalidation rather than substituting raw DER for authentication.

The proxy suite also runs the actual `KubeChannelHandler` over authenticated forwarded SSH,
with an independent relay backend. It exchanges upgraded bytes and requires upstream closure
before a cross-replica source lock can succeed.
