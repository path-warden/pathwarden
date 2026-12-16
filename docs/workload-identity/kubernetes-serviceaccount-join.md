<!-- doc: reference capability -->
# Kubernetes ServiceAccount join

> **Status:** Available · [Evidence](../../crates/join/)

A pod presents its projected ServiceAccount token to the join endpoint, and the cluster verifies it **offline** against a configured key set. No shared secret exists and no call is made to the Kubernetes API server, so no operator ever copies a token into a workload.

Two details carry the security of this path:

- The signature algorithm is pinned to the **key type**, never read from the token header. Trusting the header is what makes algorithm-confusion attacks work, so the header is not consulted.
- The namespace and service-account allowlist is **fail-closed**. An identity not on the list is refused rather than admitted by default.

For the step-by-step procedure, see [Get started with workload identity](getting-started.md). This page records what the drills actually qualify, and the boundaries each result stops at.

Two independent standalone drills cover durable trust recovery and initial Kubernetes
ServiceAccount enrollment. Neither qualifies a second server replica or a shared relay identity.

## What is qualified

`pw-authclient` enrollment contains two deliberately separate trust domains:

- The live TLS/SSH/JWT CA views contain public verification keys, generation, phase,
  validity and overlap metadata. CA rotation signs a new view and retains the old
  generation only for its declared overlap/retirement window.
- Enrollment also stores a recovery certificate and a recovery CA anchor. The anchor
  is independently enrolled and is used only on the dedicated
  `pathward-ca-recovery` mTLS channel. Recovery cannot replace its own anchor and
  does not grant normal user authority.

The agent must persist the enrollment before leaving the online window. On restart it
may use a still-valid view. Once the finite view is stale, a join token or static root
is not a fallback: the agent must obtain a newer, signed view over authenticated
recovery and then install it monotonically. A response signed by a foreign recovery
CA, a different cluster, a different CA class, or a rollback generation is rejected.

The executable qualification is:

```sh
cargo test -p pw-authclient --test renewal offline_agent_recovers_after_stale_view_without_fallback
```

The test persists enrollment by serialization and rotates the test CA. A client with its old roots rejects the rotated server; the test separately checks that the original signed view is unusable past its expiry. Over a real mTLS fixture it fetches the committed signed view, installs it, sends the acknowledgement, and verifies the rotated server on a normal request. An unrelated recovery root is rejected. This exercises the client protocol, not a running chart agent or an acknowledgement committed by a production server.

For the separate **federated leaf** case, `cargo test -p pathward-server offline_leaf_recovers_both_retired_transport_views_over_pinned_recovery` exercises the real recovery authority after both overlap deadlines. That is not evidence that a projected Kubernetes token can enroll a chart agent.

## Rotation is not attestation

CA/JWKS rotation changes the keys used to verify already-authorized certificate or
JWT material. The projected-token profile verifies the cluster issuer's signed
ServiceAccount identity, validity and audience. An explicit operator mapping and a
registered relay definition bind it to exactly one node. This is **offline**
verification, not TokenReview, live pod-existence verification, hardware attestation,
or proof that the token was not copied. Keep the token lifetime short and protect the identity volume.

## Kubernetes issuer/audience/subject boundary

The `pw-join` verifier checks all of the following against operator-provisioned JWKS:

1. `iss` exactly equals the configured cluster issuer;
2. `aud` contains a configured expected audience (not merely any audience);
3. `exp`/time validity and the pinned signature algorithm/key are valid; and
4. `sub` exactly matches an allowed `system:serviceaccount:<namespace>:<name>` subject.

A wrong issuer, wrong audience, expired token, unknown signing key, or another
ServiceAccount must fail closed. Namespace/service-account subject allowlists are
part of the authority fingerprint and changes require a new committed authority
revision; they are not inferred from a chart `tokenName`.

`test/wp7-kubernetes-enrollment.py OLD_KUBECONFIG NEW_KUBECONFIG BIN_DIR` uses two disposable clusters with the same issuer and distinct signing keys. The kubelets mount short-lived audience-bound tokens; the test uses a separate newly registered relay for each successful initial issuance. Reusing the name of an already enrolled relay is **not** a valid way to test signer rotation. The long-lived relay restores its private identity without reading a bootstrap token.

## Relay, client, and chart support

The relay currently supports the authenticated TLS/ALPN path and the connector client
supports durable credentials, renewal, and the dedicated recovery client. The client
can refresh finite trust over recovery; it cannot discover an initial root, silently
trust a new root, or turn recovery into ordinary API authority.

**Existing delegated-join clients:** without a relay binding, the requested target must now be the verified `namespace:name`, not an arbitrary hostname. To retain a different native relay name, register it and configure the exact account→node mapping before switching the client. Do not broaden the subject allowlist to preserve an alias.

`PATHWARD_KUBE_AGENT_PROJECTED=1 bash deploy/scripts/tests/kube-agent-install.sh SERVER_IMAGE RELAY_IMAGE PYTHON_IMAGE` exercises the standalone chart and separate app release on a disposable kind cluster. With explicitly staged native images the drill rejected a wrong ServiceAccount, reached both assigned upstreams, denied the unassigned user, restored the retained identity, renewed the certificate and upgraded the relay ConfigMap. The two-signer drill above separately covers key retirement; neither exercise qualifies a managed Kubernetes provider or a published image.

For the candidate `roles: app` workload, pre-create the ServiceAccount and register the relay. Use `kubernetesJoin.existingConfigMap` on the standalone cluster chart for the pinned JWKS, exact issuer, audiences, canonical `namespace:name` subjects and JSON `relayBindings` mapping each authorized subject to one reviewed node. Register only the required `node`/`app` roles. Configure `joinParams.method: kubernetes`, `serviceAccountName` and `audience` on the separate agent chart; leave `existingSecret` empty. The ordinary ServiceAccount token remains unmounted. The kubelet rotates the explicit projection, and the relay reads it during bootstrap, not as a static Secret. Protect the PVC: another pod mounting an existing identity is **not** a fresh enrollment test.

Roll issuer keys by distributing a new immutable ConfigMap containing both old and new public keys and restarting the server. Only retire the old key after the planned overlap; roll the new-only bundle and verify rejection using an unexpired old token. Do not discover keys dynamically from the presenting workload. No IAM, CI, hardware or SPIFFE attestation, automatic issuer discovery, shared relay PVC, or Kubernetes API proxying is implied.
