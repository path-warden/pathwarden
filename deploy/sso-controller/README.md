# Pathwarden SSO connector controller

Each controller watches one namespace. `test/oidc` manages `test-oidc`; namespace hyphens become underscores before joining, so two namespaces cannot produce the same connector name. `spec.resource` is a connector document without `name`, `schema_version`, `revision` or `enabled`. Secret fields accept only `env:NAME` references. Pathwarden, not the controller, resolves them against the cluster/name/registration grant. The pod's own mTLS credential is a separate Secret in its namespace.

## Install

Build and publish the image, then install into the one authorized namespace:

```sh
# Use the matching static CLI image built by deploy/docker/Dockerfile --target ctl.
docker build --build-arg PATHWARDCTL_IMAGE=pathwarden-ctl:local -t pathwarden-sso-controller:local .
kubectl create namespace pathwarden-system
kubectl apply -f crd.yaml
kubectl apply -f install.yaml
```

Make the built image available to the cluster; use a reviewed digest in production. Provision `pathwardenctl-mtls` with `proxy-addr`, `tls.crt` and `tls.key`. Seed a writable `pathwardenctl-trust` PVC with the independent operator trust enrollment as `trust.json` (CLI trust refresh uses atomic replacement). Do not put credential contents in the CR, state or manifests. The service account has no Secret or cluster-wide permissions; reserve the CR status subresource for the controller. Restrict create/update/delete of these CRs to operators delegated the namespace's SSO registrations.

## Lifecycle and safety

Each reconciliation compares typed desired intent with the durable draft using read-only `sso plan`. Changes stage a new inactive candidate; they never replace the active publication without proof. A pre-existing connector requires both exact `importRevision` (the current head, not the candidate) and matching intent. If the controller loses the status update after creating a draft, inspect it and explicitly import that revision. Deletion uses only the head acquired by the CR; a newer head, default or last recovery route blocks it. Set `retainOnDelete: true` **before** deleting a CR to release management without withdrawing the connector. Never remove a stuck finalizer as a substitute for verifying the active route.

For activation, sign in under your own identity, run the `sso test` browser handoff and set `testedBy` and `candidateRevision` to that exact result. The server checks policy, trust material, expiry and tester at publication. A status of `Staged` is not a successful authentication or activation. `PublishBlocked` requires inspecting the current revision and completing a new human test, not copying old proof. Keep an independent, tested recovery login before changing any default.


## Acceptance

`acceptance.sh` requires an isolated Kubernetes API with this CRD/controller, a real browser `CALLBACK_DRIVER` taking a candidate revision, a registered `CONNECTOR_FILE`, `PATHWARDCTL` and `TESTED_BY`. It creates `test/oidc`, tests publication before and after the callback, edits and retests, retains and imports the active head, then deletes it. Never point the acceptance lane at a production cluster.

For a complete disposable Pathwarden/Keycloak run, apply `crd.yaml` to an isolated cluster and grant the `install.yaml` service-account Role/RoleBinding in an empty `test` namespace. Build the Go controller. With `kubectl` and Docker on `PATH`, run:

```sh
KUBECONFIG=/private/test-admin.yaml CONTROLLER_KUBECONFIG=/private/test-controller.yaml \
  SSO_CONTROLLER_BIN=/tmp/sso-controller ./run-fixture.sh SERVER_IMAGE /path/to/pathward /path/to/pathwardctl
```

The `spec.resource` admission fields are generated from `pathwardctl sso schema | python3 resource-schema.py`. Regenerate the `resource` block in `crd.yaml` when the typed protocol changes. Kubernetes validates the structural shape, including reference syntax; Pathwarden validates the selected protocol, roles, and the enrolled destination.
