# Install a standalone Pathwarden cluster

This release installs one non-development `pathward-server` (Auth and Proxy in one process), one TCP Service and persistent state. It does not install an agent or require a Teleport export. Keep the [local integration chart](../pathwarden) separate: its dev credentials, claims and workloads do not belong in this release.

## Values a Teleport operator writes

| Teleport cluster values | Pathwarden cluster values | Difference |
|---|---|---|
| `clusterName: workforce` | `clusterName: workforce` | New cluster and keys; this is not an existing Teleport trust domain. |
| `chartMode: standalone` | `chartMode: standalone` | No cloud/scratch mode, split auth/proxy, or `highAvailability` setting. |
| `service.type: LoadBalancer` | `service.type: LoadBalancer` | **TCP passthrough**, one port. Also accepts `ClusterIP` and `NodePort`. |
| TLS certificate management | `tls.existingSecret: workforce-browser-tls` | Existing web certificate and private key only. No ACME controller, generated CA Secret, or client trust override. |
| Teleport service/public addresses | `publicAddr: access.example.com:443` | One advertised DNS name and port, not a URL. Must resolve from each intended client. |

Use the directly installable [standalone values](examples/standalone.yaml). There is no pass-through for `auth.teleportConfig`, no independent replica counts, and no memory backend. Postgres does not enable HA in this release.

## Before installing

1. Choose a separate destination name and point DNS at an L4 endpoint. Route the advertised TCP port to `service.port` (default 443); the Service targets the non-root listener on 8443. `ClusterIP` works only for clients able to resolve and route to it. `NodePort` requires a reachable node port or a TCP load balancer forwarding to it; do not advertise the cluster-only Service port to a client dialing the node. Disable TLS termination, HTTP routing, TLS inspection and PROXY protocol on the forwarding path. Terminating native TLS upstream loses client authentication or ALPN.
2. Build or supply a matching server image with `/readyz` and pin `image.ref` to its digest. The example image name is not evidence of a published build. The [quickstart](../../../docs/get-started/1-deploy-a-cluster.md) includes build and image-loading instructions. Provide a working default StorageClass, set `persistence.storageClass`, or use a dedicated bound `persistence.existingClaim`. Run only one writer per claim.
3. In the destination namespace supply an existing Secret with `sealing-key`, `join-token`, and `admin-password`. Use independent high-entropy values, not Teleport credentials. Back up the sealing key with recovery controls separate from the database. The control plane consumes the password to establish the local recovery administrator (`admin` by default); changing it in the Secret and restarting reconciles that account. The static join token is an app-role bootstrap secret, not an administrator credential or per-workload attestation. Do not distribute the authority Secret as an agent bundle.
4. For browser PKI, provision a `kubernetes.io/tls` Secret (`tls.crt` leaf + intermediates, `tls.key` matching unencrypted private key). The cert must be valid for the advertised DNS name. If omitted, browsers use the cluster-CA identity too. For PostgreSQL set `backend.type: postgres` and `backend.existingSecret` to a separate Secret whose `url` key contains the operator-managed connection URL. A PVC is still required for local server state. Changing the backend or sealing key does **not** migrate data.

5. Managed v2 SAML candidate material is optional. Set `saml.existingSecret` to a
   pre-existing Secret in this namespace; when unset, no SAML environment
   variables or Secret resource are rendered. The chart never creates or renders
   this Secret. Its data keys are fixed: `PATHWARD_CANDIDATE_SECRET_POLICY`,
   `OKTA_METADATA_SIGNER`, `OKTA_SP_KEY`, and `OKTA_SP_CERT`. The policy value is
   the JSON deployment grant and must match the cluster name, connector name,
   and complete destination registration (including issuer, audience, ACS and
   `env:` references). `OKTA_METADATA_SIGNER` is the independently verified
   **metadata signer certificate**, not the assertion certificate extracted from
   the descriptor. Supply the SP request-signing private key and its public
   certificate separately. No `envFrom`, arbitrary environment names or inline material.
6. Create those values from private files, never command-line literals or checked-in
   manifests. For example:

   ```sh
   kubectl -n workforce create secret generic workforce-saml-v1 \
     --from-file=PATHWARD_CANDIDATE_SECRET_POLICY=/secure/workforce/saml-policy.json \
     --from-file=OKTA_METADATA_SIGNER=/secure/workforce/okta-metadata-signer.pem \
     --from-file=OKTA_SP_KEY=/secure/workforce/sp-signing.key \
     --from-file=OKTA_SP_CERT=/secure/workforce/sp-signing.crt
   ```

   Set `existingSecret: workforce-saml-v1` under the `saml:` mapping in the values file and run the
   Helm install or upgrade. The deployment receives only these four fixed
   references; no Secret resource or secret bytes are rendered. Grant matching
   is exact and does not add authority beyond the named registration.

For rotation, create a new versioned Secret name, update `saml.existingSecret` in
the values file, and run `helm upgrade`; the changed reference rolls the
Deployment and avoids imperative environment edits. Do not edit a referenced
Secret in place and expect a restart.
This rolls Secret references; it does not prove signer overlap or retest a changed
candidate. The fixed four-slot profile does not expose arbitrary next-key or
decryption-key environment references.

The [PostgreSQL driver](../../../crates/backend-pg/Cargo.toml) does not enable a SQLx TLS provider. Do not send the database password or authority data over an untrusted network. Supply an authenticated encrypted database transport independently, or use the SQLite deployment described here.

From the repository root, with a context you have explicitly selected:

```sh
kubectl create namespace workforce
# These are operator-provided files. Do not put secrets in Helm values, shell history or Git.
kubectl -n workforce create secret generic workforce-authority \
  --from-file=sealing-key=/secure/workforce/sealing-key \
  --from-file=join-token=/secure/workforce/join-token \
  --from-file=admin-password=/secure/workforce/admin-password
kubectl -n workforce create secret tls workforce-browser-tls \
  --cert=/secure/workforce/fullchain.pem --key=/secure/workforce/tls.key
helm install workforce deploy/helm/pathwarden-cluster -n workforce \
  -f ./workforce-values.yaml --wait --timeout 3m
kubectl -n workforce get svc,pvc,pods
```

## Verify trust and change the release

The public web certificate applies only to browser HTTP. Native `pathward-*` ALPN and client authentication use Pathwarden's cluster CA, even with browser TLS enabled. Recovery uses its independent anchor. A browser padlock is not proof a native client can connect.

The kubelet probes HTTPS `/readyz` on the ingress port. Its empty 200 means the registered local authority and maintenance checks passed; HTTP 503 or a failed handshake is not Ready. Private diagnostic reasons remain on the debug listener. Readiness does not demonstrate end-to-end relay access, writer failover, or correct DNS/client trust; verify those separately.

Distribute the **public** cluster CA through an independently authenticated administrative channel, not by downloading it from an unverified proxy. The distroless image has no shell or `cat`; the read-only command below prints only certificates and never creates an admin keypair. Do not give workloads `pods/exec` for this purpose. Publish the resulting PEM via your normal CA-only distribution mechanism. It is a startup snapshot: after an approved CA rotation restart, re-export and distribute the effective trust set within its overlap window. Restart after updating the browser certificate Secret as well.

```sh
kubectl -n workforce exec deploy/workforce -- /usr/local/bin/pathward-server --print-public-ca > workforce-native-ca.pem
openssl s_client -connect access.example.com:443 -servername access.example.com \
  -alpn pathward-auth -CAfile workforce-native-ca.pem -verify_hostname access.example.com \
  -verify_return_error </dev/null
curl --fail --http1.1 https://access.example.com/web/auth/connectors
```

Compare the CA fingerprint with your recorded destination trust. Check for `ALPN protocol: pathward-auth` and successful certificate verification, not just an open TCP port. Sign in locally over the verified browser endpoint and confirm `/admin/v1/session` reports the intended account. The [automated qualification](../../scripts/tests/cluster-install.sh) checks this non-interactively: it uses a disposable namespace, real Service DNS, two independent trust roots, an authenticated session surviving pod replacement, a Helm upgrade and rollback, and PVC retention. Run with `KUBECONFIG=/path/to/disposable.config bash deploy/scripts/tests/cluster-install.sh "$SERVER_IMAGE"` (requires Helm, kubectl, OpenSSL, curl, jq, and a pullable or preloaded Python client image).

For an intentional change, take a backend backup first, use `helm upgrade workforce deploy/helm/pathwarden-cluster -n workforce -f ./workforce-values.yaml --wait`, then repeat both client checks. `helm history workforce -n workforce` identifies the revision for `helm rollback workforce REVISION -n workforce --wait`. Rollback restores manifests, **not** data, keys, independently managed Secrets or expired credentials. A one-replica Recreate rollout interrupts service. The chart-created PVC is retained on Helm uninstall; refer to that claim explicitly on reinstall. Namespace deletion still destroys namespaced claims. Keep the old Teleport deployment, routing and recovery material independent.

**Material inventory:** only the server receives the referenced bootstrap credentials, optional database URL and optional browser TLS key. Its writable state contains the sealed authority and the public CA snapshot. Configuration contains coordinates, not keys. No relay, connector, agent, bootstrap-admin private key, privileged service account or admin certificate PVC is installed. Qualification of the standalone release is not HA, restore, or cloud load-balancer certification.

### Qualification scope

On a fresh kind Kubernetes v1.35.0 namespace, Helm v3.19.0 installed the locally built server with SQLite, the default StorageClass and a ClusterIP Service. The client resolved the Service FQDN and received HTTP 200 from both `/auth/v1/ca/certs` (`pathward-auth`, native CA) and `/web/auth/connectors` (`http/1.1`, independent web CA). The original admin session remained valid after replacing the pod, removing browser TLS in revision 2, and rolling back to revision 1. The native CA remained unchanged; Helm uninstall retained the claim. NodePort, LoadBalancer, and PostgreSQL values were rendered, **not** live-qualified. No result here certifies a registry image, a managed load balancer or a restore from backup.

For the unfamiliar-operator entry and recorded worksheet, see
[the fresh-install runbook](../../../docs/reference/evidence/fresh-install-saml.md) and
[the WP9 release record](../../../docs/reference/teleport-compatibility/migration-release-boundaries.md).

### Kubernetes join configuration

To enable offline Kubernetes enrollment, set `kubernetesJoin.existingConfigMap` to an operator-reviewed immutable ConfigMap. It must contain exactly the pinned `jwks.json`, `issuer`, `audiences`, `subjects`, and `relayBindings` keys:

```yaml
kubernetesJoin:
  existingConfigMap: pathwarden-k8s-join-v1
```

`jwks.json` is mounted read-only. The remaining keys supply environment values: for example `subjects: workload:app-agent` and `relayBindings: '{"workload:app-agent":"edge-app"}'`, with `issuer` equal to the exact `iss` and `audiences` containing the projected audience. Every allowlisted account needs its own binding. Register `edge-app` with the reviewed config and `node,app` grants before enrollment. The chart creates no ConfigMap, ServiceAccount or RBAC resources. See [signer overlap and retirement](../../../docs/workload-identity/kubernetes-serviceaccount-join.md).

### Native workload issuer

On an empty backend the issuer defaults on: supply `workloadIssuer.trustDomain`, or set `workloadIssuer.enabled: false` to install without workload keys. There is no generated domain. A retained volume or database is not a fresh installation. No workload can enroll merely because signers exist. To enable Kubernetes enrollment, supply the Kubernetes `issuer` and its reviewed JWKS `existingConfigMap`. List each independently reviewed recipient under `workloadIssuer.kubernetes.profiles`; each entry specifies `name`, `revision`, `namespace`, `serviceAccount`, `serviceAccountUID`, `bot` and `role` (see [two-binding values](examples/workload-issuer.yaml)). Every Auth replica receives the same list. A single legacy `profile` and its scalar fields remain valid **instead of** the list. For a drain, retain the configured bindings and trust domain when setting `enabled: false`. The chart mounts only public JWKS; it does not create ServiceAccounts or grant Kubernetes or issuer roles.

The pinned Linux/amd64 WI11 candidate is qualified for the tested X.509/JWT lanes, but this is an opt-in candidate qualification, not a production-wide, federation, registry-image, tbot or multi-architecture claim. Before enrolling a cohort, qualify the exact server, CLI, connector, SDK and verifier artifacts. The WI11 result does not cover the changed bootstrap default.

If the initial installation used the standalone example's explicit opt-out, an overlay alone cannot activate the retained backend. Follow the [one-shot activation procedure](../../../docs/installation/configuration/server.md#native-workload-issuer-migration) before enrolling workloads.

Set the server image to the reviewed build. Copy the [issuer overlay](examples/workload-issuer.yaml), replace its example fields using the enrolled cluster's **actual** public issuer, immutable JWKS and ServiceAccount UID, then add it after your standalone values with `helm upgrade ... -f standalone.yaml -f workload-issuer.yaml`. Use the exact issuer advertised by the Kubernetes API and pin the JWKS out of band. A deleted and recreated ServiceAccount has a different UID: review it as a new binding, not as a transparent restart. Do not publish or project a cluster admin token.

The [consumer-side chart](../pathwarden-connector/README.md#native-workload-api-sidecar-opt-in) projects separate enrollment and issuance audiences, exposes only a pod-private socket and never shares agent state across replicas.

**Drain before rollback:** upgrade every serving replica before enabling. To stop further enrollment/issuance, retain `trustDomain` and every current binding and revision (including the scalar fields on a legacy deployment), and set `enabled: false`. This sends a revision-checked disable; simply removing an entry does not revoke its durable authority. Keep public bundles available until all issued credentials expire plus skew and verifier refresh time. Retire verifier trust before downgrading to an unaware binary. Do not roll back a database snapshot to re-enable an older issuer. For an actual restore, keep the issuer drained and use the separately retained checkpoint and reviewed resume operation; never infer restore safety from a newly generated database status response.

## Qualification-only two-instance mode

This mode is disabled for production releases and is rendered only when
`qualification.twoPod.enabled: true`. Use a fresh release name (do not
upgrade a standalone release in place): standalone and two-pod selectors
differ, and an in-place transition can briefly overlap or strand old pods.
Reversing two-pod mode is likewise safest as a fresh standalone release after
both workloads are drained. It creates two single-replica `Recreate`
Deployments, `<release>-a` and `<release>-b`, two retained private PVCs, and
`<release>-peer-a`/`<release>-peer-b` ClusterIP Services on port 3025.
The shared Service selects both instances on port 443. Each pod gets only its
own peer Secret and mounts its four fixed keys (`peer.json`, `tls.crt`,
`tls.key`, `ca.crt`) read-only at `/run/pathwarden/peer`.

Create the two operator-managed Secrets without putting bytes in Helm values:

```sh
kubectl -n workforce create secret generic control-peer-a \
  --from-file=peer.json=/secure/workforce/peer-a/peer.json \
  --from-file=tls.crt=/secure/workforce/peer-a/tls.crt \
  --from-file=tls.key=/secure/workforce/peer-a/tls.key \
  --from-file=ca.crt=/secure/workforce/peer-a/ca.crt
kubectl -n workforce create secret generic control-peer-b \
  --from-file=peer.json=/secure/workforce/peer-b/peer.json \
  --from-file=tls.crt=/secure/workforce/peer-b/tls.crt \
  --from-file=tls.key=/secure/workforce/peer-b/tls.key \
  --from-file=ca.crt=/secure/workforce/peer-b/ca.crt
```

Configure `qualification.twoPod.enabled: true`, `backend.type: postgres`,
`backend.existingSecret`, and the two names:

```yaml
qualification:
  twoPod:
    enabled: true
    peerSecrets:
      a: {existingSecret: control-peer-a}
      b: {existingSecret: control-peer-b}
persistence:
  existingClaim: "" # qualification mode provisions separate retained claims
```

The schema rejects the production `highAvailability` key (including when
true), SQLite, a two-pod `persistence.existingClaim`, missing or malformed
peer Secret names, unknown values, and invalid image, address, storage, or
resource names. This is qualification scaffolding only and is not a
production HA claim. Keep the default non-root, RuntimeDefault seccomp,
read-only root filesystem, dropped capabilities, and disabled service-account
token settings; it adds no SSH, privileged overrides, bootstrap admin keys, or
generated Secrets. Verify both Deployments are Ready, both PVCs are Bound,
and the shared and peer Services select only the intended labels before any recording.

To add recording admission to the two-pod values **above**, merge this overlay. The four protected inputs are mounted as read-only single-file `subPath`s under `/etc/pathwarden-admission`. Both serving pods require remote Pathways, an authenticated guest tunnel and strict recording. Leave this overlay out for the access-only drill.

```yaml
qualification:
  twoPod:
    enabled: true
    admission:
      enabled: true
      a: {existingConfigMap: pathways-admission-a-v1}
      b: {existingConfigMap: pathways-admission-b-v1}
```

For each replica, use `--pathways-inspect` with its intended executable, effective settings and disposable database authority. Supply a matching independently approved profile and record in an immutable, versioned ConfigMap; the default keys are `profile.json`, `qualification.json`, `qualification.sig` and `trusted-key.pem`. Only the public verification key belongs here. Rotate by referencing a new ConfigMap and rolling the pod; a `subPath` does not update in place. Keep the host enrollment authority separate from the chart's app join token.

`deploy/scripts/tests/cluster-ha-admission.py --server /path/to/pathward-server` checks both rendered configurations against a native release binary and disposable local PostgreSQL; it demonstrates refusal, not positive host qualification. Missing, altered, or mismatched evidence is rejected by the production loader. Neither rendering nor `/readyz` proves a live guest is qualified. Production `highAvailability` remains unsupported.
