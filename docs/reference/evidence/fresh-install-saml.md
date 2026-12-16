<!-- doc: evidence -->
# Fresh install: qualify one named SAML login and two app decisions

Give an operator unfamiliar with Pathwarden the [example tree](../../../examples/config/README.md), the [cluster](../../../deploy/helm/pathwarden-cluster/README.md) and [agent](../../../deploy/helm/pathwarden-kube-agent/README.md) chart references, and the [Okta worksheet](../../zero-trust-access/sso/okta-saml.md). Follow their links, not a Teleport export or an integration fixture. Start without a destination namespace, PVC, client profile, registration or credential. Use an authorized non-production IdP tenant and an explicitly selected disposable Kubernetes context. No source access is needed. Record the **first** attempt, including any help from a maintainer, in the form below. See the [supported profiles and pilot reversal](../teleport-compatibility/migration-release-boundaries.md) before choosing a workload.

## 1. Choose the destination and author the inputs

Use Bash from the repository root, Helm 3, kubectl, jq, Python 3, OpenSSL, curl, matching `pathward` and `pathwardctl`, and pinned, pullable server and relay images. Build the images from this checkout with `IMAGE_PREFIX`/`IMAGE_TAG` and use the resulting exact server and relay references in the copied values files; do not use the example image tag as evidence of a released build:

```bash
IMAGE_PREFIX=pathwarden IMAGE_TAG=0.1.0-wp9 deploy/scripts/build-images.sh
```

For local kind testing, load `pathwarden/pathward-server:0.1.0-wp9` and `pathwarden/relay:0.1.0-wp9`. Otherwise build under your registry namespace, push, and use immutable image digests. See the [standalone quickstart](../../get-started/1-deploy-a-cluster.md) for matching client builds and the non-SSO installation. The following names match the examples; substitute the approved destination DNS. Set `KUBECONFIG` to a dedicated config whose current context is the intended disposable cluster (the two releases may use different clusters; these commands use two namespaces in one). Require L4 passthrough on port 443, an independent browser certificate and a writable StorageClass. Both upstreams must be reachable **from the relay** and serve distinguishable harmless responses at `/`.

```bash
set -euo pipefail; umask 077
: "${KUBECONFIG:?select the disposable cluster config}" "${PUBLIC_HOST:?set destination DNS name}"
kubectl config current-context              # compare to approved context before continuing
CLUSTER=workforce; P="$PUBLIC_HOST:443"; NAME=okta
work=$(mktemp -d); CA="$work/native-ca.pem"
mkdir -p "$work/recovery" "$work/user"    # independent native profiles; also use separate browser profiles
cp deploy/helm/pathwarden-cluster/examples/standalone.yaml "$work/cluster-values.yaml"
cp deploy/helm/pathwarden-kube-agent/examples/pathwarden-values.yaml "$work/agent-values.yaml"
cp deploy/helm/pathwarden-kube-agent/examples/relay-configmap.yaml "$work/relay-configmap.yaml"
cp examples/config/resources/okta-saml.yaml "$work/okta-saml.yaml"
cp examples/config/grants/okta-saml.json "$work/saml-policy.json"
# These are the only namespace-creation commands in this run.
kubectl create namespace workforce
kubectl create namespace workload
```
An already-existing namespace is not an empty start; select a different isolated destination rather than deleting it. Default Kubernetes objects such as `kube-root-ca.crt` are not Pathwarden state. In each values file, set `image.ref` to the corresponding image you loaded or published.

| Edit this operator-owned input | Set for this exercise |
|---|---|
| `cluster-values.yaml` | `clusterName: workforce`, `chartMode: standalone`, `publicAddr` equal to `$P`; SQLite, dedicated claim, real server image digest, browser TLS and authority Secret names. For this SSO exercise use `workloadIssuer.enabled: false`; for an issuer-enabled installation supply the destination trust domain instead. Under `saml`, set `existingSecret: workforce-saml-v1`. |
| `agent-values.yaml`, `relay-configmap.yaml` | `roles: app`, relay digest, `proxyAddr` and `pathwarden.proxy_server` equal to `$P`, `proxy_sni` equal to `$PUBLIC_HOST`. Keep `app-agent-1`, versioned immutable ConfigMap, `web` and `metrics`; set their actual upstream URIs. Use separate token, public trust and identity volume. |
| `okta-saml.yaml`, `saml-policy.json` | Start a **new, unassigned** Custom SAML app per worksheet §1. Set the grant’s `cluster` to `workforce` (example starts at `main`); match connector name, issuer, descriptor source, SP entity ID, audience, exact named ACS, signing policy and three material references. Map `engineering` to **`web-client`**, not `viewer` or `admin`. No second owner under static `sso.resources`. |

The metadata verification certificate must authenticate the **metadata signature**, independently of the HTTPS certificate and assertion key. Obtain its fingerprint out of band. Stop if the provider cannot supply acceptable signed metadata; do not loosen verification. Provision new high-entropy bootstrap credentials, native sealing-key backup, browser keypair and SP request-signing keypair through their respective owners. No private material goes into any of the edited files above.

## 2. Render both releases; install the authority first

Use the [cluster chart’s file-based Secret creation commands](../../../deploy/helm/pathwarden-cluster/README.md#before-installing) in `workforce` **before** installing. Supply `workforce-authority`, `workforce-browser-tls` and `workforce-saml-v1`. In the latter, `PATHWARD_CANDIDATE_SECRET_POLICY` is the exact bytes of **your edited** `$work/saml-policy.json`; the other three keys are `OKTA_METADATA_SIGNER`, `OKTA_SP_KEY`, `OKTA_SP_CERT`. Do not patch a Deployment to set these values.

Use the `pathwarden-cluster` and `pathwarden-kube-agent` chart directories from this checkout, not packaged charts from a previous installation. Record the `name` and `version` reported by `helm show chart ./deploy/helm/pathwarden-cluster` and `helm show chart ./deploy/helm/pathwarden-kube-agent` alongside the image references.

```bash
helm template workforce deploy/helm/pathwarden-cluster -n workforce -f "$work/cluster-values.yaml" > "$work/control.yaml"
helm template app-agent deploy/helm/pathwarden-kube-agent -n workload -f "$work/agent-values.yaml" > "$work/agent.yaml"
```

Before installing, inspect both renders. The control release owns one combined server Deployment, v2 server ConfigMap, TCP Service and (for this example) PVC. Only the server references authority/SAML/TLS material. The workload release owns one relay Deployment and identity PVC; no Service, issuer, admin keys, generated relay ConfigMap, RBAC or provisioning Job. Stop if either render differs.

```bash
helm install workforce deploy/helm/pathwarden-cluster -n workforce -f "$work/cluster-values.yaml" --wait --timeout 3m
kubectl -n workforce get deploy,svc,pvc,pods
kubectl -n workforce exec deploy/workforce -- /usr/local/bin/pathward-server --print-public-ca > "$CA"
openssl x509 -in "$CA" -noout -fingerprint -sha256
openssl s_client -connect "$P" -servername "$PUBLIC_HOST" -alpn pathward-auth \
  -CAfile "$CA" -verify_hostname "$PUBLIC_HOST" -verify_return_error </dev/null
curl --fail --http1.1 "https://$PUBLIC_HOST/web/auth/connectors"
```

Compare the native CA fingerprint to the control-plane owner’s independently supplied value, check the negotiated ALPN and certificate verification, and verify browser HTTPS separately. Do not distribute the admin profile as CA trust.

## 3. Establish recovery; stage, then publish by name

In a recovery-only browser profile, perform local login and confirm an authenticated JSON response at `/admin/v1/session`. Bootstrap a native operator without an admin certificate PVC. Complete the one-use URL from the following command in the recovery profile; never log that URL:

```bash
HOME="$work/recovery" pathward --proxy-addr "$P" --cluster "$CLUSTER" login --browser --auth local --ca "$CA"
HOME="$work/recovery" pathward --proxy-addr "$P" --cluster "$CLUSTER" whoami
admin="$work/recovery/.pathward/keys/$CLUSTER"
export PATHWARDCTL_PROXY_ADDR="$P" PATHWARDCTL_CERT="$admin/tls-cert.pem" PATHWARDCTL_KEY="$admin/tls-key.pem" PATHWARDCTL_TRUST="$admin/trust.json"
pathwardctl role create --file examples/wp6/clients/web-client.json
pathwardctl role ls
```

The directly authored `web-client` role grants app `read` and `connect` **only** for the label `name=web`. Assign no broader role to the pilot subject. This is app authorization, not the SAML deployment grant. Follow [worksheet §§3–5](../../zero-trust-access/sso/okta-saml.md#3-candidate--browser-test--publish) using `$work/okta-saml.yaml` as `--file`, `$NAME` as the connector and `https://$PUBLIC_HOST` as the public origin. Start a new draft at revision 0 only for a new connector; compare the exported SP metadata to the new app, release signed `uid`, `email`, `groups`, configure the three test identities (assigned/mapped, unassigned, assigned/unmapped), and browser-test the candidate. Publish **only that tested revision** without `--make-default`. Do not change the source or destination default.

Open `/web/sso/okta/login` on the destination in a separate browser profile. Observe an ordinary mapped login as `web-client`; exercise both excluded identities in fresh sessions (IdP assignment rejection and Pathwarden unmapped-group rejection are separate outcomes). As the mapped user, not the recovery administrator:

```bash
HOME="$work/user" pathward --proxy-addr "$P" --cluster "$CLUSTER" login --browser --auth "$NAME" --ca "$CA"
HOME="$work/user" pathward --proxy-addr "$P" --cluster "$CLUSTER" whoami
```

## 4. Register and install the workload; prove the app decision

The administrator registers the **same bytes** the relay mounts. Do not copy the generated YAML from a registration response. Keep the private token only until the workload Secret is provisioned:

```bash
kubectl -n workload create -f "$work/relay-configmap.yaml"
kubectl -n workload get cm app-agent-relay-v1 -o json | jq -ejr '.data["relay.yaml"]' > "$work/relay.yaml"
pathwardctl relay create --config "$work/relay.yaml" --role node,app | jq -ejr '.token | strings | select(length>0)' > "$work/token"
kubectl -n workload create secret generic app-agent-token --from-file=token="$work/token"
rm "$work/token"
kubectl -n workload create configmap pathwarden-cluster-ca-v1 --from-file=ca.pem="$CA" --dry-run=client -o json |
  jq '.immutable=true' | kubectl -n workload create -f -
helm install app-agent deploy/helm/pathwarden-kube-agent -n workload -f "$work/agent-values.yaml" --wait --timeout 3m
kubectl -n workload get deploy,pvc,pods
pathwardctl relay ls | jq -e 'any(.[]; .node_name=="app-agent-1" and ([.apps[].name]|sort)==["metrics","web"])'
```

Check that **both** catalog targets point to the reviewed upstreams, and independently verify the restricted origin is running. An unknown target can also produce 403; it is not a policy test. Use the same unexpired **user** credential for both requests and the expected nonsecret marker from the `web` owner:

```bash
: "${WEB_MARKER:?set the expected single-line response from GET / on web}"
user="$work/user/.pathward/keys/$CLUSTER"
python3 examples/config/check-app-access.py --proxy "$P" --ca "$CA" --cert "$user/tls-cert.pem" --key "$user/tls-key.pem" \
  --allowed web --denied metrics --marker "$WEB_MARKER"
```

Require HTTP 403 on restricted issuance, HTTP 200 on allowed issuance **and the exact upstream marker** via the native app route. Readiness, a browser login, `whoami`, a network failure or JWT issuance alone does not establish this. Complete the [tenant record](okta-saml-qualification.md#licensed-tenant-record--blank-until-independently-observed), including logout, lifetime, reassignment and rollover observations; do not fill those fields from a fixture.

## 5. Withdraw and test fresh recovery

In the independent admin context run `pathwardctl sso status "$NAME"`, then `pathwardctl sso disable "$NAME" --expected-revision "$CURRENT_REVISION"` using the observed active revision. Confirm status, unchanged default and **new** named browser and device logins rejected without fallback. From a clean browser session repeat local recovery and a protected admin operation. Repeat the explicit `--auth local` native login in the recovery home and run `pathwardctl role ls` with the new credential. A cached cookie or local `whoami` is not proof of recovery. Account for outstanding sessions and certificates: disabling a connector does not revoke them. Use [pilot reversal](../teleport-compatibility/migration-release-boundaries.md#reversal-and-retention) for server-side revocation and teardown evidence. After sign-off retain redacted records only; handle private work files, PVCs and backups under the destination’s credential/retention policy.

## Operator record — blank until observed

Record run ID/UTC, operator and prior Pathwarden experience, independent reviewer, authorized tenant/build, source revision, two chart versions, server/relay image digests, CLI digests, Kubernetes/Helm versions, DNS/topology, release names, namespaces and empty-state evidence. List **every** input edited, field, owner, expected value type and reason (not private values); note each undocumented step or intervention, even if a retry succeeded. Capture realized object kinds/names/owners and safe audit IDs, not Secret manifests, assertions, private trust files, browser transactions or credentials.

| Case | Expected | Observed, UTC, redacted evidence ID |
|---|---|---|
| Empty state; renders vs installed workloads | Two independent owners/claims, no generated resource patches or shared admin material | |
| Trust and local recovery before SSO | Verified native ALPN + browser HTTPS; fresh local login and protected operation | |
| Managed resource | Grant, tested and published revisions match; no default change | |
| Assigned browser + named device | Expected stable subject, role and effective lifetime; no fallback | |
| Unassigned; assigned but unmapped | IdP rejects first; no destination session for second | |
| Same credential, two registered apps | `web` marker via app route; `metrics` issuance HTTP 403 | |
| Withdrawal | Fresh named login denied; fresh local recovery and protected operation succeed | |
| Residual access | Outstanding credentials/streams, revocation, expiry and independent recheck recorded | |

**Verdict:** `not run` / `failed` / `passed for this profile only`; operator, reviewer, UTC, tenant record and exceptions: ______. Missing evidence means no pass. A required source export, field converter, undocumented override, manual edit to generated objects or policy relaxation **fails this attempt**. Record the blocker; fix the owning example/chart or documentation, then start a new run from empty state. Even a signed pass is not production approval.
