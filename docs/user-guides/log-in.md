<!-- doc: guide -->
# Client cutover: what to run and what counts as success

Use independent destination DNS, IdP registration, keys, client profiles and audit. Keep the source login and locks intact. The Teleport commands below identify the workflow being replaced; none is a prerequisite for Pathwarden.

| Teleport workflow | Pathwarden counterpart | Acceptance evidence |
|---|---|---|
| Web UI; `tsh login --proxy=… --auth=…` | `/web/login` and `pathward login --browser --auth …` | A named, signed login obtains a session; removing the required group denies a fresh login. An unassigned app request fails even when login succeeded. |
| `tsh ssh ubuntu@node-a` | `pathward ssh ubuntu@node-a`, **then OpenSSH** | The approved command runs as the intended OS user on the verified host; another principal or an independently issued SSH certificate fails. |
| `tsh kube login workloads` then `kubectl` | A running `pathward kube` loopback bridge and its own kubeconfig | The approved target receives the verified user and mapped groups; another target is denied, and client impersonation headers cannot replace them. |
| Machine ID `tbot start -c …` | `connector --config …` with a separately authorized bot | A real consumer reaches the intended app after renewal; expired credentials cannot keep an existing forward alive or open a new one. Enrollment and output formats are not interchangeable. |

## Browser and device login

First test an independent local recovery administrator **on the destination**, using a separate browser profile. Then open `/web/login` and select the named, tested connector; do not change the default to test it. For a device login, use the actual destination cluster name, public ingress and audited **native public CA** (see [cluster CA export](../../deploy/helm/pathwarden-cluster/README.md)). Browser HTTPS may instead use a public web PKI certificate.

```sh
export P=pathwarden.example.com:443 CLUSTER=pilot CA=/etc/pathwarden/pilot-native-ca.pem
pathward --proxy-addr "$P" --cluster "$CLUSTER" login --browser --auth okta --ca "$CA"
pathward --proxy-addr "$P" --cluster "$CLUSTER" whoami
```

Open the URL printed **during** login, complete authentication, and let the CLI finish. `--auth local` explicitly selects recovery; omission follows ordinary selection. `--identifier` is a routing hint, not proof of identity. `whoami` reads a local certificate, not an access decision. Ordinary SSO uses connector/issuer/verified subject, not email equality. Never load `.tsh`, Teleport roots or old cookies into the new installation. Keep `$HOME/.pathward/keys/$CLUSTER/` private (`tls-cert.pem`, `tls-key.pem`, `trust.json`); use separate OS homes for two identities on the same cluster. Do not invent a second cluster name for recovery. Repeat login before user credentials expire; a trust refresh is not a new user grant.

Test an allowed and an unassigned subject against a registered destination app, not just against the login page. [The two-app qualification](../../deploy/scripts/tests/kube-agent-install.sh) checks a real response body via a route-scoped mTLS certificate and a `403` on unauthorized issuance. A browser cookie or `pathward app --name web` (JWT issuance) does **not** prove a browser tab can reach that native app route. A second role vetoes access only when it has a **matching explicit deny**.

## SSH: certificate, server identity, then OS command

Provision a destination SSH access listener, the real non-root `ubuntu` account, host key trust and explicit OS-login policy before this step. The app-agent chart is not an SSH server. Obtain the host public key or SSH host CA out of band; put the binding for the exact host **and port** in the pilot `known_hosts` file. This is separate from the native TLS CA. Use the configured SSH port, not necessarily 22.

```sh
NODE=node-a.example.com PORT=3022
keys="$HOME/.pathward/keys/$CLUSTER"
pathward --proxy-addr "$P" --cluster "$CLUSTER" ssh "ubuntu@$NODE"
ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=/etc/pathwarden/pilot-known_hosts -p "$PORT" \
  -i "$keys/ssh-key" -o CertificateFile="$keys/ssh-cert" "ubuntu@$NODE" 'id -un; hostname'
```

The first command requests **principals**, not a node-bound SSH certificate; the hostname in its printed command is not an authorization decision. Verify the second command returns `ubuntu` and the intended host. Repeat against a node outside policy, with `root` absent from approved logins, and with an expired credential: none may open a session. Preflight a stale or foreign host key separately; do not disable host checking. A direct port with ordinary OpenSSH and a protected Pathway with its own action approval are distinct workflows. The destination SSH service rejects the `sftp` subsystem; neither `sftp` nor `scp` is qualified by a successful shell.

## Kubernetes: keep the local process running

On a separately configured **test** kube access listener (not the WP5 app agent), run:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" kube --listen 127.0.0.1:8443
# Second terminal, same private home and CLUSTER:
export KUBECONFIG="$HOME/.pathward/keys/$CLUSTER/kubeconfig"
kubectl auth whoami
kubectl get pods -n allowed
kubectl get pods -n outside-policy       # must be Forbidden, not just an empty list
```

The default obtains finite credentials for the co-located listener. `--proxy --proxy-sni pathwarden.example.com` selects a configured remote relay instead. The kubeconfig points at the local HTTP bridge, **not** a reusable cluster credential; isolate the workstation and bind loopback only. Stopping the process must break subsequent requests. Restart with current credentials after expiry. User comes from the authenticated identity; groups come from the server's role→group map, not caller headers or arbitrary `kubernetes_users`. Assert both at the upstream. Check an allowed operation and denied verb, namespace, exec and port-forward under the upstream's own RBAC. The local fixtures use a test upstream; real API-server TLS, ServiceAccount RBAC and an independently deployable kube agent remain open; see the [protocol boundaries](../reference/teleport-compatibility/configuration-mapping.md).

## Machines: consume a bot identity, not a relay token

The [connector example](../../examples/wp6/clients/connector.yaml) is for a service with a separately authorized bot token, a registered app `web`, and permission to impersonate the narrow [`web-client` role](../../examples/wp6/clients/web-client.json). Create that role using `role create --file`; restrict the app's `required_roles` and the bot's impersonation grant accordingly. There is no `pathwardctl bot create`; `relay create` issues a node/relay token, not a bot token. `PATHWARD_JOIN_IMPERSONATE_ROLES` on the server is explicitly a dev/test facility, not a production provisioning procedure. If your installation has no scoped bot authority, **do not migrate that machine yet**.

Run as the service account with its own private, durable `/var/lib/pathwarden/wp6-app-agent` (0700), authenticated `ca_pem`, and `PATHWARD_JOIN_TOKEN` injected from its secret store. Do not share a directory across instances or put a token in YAML.

```sh
connector --config /etc/pathwarden/connector.yaml --forward web=127.0.0.1:9100
# Second terminal in the isolated consumer environment:
curl --fail --noproxy '*' http://127.0.0.1:9100/
```

The explicit forward limits the plaintext listener to loopback; possession of that local connection confers the bot's access. Check the upstream marker before and after the configured renewal. The bot stores `tls-cert.pem`, `tls-key.pem` and `trust-enrollment.json` in `destination_dir`; each app has a separate credential output directory. Compare public certificate serials/expiry, never print private files. `--once` is join/save only. A wrong CA, disallowed impersonation role, or unauthorized app must not yield usable app credentials. These are not SPIFFE identities or drop-in `tbot` outputs.

## Revocation and evidence

While an authorized stream is passing traffic, revoke the destination account or apply its principal lock through a separate operator. Require **both** the existing connection to stop and a fresh attempt with the still-unexpired credential to fail. Record subject, target, time, denial and audit reference, not tokens. Only then remove local credentials. `pathward logout` and `profile cleanup` are local deletion; neither remotely revokes a copied credential. Never drop source locks to make a pilot pass.

Run [`bash test/wp6-access.sh`](../../test/wp6-access.sh) from the repository root for deterministic destination-side policy, wire and issuance fixtures, including stale-credential replay after account deactivation. The [isolated OS launcher suite](../../scripts/run-ssh-os-integration.sh) and [app Helm qualification](../../deploy/scripts/tests/kube-agent-install.sh) have their own prerequisites. None substitutes for a live IdP, a production SSH login, or upstream Kubernetes authorization in the deployment being migrated.
