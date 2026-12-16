<!-- doc: guide -->
# Federation operator runbook

The Pathwarden federation implementation forwards application traffic from a root to a leaf. It is **not a qualified Helm migration profile**. Keep existing Teleport trust relationships in place. Use separately initialized, durable root and leaf clusters with distinct sealing keys and admin identities for this procedure.

## Repeatable CLI procedure

Run the token command with the **root admin profile** (its mTLS certificate, key, and
finite trust enrollment). Keep a separate **leaf admin profile** for the leaf command;
never reuse a leaf identity as root admin:

```sh
ROOT="root.example:443"
LEAF="leaf.example:443"
ROOT_ADMIN=(--cert root-admin-cert.pem --key root-admin-key.pem --trust root-admin-trust.json)
LEAF_ADMIN=(--cert leaf-admin-cert.pem --key leaf-admin-key.pem --trust leaf-admin-trust.json)
TOKEN_JSON="$(pathwardctl --proxy-addr "$ROOT" "${ROOT_ADMIN[@]}" federation token --ttl-secs 600)"
TOKEN="$(jq -er '.token' <<<"$TOKEN_JSON")"
ROOT_ADDR="$(jq -er '.root_addr' <<<"$TOKEN_JSON")"
TUNNEL_ADDR="$(jq -er '.tunnel_addr' <<<"$TOKEN_JSON")"
ROOT_NAME="$(jq -er '.cluster_name' <<<"$TOKEN_JSON")"
```

Obtain and fingerprint **both public CA files independently**, before using the token: `root-ca.pem` verifies the root's normal TLS endpoint, `root-recovery-ca.pem` pins its recovery authority. Do not use the join response as the source of the pin and do not copy any root private material. For the startup bootstrap alternative, the *leaf process* reads the paths in `PATHWARD_FEDERATION_ROOT_CA` and `PATHWARD_FEDERATION_ROOT_RECOVERY_CA`. For manual enrollment use the two CLI file arguments below. An empty relationship list before the first join is normal:

```sh
pathwardctl --proxy-addr "$ROOT" "${ROOT_ADMIN[@]}" federation ls
```

On the **leaf**, pass the token once and provide a role map. `--map` is repeatable;
only exact root role names and the literal `*` wildcard are supported:

```sh
pathwardctl --proxy-addr "$LEAF" "${LEAF_ADMIN[@]}" federation join \
  --name "$ROOT_NAME" \
  --root-addr "$ROOT_ADDR" \
  --tunnel-addr "$TUNNEL_ADDR" \
  --root-ca-file root-ca.pem \
  --root-recovery-ca-file root-recovery-ca.pem \
  --token "$TOKEN" \
  --map 'admin=leaf-admin' \
  --map 'auditor=leaf-readonly'
pathwardctl --proxy-addr "$LEAF" "${LEAF_ADMIN[@]}" federation trusted
unset TOKEN TOKEN_JSON
```

The leaf does not expose a federation listener: its tunnel is outbound-only. The
`--tunnel-addr` value is the root's tunnel listener returned as `.tunnel_addr`; keep
it distinct from the leaf's admin `--proxy-addr`.

The CLI passes the token as a process argument: use a protected admin machine, disable shell tracing, and never retain token output in evidence. Role names match case-sensitively; create and review the local roles on the leaf. Only app-targeted credentials are in scope, not SSH, Kubernetes, databases, Pathways, or arbitrary host forwarding.

## Role-map diagnostics

Accepted examples:

```text
--map 'admin=leaf-admin'
--map '*=leaf-readonly'
--map 'ops=leaf-operator,leaf-readonly'
```

Rejected examples and the expected diagnostic class:

```text
--map 'admin*=leaf-admin'       # unsupported pattern: only exact names or *
--map 'admin=leaf/admin'        # invalid local role name
--map 'admin='                  # every entry needs at least one local role
--map '=leaf-admin'             # empty remote pattern
```

The shared typed parser rejects every malformed chunk before any handshake. The
authoritative trust write validates the complete role map again, so a rejected map is
not persisted and an existing trust is not replaced by a different map. Local roles
must already exist on the leaf; an unmapped root role denies the request rather than
granting fallback access.

## Single-use, reconnect, and revocation evidence

A token cannot authorize a second or changed enrollment. The root can return the original receipt for a lost response to the **same current enrollment**. On restart, the leaf can reuse matching persisted trust instead of sending the token again. Do not test replay by expecting an identical retry to fail: try a different enrollment and verify denial and unchanged trust. A list shows stored records, **not** reconnect or data-plane authorization:

```sh
pathwardctl --proxy-addr "$ROOT" "${ROOT_ADMIN[@]}" federation ls
pathwardctl --proxy-addr "$LEAF" "${LEAF_ADMIN[@]}" federation trusted
```

To revoke a leaf at the root:

```sh
pathwardctl --proxy-addr "$ROOT" "${ROOT_ADMIN[@]}" federation rm leaf.example
```

Revocation evidence is the root listing no longer containing the leaf and the tunnel
being torn down; a subsequent route attempt must be denied. To remove the root trust
from the leaf as well:

```sh
pathwardctl --proxy-addr "$LEAF" "${LEAF_ADMIN[@]}" federation untrust "$ROOT_NAME"
```

## Local release evidence and remaining gates

Run `bash test/wp8-federation.sh "$CARGO_TARGET_DIR/debug"` after building `pathward-server`, `pathwardctl`, `pathward`, and `relay`. The gate starts two independent SQLite-backed clusters. It rejects a wrong root TLS CA without establishing trust, joins with the original token and the two correct pins, then sends a request through the root to a real HTTP origin behind the leaf relay. Only the registered app reaches the origin; an unknown app is denied. Both processes must still report ready.

The original `DecryptError` was a publication race: the root returned a join receipt while its recovery mTLS listener still held the **pre-join** CA set. The root now installs the committed, enabled leaf pin before returning success, under the same lock used for periodic verifier renewal. Certificate rejection remains terminal; there is no TLS fallback. This proof is for a single replica per cluster, not a load-balanced or Helm deployment.

Keep the Teleport route until the intended topology also passes changed-enrollment and wrong-recovery-pin denial, unmapped-role denial, reconnect after link loss and durable restart, trust rotation, and revocation from each side with a stream open. Correlate both clusters' audit records and rerun denied non-app routes before advertising a chart profile.
