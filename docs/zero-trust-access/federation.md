<!-- doc: guide capability -->
# Federation

> **Status:** Preview · [Evidence](../../crates/federation/)

Join a leaf cluster to a root so the root can forward authorized application traffic into the leaf.

> [!IMPORTANT]
> This is **not a qualified Helm migration profile**, and the proof below covers a single replica per cluster. Keep any existing access route in place until the remaining gates listed at the end also pass.

## How it works

The relationship is asymmetric by design: the root administers the leaf, and the leaf does not administer the root. Each cluster keeps its own identity, with separately initialized durable storage, distinct sealing keys and distinct administrator identities. A leaf is not a replica.

The leaf **does not expose a federation listener**. Its tunnel is outbound-only, dialled from leaf to root, so the leaf's network needs no inbound rule for federation.

Trust in the root is established out of band, through **two separate authority files** doing two different jobs:

- `root-ca.pem` verifies the root's normal TLS endpoint.
- `root-recovery-ca.pem` pins its recovery authority.

Both are obtained and fingerprinted **independently, before** the token is used. The join response is not a source of the pin, and no root private material is ever copied to a leaf.

A root role reaches a leaf through a role map. Only exact root role names and the literal `*` wildcard are supported, matched case-sensitively. An unmapped root role **denies** the request rather than falling back to any access.

Only app-targeted credentials are in scope. SSH, Kubernetes, databases, Pathways and arbitrary host forwarding are not forwarded across the boundary.

## Prerequisites

- Two separately initialized, durable clusters with distinct sealing keys.
- A **root administrator profile** and a separate **leaf administrator profile**. Never reuse a leaf identity as root administrator.
- Both root authority files, fingerprinted through a channel you already trust.
- Local roles that already exist on the leaf, to map onto.
- A protected administrator machine with shell tracing disabled. The CLI passes the token as a process argument.

Set the two clusters and the two profiles:

```sh
ROOT="root.example:443"
LEAF="leaf.example:443"
ROOT_ADMIN=(--cert root-admin-cert.pem --key root-admin-key.pem --trust root-admin-trust.json)
LEAF_ADMIN=(--cert leaf-admin-cert.pem --key leaf-admin-key.pem --trust leaf-admin-trust.json)
```

## Step 1 Mint a join token at the root

```sh
TOKEN_JSON="$(pathwardctl --proxy-addr "$ROOT" "${ROOT_ADMIN[@]}" federation token --ttl-secs 600)"
```

Read the fields you need from the response:

```sh
TOKEN="$(jq -er '.token' <<<"$TOKEN_JSON")"
ROOT_ADDR="$(jq -er '.root_addr' <<<"$TOKEN_JSON")"
TUNNEL_ADDR="$(jq -er '.tunnel_addr' <<<"$TOKEN_JSON")"
ROOT_NAME="$(jq -er '.cluster_name' <<<"$TOKEN_JSON")"
```

Never retain token output in evidence.

## Step 2 Confirm the starting state

```sh
pathwardctl --proxy-addr "$ROOT" "${ROOT_ADMIN[@]}" federation ls
```

An empty relationship list before the first join is normal, not a fault.

## Step 3 Join from the leaf

Pass the token once, with both pins and a role map. `--map` is repeatable:

```sh
pathwardctl --proxy-addr "$LEAF" "${LEAF_ADMIN[@]}" federation join --name "$ROOT_NAME" --root-addr "$ROOT_ADDR" --tunnel-addr "$TUNNEL_ADDR" --root-ca-file root-ca.pem --root-recovery-ca-file root-recovery-ca.pem --token "$TOKEN" --map 'admin=leaf-admin' --map 'auditor=leaf-readonly'
```

`--tunnel-addr` is the root's tunnel listener from `.tunnel_addr`. Keep it distinct from the leaf's administrative `--proxy-addr`.

Then clear the token from the shell:

```sh
unset TOKEN TOKEN_JSON
```

For the startup bootstrap alternative, the **leaf process** reads the two authority paths from `PATHWARD_FEDERATION_ROOT_CA` and `PATHWARD_FEDERATION_ROOT_RECOVERY_CA` instead of the CLI file arguments.

## Step 4 Confirm the trust was stored

```sh
pathwardctl --proxy-addr "$LEAF" "${LEAF_ADMIN[@]}" federation trusted
```

A listing shows **stored records**. It is not evidence of reconnect or of data-plane authorization.

## Verify

### Allowed

Send a request through the root to an application served by a relay behind the leaf, and confirm the response came from the real origin — a marker only that origin produces.

```sh
pathwardctl --proxy-addr "$ROOT" "${ROOT_ADMIN[@]}" federation ls
```

The leaf appears in the root's listing, and both processes still report ready.

### Denied

Four denials, each testing a different boundary:

1. **A wrong root TLS authority** must be rejected **without establishing trust**. Certificate rejection is terminal; there is no TLS fallback.
2. **An unknown application** behind the leaf is denied, while the registered one reaches the origin.
3. **An unmapped root role** is denied rather than granted fallback access.
4. **A changed enrollment** with the same token is denied, and existing trust is unchanged.

On the fourth: do **not** test replay by expecting an identical retry to fail. The root can return the original receipt for a lost response to the same current enrollment, which is correct behaviour. Try a *different* enrollment and verify both the denial and that trust did not change.

## Roll back

Revoke the leaf at the root:

```sh
pathwardctl --proxy-addr "$ROOT" "${ROOT_ADMIN[@]}" federation rm leaf.example
```

Revocation evidence is the root listing no longer containing the leaf **and** the tunnel being torn down, with a subsequent route attempt denied. The listing alone is not enough.

Then remove the root trust from the leaf:

```sh
pathwardctl --proxy-addr "$LEAF" "${LEAF_ADMIN[@]}" federation untrust "$ROOT_NAME"
```

## Role-map diagnostics

Accepted forms:

```text
--map 'admin=leaf-admin'
--map '*=leaf-readonly'
--map 'ops=leaf-operator,leaf-readonly'
```

Rejected forms and why:

```text
--map 'admin*=leaf-admin'       # unsupported pattern: exact names or * only
--map 'admin=leaf/admin'        # invalid local role name
--map 'admin='                  # every entry needs at least one local role
--map '=leaf-admin'             # empty remote pattern
```

The shared typed parser rejects every malformed chunk **before any handshake**, and the authoritative trust write validates the complete map again. A rejected map is not persisted, and an existing trust is not replaced by a different map.

## Troubleshooting

**The join fails with a decryption error.** This was a publication race in which the root returned a receipt while its recovery listener still held the pre-join authority set. The root now installs the committed, enabled leaf pin before returning success, under the same lock used for periodic verifier renewal.

**An identical retry succeeded instead of failing.** That is correct. The root returns the original receipt for a lost response to the same current enrollment. Test a different enrollment instead.

**A mapped role grants nothing on the leaf.** The local role must already exist on the leaf, and names match case-sensitively. Create and review the leaf's local roles.

**SSH or Kubernetes does not work across the boundary.** Only app-targeted credentials are in scope. The others are not forwarded.

**The leaf cannot be reached on a federation port.** It does not expose one. The tunnel is outbound-only from leaf to root.

**Trust appears in the listing but traffic is refused.** A listing shows stored records, not reconnect or data-plane authorization. Verify with a real request to a real origin.

## Local release evidence and remaining gates

Build `pathward-server`, `pathwardctl`, `pathward` and `relay`, then run `bash test/wp8-federation.sh "$CARGO_TARGET_DIR/debug"`. The gate starts two independent SQLite-backed clusters, rejects a wrong root TLS authority without establishing trust, joins with the original token and both correct pins, and sends a request through the root to a real HTTP origin behind the leaf relay. Only the registered application reaches the origin; an unknown one is denied. Both processes must still report ready.

This proof covers **a single replica per cluster**, not a load-balanced or Helm deployment. Before advertising a chart profile, the intended topology must also pass: changed-enrollment and wrong-recovery-pin denial, unmapped-role denial, reconnect after link loss, durable restart, trust rotation, and revocation from each side with a stream open. Correlate both clusters' audit records and rerun the denied non-application routes.

## Next steps

- [Federation](../core-concepts/federation.md) — the concept, and why root-administers-leaf is asymmetric.
- [Audit events](audit-and-recording/audit-events.md) — correlating records across both clusters.
- [Capability status](../introduction/capability-status.md) — the current label and its evidence.
