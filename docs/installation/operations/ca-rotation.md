<!-- doc: guide -->
# Certificate authority rotation

Rotate a cluster certificate authority without invalidating the credentials that are already in use.

## How it works

A cluster has three separate authorities, rotated independently:

| Type | Signs |
|---|---|
| `tls` | TLS leaf certificates, the universal identity |
| `ssh` | SSH user and host certificates |
| `jwt` | The application JWTs injected into HTTP upstream requests |

Rotation retains the **active public keys through a grace period**. Credentials issued under the previous key keep verifying until they expire, so rotation does not cut off everything in flight. New issuance uses the new key immediately.

That grace period is the whole mechanism. Rotating a second time before the first grace period has elapsed can strand credentials that were still relying on the retired key, because the key they verify against is no longer retained.

Rotation state is durable, so it survives a restart and can be read back rather than inferred from logs.

## Prerequisites

- An administrator credential, with `PATHWARDCTL_PROXY_ADDR`, `PATHWARDCTL_CERT`, `PATHWARDCTL_KEY` and `PATHWARDCTL_TRUST` set.
- A tested backup and the escrowed sealing key. Rotation changes sealed material, so a restore must be known to work first.
- Knowledge of the longest `session_ttl` in effect, since that bounds how long old credentials remain in use.
- A maintenance window long enough for the grace period to elapse before any second rotation.

Rotating the `tls` authority changes what native clients verify against. Anything pinning the old authority out of band — a relay's authority ConfigMap, a connector's `ca_pem`, an operator's trust document — needs the new material distributed through the same out-of-band channel.

## Step 1 Read the current rotation state

Check each authority you intend to rotate, starting with its current state:

```sh
pathwardctl ca status --ca-type tls
```

Repeat for `ssh` and `jwt` as needed. If a previous rotation's grace period has not elapsed, wait. Rotating again inside it is the main way to break working credentials.

## Step 2 Rotate one authority

Rotate a single type at a time:

```sh
pathwardctl ca rotate --ca-type tls
```

New issuance moves to the new key at once. The previous public key is retained so existing credentials continue to verify.

## Step 3 Redistribute the public authority

Export the public authority and distribute it to everything that pins it, through the administrative channel you already trust:

```sh
pathward-server --print-public-ca > native-ca.pem
```

Compare the fingerprint against one obtained independently before installing it anywhere. Reading it from the connection you are about to establish proves nothing.

Update the relay authority ConfigMaps, the connector `ca_pem` paths and any operator trust material. A relay that still pins only the old authority will fail once the grace period ends.

## Step 4 Let the grace period elapse

Wait for the retained key's grace period to pass before rotating the same authority again. During the window, both keys verify and new credentials use the new one.

Track the longest session lifetime in effect. Credentials issued just before the rotation live for up to their full `session_ttl`.

## Verify

Rotation is correct when new credentials work and old ones have actually stopped, not merely when the command succeeded.

### Allowed

Read the rotation state back and confirm it reports the new key:

```sh
pathwardctl ca status --ca-type tls
```

Then obtain a **fresh** credential and perform a protected operation with it. A new login followed by a successful `pathwardctl role ls` proves the new authority both issues and verifies.

Confirm an existing session still works during the grace period, which is what makes rotation non-disruptive.

### Denied

After the grace period has elapsed, confirm a credential issued under the retired key is refused. A request with a credential from before the rotation should fail once the old public key is no longer retained.

If it still succeeds, the grace period has not elapsed. That is expected mid-window, and it is the reason a second rotation must wait.

## Roll back

There is no un-rotate. The new key is the authority once rotation has committed.

If a rotation was a mistake, the recovery path is a restore of the backend together with the escrowed sealing key, which returns the cluster to its pre-rotation sealed state. That is why a tested restore is a prerequisite rather than a suggestion.

Redistributing the old public authority alone does not reverse anything: new credentials are signed by the new key regardless of what verifiers hold.

## Troubleshooting

**Native clients fail immediately after rotation.** They are pinning only the old authority and the grace period has already ended, or the new public material was never distributed. Export and redistribute it.

**A relay stops bridging some time after rotation.** Its authority ConfigMap still holds only the old key and the grace period has elapsed. Update the ConfigMap; it is immutable, so it is replaced rather than edited.

**`ca rotate` succeeds but new credentials are rejected.** Check `ca status` for the type you actually rotated. Rotating `tls` does not rotate `ssh` or `jwt`, and an SSH failure after a TLS rotation points at a different authority.

**Application JWTs are rejected by an upstream.** The `jwt` authority was rotated and the upstream pins the old key identifier. The key identifier is derived from the public key, so it changes with rotation.

**Two rotations happened close together and credentials broke.** The second rotation retired a key that was still being relied on. Restore is the way back; waiting out the grace period between rotations is the way to avoid it.

## Next steps

- [Certificates and trust](../../core-concepts/certificates-and-trust.md) — what each authority signs and how sealing works.
- [Backup and restore](backup-and-restore.md) — the restore that is the only way back.
- [Networking and TLS](../networking-and-tls.md) — the two independent trust paths.
