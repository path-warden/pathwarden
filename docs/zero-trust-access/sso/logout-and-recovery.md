<!-- doc: reference -->
# Logout and recovery

What logging out actually ends, how long upstream changes take to matter, and the recovery login that keeps a broken connector from locking everyone out.

## The local recovery login

Keep a local administrator login, and **test it after any connector change**, before making any connector the default. A default connector that is also broken locks out every administrator, including the person who changed it.

The local login does not depend on the identity provider, the network to it, or the connector's configuration. That independence is the entire point: it is the way back in precisely when those things are what failed.

Testing it once during installation is not enough. The situation it exists for is a change made later, so the test belongs alongside each change. Use a separate browser profile and a separate OS home directory, store the password where it is reachable without the provider, and confirm a **protected operation** succeeds rather than just that login completed.

## Logout policies

`logout_policy` defaults to `local_only`.

| Policy | Behaviour |
|---|---|
| `local_only` | Revokes the Pathwarden session immediately. The provider is not contacted. |
| `oidc_rp_initiated` | Revokes locally first, then redirects to the discovered provider logout endpoint. |
| `saml_single_logout` | Revokes locally first, then sends a signed request for the NameID and session index from the verified login. |

**Local revocation always happens first, and it stands regardless of what the provider does.** If upstream logout is unavailable, the local session remains revoked.

## What a logout does not prove

A return redirect alone does **not** prove the provider ended its session. Back-channel logout and token introspection are not implied by any of these policies.

For SAML single logout, only a **signed success response for that request, in the initiating browser**, confirms upstream logout. A missing session index, a provider outage or a rejected response cannot restore the local session — the local revocation is not conditional on the provider agreeing.

If the provider requires a stored ID-token hint, use `local_only` rather than treating upstream logout as confirmed.

Configuration requirements, so a policy does not silently do nothing:

- `oidc_rp_initiated` requires discovery metadata containing a valid `end_session_endpoint`.
- `saml_single_logout` requires `/web/sso/<name>/logout` registered at the provider for HTTP-Redirect, and the signed provider descriptor must advertise a Redirect SingleLogoutService. Configure signed requests and require signed assertions.

## Propagation delay

Disabling an account upstream does not immediately end Pathwarden access. The upstream change becomes effective when the local session is revoked or reaches its configured lifetime.

That window is the reason upstream deactivation is not a revocation mechanism. To end access now, apply a [lock](../access-controls/locks.md), which cancels live sessions and blocks new access. Directory deactivation, directory deletion and console local-user deletion all use the **same** revocation lifecycle as a lock — they are not stronger, and the account change and subject epoch are published atomically so a reactivated username cannot regain authority with old credentials.

Shortening [session lifetime](../access-controls/session-ttl.md) narrows the window but does not close it.

## Client restart and readiness

Connector and relay supervisors renew credentials before expiry and retry **only transient failures**. These are terminal and are not retried:

- revocation
- a lock
- a generation mismatch
- an authorization denial
- a malformed success response
- an identity mismatch

Treating any of them as transient would mean retrying past a deliberate denial, so they stop the supervisor instead.

Connector application credential slots and required local forwards are supervised **independently**. One degraded application does not discard another valid slot.

**Liveness and readiness mean different things.** Liveness means the supervisor process is running. Readiness additionally requires a valid bot or relay identity, the required application credentials and listeners, an active relay session, and successful heartbeat publication where applicable.

So a live supervisor with no valid identity is not ready, and reading liveness as readiness will mask exactly the failure you care about.

Roll immutable relay configuration by publishing a **newly named** ConfigMap and updating the Deployment reference. Do not mutate mounted configuration in place.

## Related

- [Single sign-on](index.md) — the rules common to every connector.
- [Locks](../access-controls/locks.md) — ending access immediately rather than waiting out propagation.
- [Session lifetime](../access-controls/session-ttl.md) — bounding the propagation window.
- [Set up single sign-on](../../get-started/4-set-up-single-sign-on.md) — the guided first connector, which tests recovery first.
