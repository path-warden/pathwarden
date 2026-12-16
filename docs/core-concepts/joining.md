<!-- doc: concept -->
# Joining

Joining is how a node, bot, relay or connector obtains its first certificate. Everything afterwards is a renewal or an exchange; this is the one moment an actor has no credential yet.

## Token join

An actor presents a join token to the join endpoint, reaching it through the auth protocol on the single port. The validator then:

- verifies the token against every configured token using bcrypt, in constant time and with **no early exit**, so a failure reveals nothing about which token nearly matched;
- enforces expiry and the name allowlist;
- enforces single use, through an atomic create in the backend rather than a read-then-write;
- rate-limits failures per source address.

On success the authority issues the actor's first certificate. For a bot, it also writes the server-authoritative record naming the roles that bot may ever assume.

Single use is enforced by the backend write, not by the caller. A token that has been redeemed cannot be redeemed again even by someone holding the exact bytes, which is why a retry after a successful join needs a new token rather than the old one.

## Dynamic node tokens

Alongside the statically configured tokens, a token that is not in the static list is looked up by the hash of its secret. These are administrator-minted, per-relay, single-use and time-limited, created either through the admin console or by the relay provisioning command.

Both paths call the same shared provisioning core, which also persists a relay definition record and renders the relay configuration with the token excluded. One implementation behind two front doors is deliberate: it stops the console and the CLI from drifting apart in what they authorize.

Connectors re-join at each renewal interval, refreshing their record. That refresh is what keeps the console's online and last-seen state accurate, so a connector that stops re-joining becomes visibly stale rather than silently absent.

## Delegated join, with no shared secret

For Kubernetes deployments there is a secretless path. A pod presents its projected ServiceAccount token to the same join endpoint, and the validator verifies it **offline** against the cluster's configured key set.

Two details carry the security of this path:

- The signature algorithm is pinned to the key **type**, never read from the token header. Trusting the header is what makes algorithm-confusion attacks work, so the header is not consulted.
- The namespace and service-account allowlist is fail-closed. An identity that is not listed is refused rather than admitted by default.

No shared secret exists and no call is made to the Kubernetes API server. The pod's own platform credential is the evidence, which removes the operator step of copying a token into a workload at all.

## Why the first credential is the dangerous one

A join token is bearer material. For the moment before it is redeemed, anyone holding it can obtain the identity it names. That is why tokens are scoped to one actor, expire, are single-use, and are kept out of values files, shell history and version control.

It is also why the delegated path is preferred where it is available. A credential the platform already issues, verified offline, never passes through an operator's hands at all.

Enrolling an actor authorizes **that actor**. It does not authorize the callers that will later use it. A relay with a registered application is reachable only by identities whose role grants that application, so enrolment and access are two separate decisions.

## Enrol what you reviewed

The configuration an actor enrols with should be the exact bytes it then runs with. Enrolling one configuration and running another means the registered resources are not the ones that were reviewed, and the difference will not be obvious from the outside.

In Kubernetes this is why the relay configuration is read back from the immutable ConfigMap before the token is minted, rather than from a working copy on an operator's machine.

## Where to go next

- [Identities](identities.md) covers what each actor becomes after joining.
- [Connect a resource](../get-started/2-connect-a-resource.md) walks through enrolling a relay.
- [Kubernetes ServiceAccount join](../workload-identity/kubernetes-serviceaccount-join.md) covers the delegated path operationally.
- [Certificates and trust](certificates-and-trust.md) covers the credential the join produces.
