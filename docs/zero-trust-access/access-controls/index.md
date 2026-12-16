<!-- doc: landing -->
# Access controls

What a role grants, how long a credential lives, when a second factor is required, and how to end access immediately.

- [Roles](rbac.md) — deny-by-default grants, deny precedence, selectors and traits, with the example fixtures and what each proves.
- [Multi-factor and WebAuthn](mfa-and-webauthn.md) — `require_mfa`, the step-up, and why the factor is bound into the certificate.
- [Session lifetime](session-ttl.md) — `session_ttl`, and why the effective cap is the minimum across roles.
- [Locks](locks.md) — ending live sessions, and the acknowledgement that proves work stopped.

## The one distinction to hold on to

Three of these four limit what a credential **can do** or **how long it lasts**. Only a lock ends access that is already in someone's hands.

Removing a role, withdrawing an assignment, disabling a connector and rolling back a release all change what will be issued next. A credential already issued keeps working until it expires. When the question is "is this identity still working right now", the answer comes from a lock.

## Proving an access control

Every page here verifies a matching pair: one allowed result and one denied result for the same identity, differing only by the control being tested. A denial on its own proves little, because an identity with no applicable role is denied anyway.
