<!-- doc: evidence -->
# Okta SAML qualification record

Use this record with the [Okta Custom SAML worksheet](../../zero-trust-access/sso/okta-saml.md).
**Live Okta: not run.** No tenant was contacted. A passing fixture or candidate
diagnostic is not evidence of Okta signing, assignments, session revocation or SLO.

## Reproduce the offline pilot

From the repository root, with locked dependencies, a locally staged server image and
both Linux CLI executables compatible with that image:

```sh
cargo test --locked --offline -p pw-webadmin --lib 'tests::saml::'
bash scripts/run-okta-integration.sh saml-pilot "$IMAGE" "$PATHWARD" "$PATHWARDCTL"
```

The first check exercises signed group assertions and immutable subject binding. The
second uses two Pathwarden replicas, a real Keycloak IdP and Chromium on a private
Docker network. Its targets are a **managed**, non-default named SAML login and
application certificate issuance, not proxy traffic to an upstream application.
No directory writes, SCIM provisioning, downstream SAML issuer or live Okta API are
part of either result. `saml-pilot` uses signed Redirect requests, signed assertions
over POST and `local_only` logout. For the separate signed provider-logout / POST
request variant, run `bash scripts/run-okta-integration.sh saml-interop "$IMAGE"`.

### Observed offline — 2026-11-26 UTC

| Check | Observation |
|---|---|
| Candidate and browser | Untested and stale revisions rejected. Signed callback mapped `admin` without replacing the operator session. `test-saml` published by name, not as default, on both replicas. Independent browser logins started on A and finished on B. Both sessions lost protected access after local logout. |
| Assignment change | In the Rust callback tests, a fresh signed assertion for the same immutable subject with its mapped group removed returned HTTP 403 without a session. All three SAML tests passed. This was not a change to a live Okta assignment. |
| Planned signer rollover and CLI | A pinned signed descriptor authorized both assertion keys before rotation. After Keycloak changed signer, named native login succeeded; `whoami` reported the federated subject and the certificate public key matched the pre-approval CSR. This does not test rejection of a retired key after overlap. |
| Two app decisions and expiry | With the same native credential, issuance for `pilot-console` returned HTTP 200; `pilot-restricted` returned HTTP 403. The allowed app certificate respected the requested 60-second TTL and the parent certificate expiry. Certificate-chain verification succeeded just before expiry and failed just after, using an advanced verification clock. |
| Withdrawal and recovery | Device logout removed the local profile; it did not centrally revoke the certificate. After fenced disable, both replicas withdrew the named connector and accepted fresh independent local administrator logins. |

Server image: `pathwarden-server:p17-current`, SHA-256
`c735cd24bcf76af9359ac29833cae1de6d30aa0da9cd07a8403e181f81904fea`.
The server was not rebuilt from the WP3 worktree. Native CLI executable SHA-256:
`6de58f903083c8bf187adc9b46fd8a9bff0cc0a252d9f87c630eb2801ae48411` (`pathward`),
`13a04e9c678910993ba291552f1dafc46e469192ba154a347c913d8b0f3aeac5` (`pathwardctl`).
Fixture provider: Keycloak, not Okta. The Docker lane submits a typed JSON candidate
and exercises NameID login; the separate Rust test exercises immutable subject binding.
The Docker lane does not qualify a tenant's v2 YAML registration or its metadata signer.

## Licensed tenant record — blank until independently observed

Complete the rest only with approval for a dedicated non-production tenant. Keep
this evidence separate from fixture output; use pseudonyms and public fingerprints.

### Run identity

- Tenant/org: `______________________________________________`
- Authorization/owner: `______________________________________`
- Evidence date/time (UTC): `_________________________________`
- Pathwarden build/commit/image digest: `______________________`
- `pathward` / `pathwardctl` versions: `_______________________`
- Okta org/build/engine: `_____________________________________`
- App and connector immutable IDs: `__________________________`

### Tenant app and published connector

- Connector/name and revisions (candidate, tested, published): `________________`
- IdP issuer: `______________________________________________________________`
- SP entity ID: `___________________________________________________________`
- Audience: `_______________________________________________________________`
- ACS/recipient: `__________________________________________________________`
- Request/response/logout bindings: `______________________________________`
- NameID format/source: `__________________________________________________`
- Immutable subject attribute: `____________________________________________`
- Group attribute/filter and assignments: `_________________________________`
- Mapped local roles and expected lifetimes: `_______________________________`
- Metadata URL/XML fingerprint and independent signer pin: `_________________`
- Metadata signature observed (yes/no/unknown; do not infer): `______________`
- SP signing/encryption public certificate fingerprints: `___________________`

### Observed acceptance

| Case | Expected | Observed result/time | Evidence reference |
|---|---|---|---|
| Assigned user, named browser login | Allowed, mapped role | | |
| Assigned user, named CLI login + `whoami` | Allowed, mapped role | | |
| Unassigned user/group | Denied | | |
| Same subject after assignment removal | Fresh sign-in denied; measure existing session separately | | |
| Same credential, two named applications | Allowed app admitted; restricted app denied | | |
| Requested vs effective credential lifetime | Role/parent cap respected; expired credential denied | | |
| Assigned but unmapped group | Denied/no role | | |
| Wrong issuer/audience/recipient | Rejected | | |
| Replay/expired response | Rejected | | |
| Configured logout | Local revocation (and SLO if configured) | | |
| Key rollover with overlap | Old/new behavior as recorded | | |
| Expired/retired key or metadata pin | Fails closed | | |
| Independent local recovery after withdrawal | Fresh local sign-in and authorized operation succeed | | |

### Publication, default, and rollback

- Existing publication before change: `______________________________________`
- Existing opaque default pointer before change: `____________________________`
- Candidate tested by / browser handoff time: `_______________________________`
- Exact publish command and result: `_________________________________________`
- Named browser/CLI verification time: `_____________________________________`
- Default command, pointer fence, and result (if selected): `________________`
- Rollback command, tested target revision, and result: `____________________`
- Default cleared or recovery connector selected: `__________________________`
- Residual sessions/device credentials after rollback: `______________________`
- Revocation or expiry evidence/time: `______________________________________`
- Okta recovery assignment retained; app/group cleanup: `____________________`

### Decision

- Tenant result: `not-run` / `passed` / `failed`
- Failed or unrun cases and reason: `_______________________________________`
- Evidence links (redacted; never assertions, keys, tokens, or login state):
  `__________________________________________________________________________`
- Approver and date: `______________________________________________________`

A completed record reports this tenant and build only; it is not a general vendor claim.
