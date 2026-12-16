# WI01 ML-DSA-87 SPIFFE interoperability evidence

Status: **qualified for this pinned runtime**.

The harness generates an isolated ML-DSA-87 CA and two distinct leaf/key pairs
(payments and ledger) with OpenSSL, converts keys to unencrypted PKCS#8 DER, and
serves them in a real SPIFFE Workload API `FetchX509SVID` gRPC response. The
unmodified `github.com/spiffe/go-spiffe/v2@v2.10.0` SDK consumes the response via
`FetchX509Context`; stock `spiffetls/tlsconfig` builds both TLS configurations
and `AuthorizeID` enforces each exact peer ID. No Pathwarden production binary,
classical key, imported CA, custom verifier, or SDK fork is used.

## Observed run

Environment:

- Go: `go1.27.4 linux/amd64`
- OpenSSL: `OpenSSL 4.1.1 1 Dec 2026`
- SDK: `github.com/spiffe/go-spiffe/v2@v2.10.0` (hash-pinned in `go.sum`)
- gRPC: `google.golang.org/grpc@v1.85.0`
- TLS: Go standard library TLS 1.3 (`ConnectionState.Version=0x304`, cipher `0x1301`)
- SPIFFE ID: `spiffe://prod.example.org/payments/api`

Command:

```sh
cd test/native-workload-issuer
go test -run TestMLDSA87WorkloadAPIInterop -count=1 -v
```

Result:

```text
stage=wapi-parse status=pass svids=2 bundle=pass
stage=mutual-tls peer-key=*mldsa.PublicKey version=304 cipher=1301
stage=wrong-id-rejection status=pass error=unexpected ID "spiffe://prod.example.org/payments/api"
PASS
```

The successful exchange uses distinct payments and ledger certificates and
stock SPIFFE TLS configs in both directions. The runtime reports an ML-DSA
public key and TLS 1.3. The negative exchange keeps the correctly signed
payments certificate but configures the stock server authorizer for an unrelated
ID; stock authorization rejects it.

Both decoded leaf public keys are checked for the ML-DSA-87 parameter set,
which permits only `mldsa87` (`0x0906`) for TLS CertificateVerify. This identifies
the signature scheme by the authenticated keys, not by a packet trace:
Go's exported `tls.ConnectionState` reports the cipher suite and version, not
the CertificateVerify code point. Neither peer has a fallback certificate.

## Scope and rerun

`interop_test.go` creates all key/certificate material under `t.TempDir()` and
serves the response over a temporary Unix Workload API socket. Nothing persists.
Requires Go 1.27+, OpenSSL 4.x with `ML-DSA-87`, and network access on the first
run to download the pinned modules (or a populated Go module cache). Rerunning
the command above regenerates fresh keys and repeats the real API fetch, chain
validation, TLS handshake, and wrong-ID rejection.

## WI05/WI06: Rust Auth issuance

Run `bash test/native-workload-issuer/qualify-enrollment.sh` from the repository root.
This lane uses a local Docker daemon with `rancher/k3s:v1.36.4-k3s1` already present,
real pod-bound Kubernetes projections and two in-process Auth routers sharing a backend.
The issuer and policy implementation are Rust. Go is an independent relying party.

- Auth returned the local public SPIFFE bundle, an ES256 JWT-SVID for
  `spiffe://test/payments/api` with audience `ledger`, and ML-DSA-87 X.509-SVIDs
  for that ID and `spiffe://test/ledger` using distinct recipient-generated keys.
- `TestRustIssuer` passed with the pinned SDK. It parsed both bundle authorities,
  verified the JWT and both chains, loaded the Rust PKCS#8 keys through a standard
  Workload API response, and completed TLS 1.3 mutual authentication. The wrong
  peer ID failed. Negative checks cover audience, foreign trust domain, wrong
  signing key, cluster/workload trust separation, and expired credential validation.
- The base run and eleven isolated authority mutations passed. A signed result was
  withheld when the signer, definition, owner, bot, instance, binding, enrollment
  claim, role, lock, revocation epoch, child or grant changed before release.
  The Rust `audit_refuses_conflicting_intent_after_signing` test separately exercised
  a conflicting audit commit after an actual JWT signature; no result was published.

The script removes its private fixture directory and test API server on exit. In the
WI05/WI06 proof the socket belongs to the verifier harness, not the connector.

## WI07/WI08: Rotation, recovery and local delivery

From the repository root, with `protoc`, the Docker/Kubernetes fixture and the pinned Go SDK available:

```sh
cargo test --locked -p pathward-server recovery::tests
cargo test --locked -p pw-ca -p pw-auth -p pw-connector -p pw-connector-bin --lib --bins workload
test/native-workload-issuer/qualify-enrollment.sh
test/native-workload-issuer/qualify-enrollment.sh --socket
```

| Boundary | Observed result |
| --- | --- |
| Rotation | For both X.509 and JWT, a restarted CA completed a pending rotation; obsolete signers could not release. Retirement before the overlap deadline was denied. Emergency distrust removed the compromised public key. With a real pod-bound projection, Auth stayed ready during ordinary overlap, denied a switch before acknowledgement, rejected a different pod's proof, and accepted the bound observer. A pre-switch cursor could not restore the old view. |
| Recovery | An explicitly restored, drained issuer accepted its retained checkpoint without enabling signing. Missing drain state, incorrect drain revision or operation, mismatched digest, foreign generation and an unreached high-water mark failed the recovery checks. |
| Production socket | A stock Go client used the Rust connector's Unix socket for all five SPIFFE operations. It completed ML-DSA mutual TLS, denied a wrong peer ID and wrong JWT audience, and could not mint with another pod's proof. A validation-only UID policy could read bundles and validate the intended audience but could not issue either credential type. |
| Withdrawal and replacement | Removing the definition ended the open X.509 watch. Neither profile delivered the removed identity. The same client and connector then delivered only `spiffe://test/replaced` after a fresh definition and snapshot. |
| Auth partition | With an open JWT bundle watch and the client still connected, the fixture stopped answering authenticated Auth requests. The stock SDK reported stream loss after **10.71 seconds**, within the 30-second lease. A new bundle fetch and JWT validation also failed during the outage. |

The socket lane starts the real Linux connector as a local process; the Kubernetes API supplies real pod-bound tokens. It is **not** a Helm deployment, a two-replica pod-loss test, or evidence that external verifiers can revoke already-delivered credentials. Those deployment and TCP regression gates remain WI11. See the [operator guide](../../docs/installation/configuration/server.md#managed-signer-rotation) for external verifier refresh, drain and restore.

## WI09/WI10: Operator workflow and Helm sidecars

Run `test/native-workload-issuer/qualify-sidecars.py` from the repository root with Docker, Helm 3, Cargo, Go, PyYAML, OpenSSL and `strip`. The script starts a disposable privileged k3s node, installs both local charts, and removes its containers, temporary credentials and images. It does not use the current Kubernetes context. A private pod DNS alias points at the Auth pod in this fixture; external ingress and service failover are not under test.

| Boundary | Observed result |
| --- | --- |
| Definition management | A local operator with `admin` plus a label-scoped definition role created, inspected and replaced a definition. Reusing the old revision was rejected. In `qualify-enrollment.sh` a real delegated issuer was forbidden from creating a definition in its own label scope. |
| Pod isolation | Two replicas with the same ServiceAccount received distinct pod-bound enrollment and issue projections. A stock Go SPIFFE client obtained X.509 and JWT credentials through each Rust connector; the replica public keys differed. An unmounted sibling with the **same UID** could not reach the socket. Neither application container had the projected assertions or enrollment state. |
| Bot recovery | The CLI accepted the configured role and rejected a broader role. It retired one instance and replaced its pod. The old row stayed retired at its original generation, the replacement started at one, and the other replica was not re-enrolled. |
| Diagnostics and default-off regression | Authenticated CLI exported the public bundle, reported signer, expiry and readiness data, correlated an enrollment through the indexed claim audit log, and observed a bot-wide subject lock. With workload issuance disabled, the cluster and standalone connector manifests rendered byte-for-byte identical to their pre-WI10 counterparts. |

The [example migration workbook](../../bins/pathwardctl/examples/workload-preflight.yaml) exercises an imported read-only role and both permitted and denied recipients for a separately reviewed issuer. The [administrator runbook](../../docs/installation/configuration/server.md#native-workload-issuer-migration) covers canary, verifier pinning, bounded dual trust, retirement and external sessions.

This is a single-Auth packaging test, not WI11's shared-backend HA, pod-loss or scoped TCP release qualification. Issuance stays disabled by default.

## WI11: Release candidate qualification

### Release decision: WI11 gates passed on the pinned crash candidate

All 12 deployed release lanes passed on `localhost/wi11-pathward-server:1.crash-99d56c6c3863`. Eight passed with the original probe (`policy`, `peer`, `expiry`, `foreign`, `replace`, `lock`, `role`, `tcp`); the four below passed with the recovery probe. Auth and connector images did not change between runs. This qualifies the tested Linux/amd64 candidate for X.509 and JWT; it does not change the chart's disabled-by-default setting.

| Rerun | Whole lane | Release observation |
| --- | ---: | --- |
| `rotate` | 1143 s | JWT and X.509 each reached generation 2 and retired the previous key after the real overlap deadline. Fresh direct traffic passed after each retirement. |
| `bindings` | 176 s | B replayed the original enrollment after A was removed, with one durable claim. Fresh direct traffic passed on the survivor and after replacement of the payments pod. |
| `stream` | 73 s | The existing stream closed 0.457 s after route withdrawal (30 s bound). Fresh credentials were withheld during partition; the same client observed the narrowed audience policy on recovery. Direct traffic passed after the original policy was restored. |
| `restore` | 192 s | Both replicas rejected the bad checkpoint before listening. The restored database retained the signer drain; a tampered resume returned 410. After authorized resume, fresh direct traffic passed through both application Services. |

The separate signing-crash lane passed all four X.509/JWT × precommit/postcommit cases: recovery returned HTTP 200 with exactly one release event and one stored result per operation. Both postcommit replays returned identical responses. These are signing results, distinct from the enrollment replay in `bindings`.

| Candidate input | SHA-256 |
| --- | --- |
| Stripped Auth binary | `99d56c6c3863a8160f15595a3e12bda76d06da776fcfcbb6122a88c7ae15f7e2` |
| Auth OCI index | `3219363b543d81939f1ecd05e7ac46fc32af7c95367db81ad3bda6735d68f3ed` |
| Runtime image on both Auth replicas in all four reruns | `97e75a5b63b7d9866f38e547d083d516ce8fc70d6f5ed5d92059b7742d8a156c` |
| Connector OCI index (`1.fecc9aew`) | `1545c093b38560d579965ce2dd9e7402b9db6db15aead42ffaf424bff4e10da6` |
| Original probe OCI index (`1.lock-040f6d629218`) | `1938187cc8fa2c384c12754dbe0e5dbd6fe2a1977a6cb54860e3bf16a7dafc52` |
| Recovery probe OCI index (`1.recovery-865a7a6a915b`) | `9aaae38e75eb507de43f6e0882d874b0fdfc4722f6485212d0e255b6c0c369c9` |


The earlier stream 503 was traced to Ledger's fresh JWT bundle fetch reaching a withdrawn Unix socket. Ledger now waits up to eight seconds for transport readiness on that request, without using a cached bundle or retrying a denial. The earlier bindings and rotation 503s did not independently establish that cause. Restore previously saw a TCP refusal; the fixture now waits for each Service's sole endpoint to target its new, ready, non-terminating pod before sending traffic. Two fixture installs aborted under node disk pressure before exercising stream or restore and are not counted as passes. Earlier decisions below apply only to their named candidates.

### Candidate versus published-artifact mapping

The digest table above is the retained **candidate** record, not a publication
record. The tested server is a local `localhost/wi11-pathward-server` candidate;
the connector and probe entries are local candidate OCI indexes. No release tag,
GitHub Release asset, public GHCR image index, chart package, or CLI archive is
recorded as an immutable match for these digests. In particular, this evidence
does not provide a published CLI digest, and it does not establish that any
published server, connector, or chart contains this candidate. The current
checkout's release metadata is separate: application/appVersion `0.1.3`,
cluster chart `0.4.3`, kube-agent chart `0.1.3`, and connector chart `0.1.0`;
those version strings are not a claim that the WI11 candidate was shipped
under them.

The release owner registers the mapping only after a successful tag workflow:

1. On the exact reviewed public commit, run `scripts/release-version.py TAG`;
   the tag, workspace version, and all three chart `appVersion` values must
   agree. The Release workflow then publishes release assets
   `pathwarden-VERSION-linux-{amd64,arm64}.tar.gz` containing the signed
   binaries and `MANIFEST.txt` with each binary's SHA-256 and ES256
   signature. Record each archive SHA-256 and the CLI row from that manifest;
   this is the CLI/server archive mapping.
2. From those exact, checksum-verified archives, the package workflow pushes
   `ghcr.io/path-warden/{pathward-server,relay,connector}:VERSION` as
   multi-architecture indexes. Record each resolved index digest and verify
   its raw manifest has exactly the expected Linux amd64 and arm64 child
   digests. Do not substitute a local tag or a mutable `latest` reference.
   Index existence does not extend this WI11 qualification to arm64.
3. For each proposed published Linux/amd64 server and connector image, extract
   the executable and runtime contents and compare them with the qualified
   candidate: executable hashes, release revision/archive provenance, image
   labels, configuration and relevant runtime files. A matching binary hash
   alone does not bind the runtime image to the candidate. If that identity
   cannot be established for the proposed published images and chart rendering,
   rerun the applicable WI11 lanes, including crash qualification, against
   those exact images and rendered chart.
4. Record each published chart's OCI digest and chart `version` from
   `oci://ghcr.io/path-warden/charts`; pull by that chart version, inspect its
   values, and verify its default image reference is the corresponding
   `repository@sha256:<index-digest>`. The chart package is the mapping for
   the chart version; `appVersion` alone is insufficient.
5. Add the release tag/commit, archive checksums, three image index digests,
   three chart versions/digests, and the verification command output to the
   retained release record. Until those independently observable values exist,
   keep this WI11 result labeled candidate-only and do not advertise it as a
   public release.

This procedure follows the repository's tag-gated workflows: branch builds and
local `localhost/*` images do not publish, and a failed/partial package job is
not a valid installation target.

### Earlier policy candidate: both revision checks passed; other criteria were open

[Policy candidate and per-operation evidence](wi11-policy-rerun.json). Both replicas ran the same candidate (`localhost/wi11-pathward-server:1.policy-2c8ce9b7a008`); the binary extracted from the image matched the stripped build byte for byte.

- **Sequential deployment: 56/56 passed.** The first request, a payments JWT on replica A, returned HTTP 200 without retry. All 40 authorized requests returned the expected identity with one release event and one result each. All eight payments denials (403) and eight stale-ledger conflicts (409) returned no credential and had zero release events and results. After each role write a new ledger enrollment under the unchanged binding obtained both profiles from both replicas. Each stale ledger operation matched a timestamped `admission` / `already_exists` diagnostic and the PostgreSQL role-generation conflict. This tests fresh enrollment, not uninterrupted use of an old grant.
- **Inert PostgreSQL boundary: 4/4 cases passed.** For both profiles, the callback witnessed definition revision `124` before edit `385`, and role revision `66` before edit `386`. The stale operations published nothing. These are signing-revision witnesses in separate test databases; the deployment revisions are observations of committed policy, not live signing witnesses.

The earlier replica-A 503 did not recur; its cause remains unknown. No other WI11 release gate or default changed.

#### Previous candidate — deployment failed

[Operation evidence and candidate digests](wi11-policy-evidence.json). Both checks used the post-lock candidate. The stripped `cargo build --locked -p pathward-server` binary matched the server binary in the deployed candidate image byte for byte. The two tests use separate databases; revision numbers are local to each database.

- **Inert PostgreSQL boundary — passed all four cases.** For both X.509 and JWT, the definition intent witnessed signing revision `124` before edit `385`; the role intent witnessed `66` before edit `386`. Both role conflicts named `/authority/generation/roles`, written in the same commit as `/roles/workload-issuer`. Each unchanged control returned the inert bytes with one accepted event and one result; each stale request returned no bytes with zero accepted events and zero results.
- **Sequential deployment — failed 9 of 48 controls.** Both replicas denied the affected workload after each edit (HTTP 403, zero events/results) and issued after restoration. Replica A returned HTTP 503 for one initially allowed payments JWT. The existing ledger grant returned HTTP 409 for both profiles on both replicas after the role edit and again after restoration. None of those nine failures published an accepted event or stored a result. The role-edited payments recipient was freshly enrolled; the unaffected ledger control retained its grant.

The deployed check is not a signing-revision witness; the inert check is not a live signing race. Neither the deployment failure nor the other open WI11 criteria are waived.

### Superseded signing-schedule experiment (historical; not qualified)

`qualify-bindings.py --lane policy` exited **1** on the post-lock Auth image `localhost/wi11-pathward-server:1.lock-7803c31c3609` (OCI index `sha256:5463445685524e4b463682e7fa5d0ae94d1cbf49076fd0d7736dd2ecfbb78ae6`). The run used connector `1.fecc9aew`, probe `1.lock-040f6d629218`, PostgreSQL 16 and two Auth replicas. Only the policy lane ran.

| Policy changed | Credential | Observation |
| --- | --- | --- |
| Definition | X.509 | Definition revision `1188` → `1320`. HTTP 200; one accepted release event and one stored result for the operation. No signed intent matched revision `1188`. |
| Definition | JWT | Not reached. |
| Role | X.509 | Not reached. |
| Role | JWT | Not reached. |

Without the old-revision witness, the accepted operation does **not** establish that a stale credential escaped. It also does not meet the required stale denial with zero events and zero results. The lane stopped before the fresh request on the other replica. The role fixture now retains the old grant for the stale request and requires a newly enrolled pod and delegated issuer to succeed after the change; this run did not exercise that control.

The replacement [policy revision checks](../../canon/native-workload-issuer/design.md#wi11-policy-revision-checks) do not require a live signing race. Only the inert boundary check witnesses the revision used by the callback. The deployed sequential check observes committed policy and issuance outcomes, not an internal signing revision.

**Release decision: hold.** Post-lock refresh and issuer-role denial passed on this Auth candidate. Earlier rotation/retirement, stream reauthorization, verifier expiry, pod replacement, drain/recovery and TCP failover evidence does not qualify this image. Neither pre- nor post-release-commit Auth loss was tested here. WI11 remains open for both profiles; keep issuance disabled.

### Issuer-role denial on both Auth replicas — passed

`qualify-bindings.py --lane role` exited 0 on the post-lock candidate. The same delegated payments caller requested new X.509 and ledger-audience JWT credentials from A and B. Its role allowed `read` and `issue` for `team=payments-api`, but explicitly denied `issue` for `issuance=blocked`. Only the latter label changed; the recipient, ID, audience, caller certificate and pod assertion stayed the same.

At payments revision `1226`, all four requests succeeded. At `1370`, all four returned HTTP 403 with only a generic denial and a correlation ID. PostgreSQL matched each ID to one `workload.issue_denied` event for the caller, with **no accepted release event or stored credential result** for any denied operation. Ledger (`1228`) still fetched both profiles. Removing the label (`1396`) restored all four authorized requests and both applications passed the direct mTLS and JWT checks. Each successful operation had one release event and one stored result.

| Replica | X.509 denial event | JWT denial event |
| --- | --- | --- |
| A | `6fe5eb34-c4dd-4fa5-8361-b78fc12fb84a` | `28e07c10-e682-4992-92af-59d783a6dc1b` |
| B | `913e878f-615d-40a7-8c42-0c420cf49646` | `c34fe498-a340-4cbf-b429-88fed468f19d` |

Measured controls, denials and recovery: **9.152 s**. Both replicas ran `sha256:2fd9af5b24b8981d1f837eafbc21b7f547b10114f17b44f7aa8e0cd70863a3f4`. The first fixture run returned HTTP 422 before authorization because it used the wrong nanoseconds field in the request; the passing run used the native expiry encoding. This qualifies a committed policy decision, not mutation during signing. No crash was injected.

### Post-lock credential refresh — passed

`qualify-bindings.py --lane lock` exited 0 with the original connector and probe. Both replicas reported the `payments-api` lock. The payments client's next X.509 and JWT requests returned `Unavailable` without credentials, and its existing X.509 watch closed. The first fresh requests from unlocked `ledger` returned its own X.509-SVID and ledger-audience JWT-SVID.

At PostgreSQL lock sequence **5622**, six payments releases preceded the cutoff. After it, the database recorded **two ledger releases, zero payments releases and zero other releases** through the end of the probe. Auth pod UIDs and restart counts were unchanged during the lock. No crash was injected.

Both Auth replicas ran image `sha256:2fd9af5b24b8981d1f837eafbc21b7f547b10114f17b44f7aa8e0cd70863a3f4` (stripped binary `7803c31c3609d27a253848d6a0e586b5378d1998cf5415dce7c241b32757cf08`); payments/ledger definition revisions were `1170`/`1172`. This qualifies fresh enrollment and refresh on the repaired candidate, not migration of older grants or revocation of credentials already held by independent verifiers.

#### Earlier signer candidate — unlocked ledger failed

`qualify-bindings.py --lane lock` exited 1 on the signer candidate (`1.rotate-cf978a9ffa26`, connector `1.fecc9aew`). Before the lock, both applications obtained their own X.509-SVID and ledger-audience JWT-SVID. Both Auth replicas then listed the committed `payments-api` lock. Their pod UIDs and restart counts did not change during the lock test. No crash was injected.

| Workload | First fresh X.509 request after lock | First fresh JWT request after lock | Result |
| --- | --- | --- | --- |
| `payments-api` (locked) | `Unavailable`, no credential; existing X.509 watch closed | `Unavailable`, no credential | Denial passed on the same SDK client that held the pre-lock credentials. |
| `ledger` (unlocked) | `Unavailable`, no credential | `Unavailable`, no credential | Positive control failed for both profiles. |

PostgreSQL change sequence **5610** was the lock cutoff. Six payments release records preceded it; no workload result was committed after it through the end of the probe. This shows no forbidden refresh, but not selective availability. It does not establish how long ledger remained unavailable or invalidate credentials already held by independent verifiers. Keep the issuer disabled. Probe image index: `sha256:1938187cc8fa2c384c12754dbe0e5dbd6fe2a1977a6cb54860e3bf16a7dafc52`.

### Wrong local peer on the deployed Workload API sockets — passed

`qualify-bindings.py --lane peer` exited 0. In each application pod, a second non-root container used the owner's probe image, socket mount and groups, but ran as unlisted UID `10003`. Both Unix connections succeeded, then closed without sending a byte. This distinguishes listener rejection from filesystem permission errors, missing sockets and timeouts.

On **each** socket, fresh stock SDK clients returned `Unavailable` and no result for all five operations: fetch X.509-SVID, fetch JWT-SVID, fetch X.509 bundles, fetch JWT bundles and validate JWT-SVID. The validation request intentionally carried no token: this checks admission before parsing, not the validity of a JWT. The initial fixture expected gRPC `PermissionDenied` and failed; the connector filters the kernel peer UID at accept time, before any RPC is dispatched. No connector change was needed.

Payments (UID `10001`, definition `1211`) and ledger (UID `10002`, definition `1213`) passed bidirectional mTLS and JWT authorization checks before and after the denials. Both wrong-peer checks and the final authorized traffic checks took **2.781 s**. Auth image ID `sha256:6216761db477a40a4c98fa8c03ea6b7893480e5699bde7e0a392c0e4caf3d550`; connector `sha256:be50cd3d3aa455ba5d7715c282b28d33f8b7dab018d33a56c78b20beb0cd9968`; probe `sha256:816045ff134231fdd559edb007faf6155d7abc51fac3256f94f46f55a3f37620`. No crash was injected.

### Foreign-domain rejection by deployed ledger — passed

`qualify-bindings.py --lane foreign` exited 0 on the two-replica signer candidate. The payments probe created short-lived credentials for `spiffe://foreign.test/payments-api` under independent, in-memory test authorities. Both credentials verified under their home bundle; the JWT had audience `ledger`. No foreign key was added to ledger's trust configuration.

| Credential presented to ledger | Receiver decision |
| --- | --- |
| Foreign ML-DSA-87 X.509-SVID, same workload path as local payments | No HTTP response. Ledger logged one new TLS handshake rejection: `no X.509 bundle for trust domain "foreign.test"`. |
| Foreign ES256 JWT-SVID over authorized local payments mTLS | HTTP 401, empty body. The same client obtained HTTP 200 and verified fresh challenge echoes with its local JWT immediately before and after the foreign cases. |

The foreign probe and receiver-log checks took **1.003 s**. Definition revisions: payments `1367`, ledger `1369`. Both Auth image IDs: `sha256:6216761db477a40a4c98fa8c03ea6b7893480e5699bde7e0a392c0e4caf3d550`; running probe image ID: `sha256:ca81f67686179d7fc7c6fc56c8cf84fc52f2a701546bb7c84c604d76104dc67a` (Go 1.27.4, go-spiffe v2.10.0). This qualifies receiver rejection of an unfederated domain, not issuance by a second deployed Auth or federated trust. No crash was injected.

### Enrollment replay and binding isolation on the signer candidate — passed

`qualify-bindings.py --lane bindings` exited 0 in 106.797 s (whole fixture, not failover latency). Both Auth replicas ran `sha256:6216761db477a40a4c98fa8c03ea6b7893480e5699bde7e0a392c0e4caf3d550`. Both bindings were at revision `1`; definition revisions were `1327` (payments) and `1329` (ledger).

| Case | Observed result |
| --- | --- |
| Binding isolation | Each workload enrolled with its own pod projection and received a distinct instance ID. Submitting either projection to the other binding returned HTTP 403 on each Auth replica (four denials, no certificate). |
| Audit publication unavailable | A returned 5xx without a certificate or a new accepted claim. Once publication resumed, B refused a changed CSR for that operation, accepted the exact retry (HTTP 200), and A returned the identical result on replay. PostgreSQL recorded one new claim. |
| Replay after graceful handoff | After A scaled to zero and its pod was gone, B returned the original payments certificate, instance ID and generation for operation `ad7210c9-6ea3-4025-ac20-20c0f59d17b6`. PostgreSQL contained one accepted claim for that instance: `wi-enroll:ecc67d7217f85cf2761e8a609e6d4aabdc24c6689943afabfd038fb94b915152`. |

Bidirectional direct mTLS and ledger JWT authorization passed before the handoff, on B alone, and after replacing the payments pod. No relay was installed. This qualifies **enrollment** replay, not SVID release replay across a signing commit. No crash was injected.

### Scoped TCP failover on the signer candidate — passed

`qualify-tcp.py` exited 0 on the Auth image used for signer rotation, with A and B started in sequence against shared PostgreSQL. A non-root consumer connected to `wp7-app` through the connector (`tcp-bot`, role `wp7-access`) and relay. The receiver observed the 44-byte challenge exactly once; the caller verified its echo.

A owned the only relay connection. From requesting a graceful scale-down of A to verifying a new 48-byte challenge via B took **2.684 s**. The receiver observed the second challenge exactly once. B kept its pod UID; the connector and relay kept their pod UIDs and container IDs. This proves a new TCP connection works after pod removal, not that an interrupted stream resumes. No crash was injected.

| Running image | SHA-256 image ID |
| --- | --- |
| Auth | `6216761db477a40a4c98fa8c03ea6b7893480e5699bde7e0a392c0e4caf3d550` |
| Connector | `be50cd3d3aa455ba5d7715c282b28d33f8b7dab018d33a56c78b20beb0cd9968` |
| Relay | `4b72205ce2708b328be6c53fb407d80bdab82ead7e6a4140c0f8954528ba1410` |

### Disable, drain and recovery — passed

`qualify-bindings.py --lane restore` exited 0 on the same two-replica Auth candidate and probe as the fresh-pod replacement run below. The lifecycle took **64.331 s**, from the baseline bundle read through verified traffic after resume. No crash was injected.

| Stage | Observed result |
| --- | --- |
| Helm disable, before signer drain | With `workloadIssuer.enabled=false` and both revision-1 bindings retained, A and B each refused the previously accepted payments and ledger enrollment requests (four HTTP 403s). Neither application could fetch a fresh X.509-SVID or JWT-SVID. Neither replica reported a drain marker; both still served the unchanged public bundle. |
| Drain and offline restore | A committed drain revision `1826`; B supplied the independently retained checkpoint. With Auth gracefully stopped, the fixture restored PostgreSQL into a new database. Each Auth process refused startup with a wrong bundle digest. With the retained checkpoint, both connected to the restored database, reported HTTP 503 (draining), and served the original public keys. Both disabled binding records survived with their original operation IDs. |
| Binding reauthorization and signer resume | Installing revision 2 for both bindings did **not** resume signing. A tampered resume returned HTTP 410; both replicas remained drained and neither app obtained credentials. A valid resume through B restored readiness on both replicas without changing trust. Fresh pods then passed bidirectional mTLS and ledger's permitted JWT, wrong-audience (401) and unauthorized-caller (403) checks. |

Checkpoint for `wi11.test`: generation `3418cd11-4af2-4ba2-b250-eb7103a72ce0`, high-water sequence `7671`, bundle SHA-256 `ca664f9e7a2800ed7438824ecd792d1a4bb2346669e1f3505dd3abe02f686706`, drain operation `auth:c705bfb7eba74b919cdee6c04aa6f15d2061014685e173c557f6914851c39709`. Definition revisions: payments `1242`, ledger `1244`. This qualifies planned recovery with the original sealing key and an external checkpoint, not recovery from sealing-key loss or an untrusted checkpoint.

### Fresh-pod replacement — passed

`qualify-bindings.py --lane replace` replaced each application in turn on the repaired two-Auth candidate. The lane scaled the application to zero, waited for its old pod to disappear, then fetched fresh X.509 and JWT credentials through the **surviving** peer's socket before scaling the application back to one. Both Auth pod UIDs and restart counts stayed unchanged during the replacements (A: 1 at baseline; B: 0).

| Replaced workload | Definition revision | Old → new pod UID | Scale-down to verified peer traffic |
| --- | ---: | --- | ---: |
| `payments-api` | 1190 | `a4443573-d493-4af6-8984-87f89375be9d` → `c487bf6a-c276-478c-ad8f-21debea08064` | 39.277 s |
| `ledger` | 1192 | `d70e3a08-2370-4f80-94ae-fc761b924ba1` → `cd6b9900-5bcb-4475-861d-f5cf48441dde` | 38.984 s |

Each new pod kept its ServiceAccount UID and expected SPIFFE ID, but had a distinct generation-1 bot instance and a different X.509 workload public key. PostgreSQL matched each replacement's pod-bound enrollment to one committed `workload.bot.claim`: `wi-enroll:c8215b61e05dd90a6683c371915d50f9179c641fbfebf54810018a8ef2f8eccb` (payments) and `wi-enroll:077a79735e92ac06553a1e8f766049a9c83566178be5d2b3512c5dcc5f9464e7` (ledger). The surviving peer's pod and enrollment stayed unchanged each time.

After **each** replacement, fresh direct mTLS challenges passed in both directions. Ledger accepted the permitted JWT, rejected the wrong audience (401), and rejected the valid but unauthorized caller (403). The timings include graceful shutdown and all traffic checks; they are not a zero-downtime or in-flight connection claim. No crash was injected. Auth image: `sha256:6216761db477a40a4c98fa8c03ea6b7893480e5699bde7e0a392c0e4caf3d550`; probe image: `sha256:9b73305778ffb40b6954333abc6e17853301534a7a58f673feb2eeb3baba529b`.

### Independent verifier expiry — passed

`qualify-bindings.py --lane expiry` exited 0 on the same repaired Auth image as the rotation and stream lanes. Ledger fetched its trust bundles once, closed its Workload API client, and received the payments certificate chain and `ledger`-audience JWT over mutually authenticated TLS. It closed that connection before checking expiry. Auth A committed a drain (revision `1335`), B reported the same revision, and fresh X.509 and JWT requests from payments failed. Ledger still accepted both retained credentials offline.

| Retained payments credential | Definition TTL cap | Elapsed from confirmed drain and fresh-issuance denial to rejection | Ledger decision |
| --- | ---: | ---: | --- |
| ES256 JWT-SVID | 25 s | 23.667 s | Accepted just before `exp`; the receiver's strict expiry check returned 401 just after. The same X.509 leaf was still valid. |
| ML-DSA-87 X.509-SVID | 45 s | 43.667 s | Accepted just before `NotAfter`; go-spiffe then returned `x509.Expired` for the presented leaf. |

The verifier used real time, the same credentials and unchanged trust throughout. After resume through B, fresh bidirectional mTLS and ledger JWT authorization passed. No crash was injected; this tests new verification decisions, not termination of existing TLS sessions.

Run identifiers: payments/ledger definition revisions `1213`/`1215`; drain operation `auth:6e0fe025c31bacc418d5c402820363d44f140945019eee26ab370c94b5992393`; bundle SHA-256 `0f9318cbd47fe30f0cbf2e6115a22db5e9820044b9fd6bb96ced4249c58a8577`. Probe image `sha256:d8b8f2bfeacf61411f3ec806d800f550acdfcbc836dafc4afd96d7d3d9b03014` used Go 1.27.4 and go-spiffe v2.10.0.

### Managed stream loss and reauthorization — passed

`qualify-bindings.py --lane stream` ran against the same two-replica Auth image as the passing rotation lane below, using go-spiffe v2.10.0 (probe image `sha256:7b6f83e842d429ba77e32518fedefc30167e5727324b5051acdb8e6273c637d9`). The payments client first obtained JWTs for both `ledger` and `other` and opened a JWT bundle watch. Withdrawing the Auth Service endpoints produced an SDK watch error **0.300 s** after the start of the route change (limit: **30 s**). The EndpointSlice had no ready backends, and the same client could obtain neither a fresh X.509 credential nor a fresh JWT.

While the route was absent, an operator reached Auth B directly and removed `other` from the payments definition (revision `1182` → `1303`). After routing returned to the same two Auth pod UIDs, the original watch delivered trust-domain keys again. The same client obtained a payments JWT for `ledger`; `other` returned `PermissionDenied`. After restoring the original grant at revision `1321`, bidirectional mTLS and ledger JWT application checks passed. This measures one managed disconnect; it does not measure offline verifier expiry or termination of an established application session. No crash test ran.

### Signer rotation after the audit guard repair — passed

`qualify-bindings.py --lane rotate` exited 0 using the existing connector and probe, shared PostgreSQL, and two Auth replicas running image `sha256:6216761db477a40a4c98fa8c03ea6b7893480e5699bde7e0a392c0e4caf3d550` (stripped binary SHA-256 `cf978a9ffa261635adb560c07fab2156c79b82e145d1a754d04dd75c8e9ba21d`). Initial bootstrap was staged A then B. Both were ready before the test. The `payments-api` and `ledger` definitions were revisions `1249` and `1251`.

| Purpose | Rotation operation | Managed lease deadline to retirement cutoff | Final public bundle for this purpose |
| --- | --- | ---: | --- |
| JWT | `wi11-daa11a29d858412db3f25bf75d51c65d` | 360 s | Only the new key; generation 2 stable |
| X.509 | `wi11-8588f9c9bbd54a3688d0df2c684d5998` | 960 s | Only the new key; generation 2 stable |

For each rotation, replacing Auth A preserved the published operation and both verification keys. Both managed sidecars acknowledged publication, the switch retained overlap, and early retirement returned HTTP 403. PostgreSQL subsequently showed **both switch guards absent**. At that point both application probes still passed, unlike the earlier candidate below.

The test waited for both real cutoffs. After each retirement it fetched the authenticated bundle, compared the remaining key to the published replacement, and repeated bidirectional mTLS challenges and ledger JWT authorization (allowed caller, wrong audience, and unauthorized caller). No clocks or overlap limits were changed. This qualifies signer rotation, not simultaneous bootstrap, crash recovery, or revocation of established third-party sessions.

### Deployed release-gate continuation

Same candidate Auth, connector and relay images as the repaired-candidate table below. **Passing enrollment replay is not passing SVID release replay.**

| Gate | Observed on the deployed candidate |
| --- | --- |
| Two recipients and scoped TCP | Both non-root applications completed the direct exchange before and after pod loss; cross-binding enrollment returned 403 on A and B. In the separate TCP lane, the receiver saw each challenge once. Removal of A to a verified new call via B: **3.071 s**. |
| Drained database restore | Drained through A; independently retained B's checkpoint (drain revision `1757`, high-water sequence `7420`). Both Auth listeners reported the drain; the stock SDK could fetch neither credential type. With both Auth processes down, `pg_dump`/`pg_restore` restored into a new empty database. **Both** processes rejected a deliberately wrong bundle digest before serving. With the original external checkpoint both started, still drained. A tampered resume returned HTTP 410. After a valid resume, fresh application pods enrolled, fetched credentials and exchanged traffic through both receivers. No cluster trust rotation or sealing-key loss was simulated. |
| X.509 and JWT rotation — **release blocked for both** | For each purpose, two application sidecars acknowledged the published bundle. Replacing Auth A preserved the pending operation and both verification keys. Switch advanced to generation 2 and early retirement returned HTTP 403. Direct mTLS and JWT application checks passed during overlap. After each real deadline, retirement returned `stable` at generation 2, but the authenticated bundle read returned HTTP 404 and `payments-api` timed out after 45 s acquiring its X.509 source. Neither the new-only verifier bundle nor surviving permitted traffic was demonstrated after either retirement. |

Rotation run: `qualify-bindings.py --lane rotate`, with the repaired Auth and connector images below and probe image `sha256:9e8975cb12aff3f827a365a255fae8661ae152553d93eee6fab894ee3896807c`. Two simultaneous fresh bootstraps stopped before rotation with an indeterminate operation on both Auth pods. For the measured run only, B started after A became ready; both served before the lane began. No crash-injection test ran. The X.509 operation was `wi11-148adb4eb4cc4fbd8e598abd9768a944` (retirement cutoff `1796871332.574` Unix seconds); JWT was `wi11-910200e8d41c4e74abde5b8dcb5710bb` (cutoff `1796870744.751`).

After JWT retirement, PostgreSQL showed generation 2 with no previous JWT key in its rotation record; the public bundle still could not be fetched. The signer manifest referenced switch audit operation `817dada7-1ed8-4a10-94d1-d6a19823fb4d`. Its guard expired at `02:39:44 UTC` and was absent. `workload_snapshot` requires `check_release` on that reference, which reads the guard. A short-lived switch authorization is therefore being used to read already-committed signer state. The run exited 1; this is not evidence that old credentials were rejected by a functioning verifier.

### Retest of the two release blockers

Both original blockers passed on two Auth pods sharing PostgreSQL. The same Helm values pinned two distinct ServiceAccount UIDs, one bot and one label-scoped role per binding. Each pod-bound assertion enrolled under its own binding. Both cross-binding substitutions returned HTTP 403 on **each** Auth replica.

With `payments-api` and `ledger` running as different non-root UIDs, each stock SDK application obtained its own SPIFFE ID from its private connector socket. New direct mutual-TLS requests returned the random challenge payload in both directions. Ledger accepted the authorized JWT, rejected wrong audience (401) and rejected a validly signed but unauthorized caller (403). All assertions passed before Auth pod A was removed, on the survivor, and again after replacing the payments application pod. No relay was installed in this lane. This is not a claim about a connection already in flight.

Both bindings used revision `1`; the payments and ledger definitions had revisions `1341` and `1343`. On the survivor the original enrollment operation `43d97e36-cd56-4077-b9f5-b2f8bb435741` returned the same certificate, instance and generation, with one durable claim (`wi-enroll:1582e28fc2da1a84e7b9da74167eb26d93d4ea104f36b12cca50b73be1ba4485`). Both Auth pods ran the same image ID as the TCP lane below.

The test refused writes to the real PostgreSQL audit event sink during an otherwise authorized enrollment. Auth returned 5xx without a certificate or another accepted claim. After restoring the sink and waiting across a clock-second boundary, a different CSR using the interrupted operation ID was refused. The exact request succeeded on the other replica. Replaying again on the original replica returned the identical response; the accepted claim count increased by exactly one. This demonstrates enrollment recovery, not recovery at an SVID signing commit.

The separate socket, verifier and in-flight authority-mutation lanes passed, including strict offline expiry (8.564 s wait) and loss of an open bundle stream during an Auth partition (10.74 s). The original scalar configuration also passed the single-Auth, two-pod `qualify-sidecars.py` lane. The chart keeps issuance **disabled by default**.

The separate `qualify-tcp.py` lane passed: the scoped bot connected to `wp7-app`, the relay-owning Auth pod A was removed, and the surviving connector and relay carried a new challenge via B. The receiver saw each challenge exactly once. Elapsed from requesting pod removal to verifying the second echo: **12.845 s**. This does not establish continuity of a connection that was in flight.

At the end of this earlier retest the two reported defects were resolved, but the release remained blocked. Some fresh-cluster installs also timed out before workloads started; the successful runs do not qualify bootstrap reliability.

| Repaired candidate (local Linux/amd64 build) | SHA-256 |
| --- | --- |
| Cluster chart source (archive convention below) | `7c45ced6d230db7e09a46ed9d57f581de81baa97e961bae2b93085348619c8cd` |
| Stripped `pathward-server` | `d092f163f1ba2e89cd980b4df17d1fcc1423518e5aa0ed1c5078fca843a002ed` |
| Stripped `connector` | `ad459f191c5edb5b5c82b8b90ba88b4443637d711897c69603d0e737f8e39027` |
| Stripped `relay` | `976d99e9b86b7c8186052c1f75058df02a5018b9bed66176b66e74e606ad5a2c` |
| Kubernetes Auth image ID in TCP lane | `79e56703c4270c07258f6b2fbab35125528f85c22d9389a95c2c1ecca5ac8b31` |
| Kubernetes connector image ID in TCP lane | `be50cd3d3aa455ba5d7715c282b28d33f8b7dab018d33a56c78b20beb0cd9968` |
| Kubernetes relay image ID in TCP lane | `4b72205ce2708b328be6c53fb407d80bdab82ead7e6a4140c0f8954528ba1410` |

The other two chart source hashes, both lockfile hashes, Kubernetes version and verifier toolchain match those recorded below.

### Prior candidate (historical)

The earlier candidate was blocked for both X.509 and JWT workload issuance. Its cluster chart and Auth server loaded exactly one Kubernetes identity binding. Different pod or Linux UIDs under the same ServiceAccount were not equivalent. The evidence below describes that earlier binary, not the retest.

| Boundary | Candidate evidence |
| --- | --- |
| Independent verifier, not Helm | `qualify-enrollment.sh --verifier`: both directions of an authenticated TLS 1.3 application request returned the expected payload. The receiver rejected a wrong peer ID, a foreign domain, a wrong audience (401), and a valid ES256 token signed for a different caller (403). The independent verifier rejected both retained credential types after wall-clock expiry (9.393 s wait). The pinned SDK alone still accepted the just-expired JWT; the receiver checks `Expiry` explicitly. |
| Authorization during signing, not pod death | `qualify-enrollment.sh`: the Rust Auth path exercised guard changes for signer rotation, owner, definition, bot, instance, binding, claim, role, lock, epoch, child and grant with real Kubernetes projections. This does not locate a process crash on either side of the SVID release commit. |
| Open-stream partition, not third-party revocation | `qualify-enrollment.sh --socket`: the real connector and stock SDK lost an open stream after 10.72 s without Auth (30 s bound). Fresh bundle and validation calls failed during partition. A fresh definition/snapshot was required to deliver the replacement ID. No claim about already-established external sessions. |
| Rotation and recovery, component level | `cargo test --locked -p pw-ca --lib workload` (9 passed) and `cargo test --locked -p pathward-server recovery::tests` (2 passed). Includes independent rotation/reload, refusal of tampered state, and restored drained checkpoint without resuming. Not an observed two-Auth deployed drain/restore. |
| Deployed enrollment and Auth loss | Two cluster-chart Auth pods shared PostgreSQL. At binding revision `1`, `payments-api` enrolled on A. After A was removed, B returned the identical certificate, instance and generation for the same request. Exactly one `workload.bot.claim` event was visible directly in PostgreSQL (correlation `wi-enroll:207353291ddf5d5afceea2aac7cc28e56416ac37f7bbcb51671732e4b7d19c2b`). This is enrollment replay after commit, **not** a workload signing crash test. |
| Distinct ServiceAccount — blocked | The actual `ledger` projection was denied (HTTP 403) on **both** replicas against both the `payments-api` binding and the nonexistent `ledger` binding. No second workload SVID, grant revision, or deployed direct application exchange is claimed. |
| Audit outage — recovery blocked | Refusing PostgreSQL audit publication during a separate authorized enrollment returned a server error, no certificate and no additional accepted claim. After publication was restored, replaying the exact failed request returned **HTTP 404**, not a credential. Recovery from this point is not qualified. |
| Separate scoped-bot TCP lane — passed | `tcp-bot` with only the `wp7-access` impersonation role connected to `wp7-app`. The same consumer, connector and relay forwarded distinct challenges before and after removing the relay-owning Auth pod A. The receiver observed each challenge exactly once, and the caller verified both echoes. B accepted the reconnect; elapsed time from requesting removal to verifying the second call: **2.608 s**. This proves a new call, not replay of an interrupted stream. |

Candidate identity (SHA-256; local build, not a published release). Chart hashes are for sorted source tar archives with mtime, uid and gid zero, not Helm `.tgz` digests:

| Input | SHA-256 |
| --- | --- |
| `Cargo.lock` | `47b2b9acd8352a735ab99ee59af938f945baffb74281dbe5d9d05aa43111c89e` |
| SPIFFE fixture `go.sum` | `ddc52fb9fee051512b3d6e5a79b3a83f230e6c4ebee43427d5276565cfb85c7c` |
| `pathwarden-cluster` | `621607a8968c7e32a0c8f5893304cf209cf0fc5c5c5b6f636e0cca4c905d97ff` |
| `pathwarden-connector` | `1a5e3560f0b5866ec6f9ec259b403c0ef5f35edb4923744cd81c55d785ac6835` |
| `pathwarden-kube-agent` | `0e4bdd430c876729b71bb8a83b9e41da4210332f7fd19ff26296b67842b1e632` |
| Stripped Linux/amd64 `pathward-server` | `9ae45210b8cc36b9c376823d2481f4b8815a7b3d14df0f8c6826365ee906fe79` |
| Stripped `connector` | `04f6b493a49a91220c4caa36de8dcccc3c5f1d7f4cb81ff61230f6264a341462` |
| Stripped `relay` | `f8b78962b24f37d39a15537c2ed4cad8935572a81ee6f2d7f26547a60b517f00` |
| Deployed Auth container image ID on both replicas | `d0e935ab5d6eacf2e2ef853d16d868ced5348915db25cab65a7e50be11f09859` |
| Deployed connector container image ID | `cdfcc4b0bd861794de95ed67664fd8671aeb95875bf74dd9cf9ac64ac3a2f39f` |
| Deployed relay container image ID | `da352a7a36d5fc6c9f53f2eb00143a69cf0dd505c7d7a4af46248af45a1e1376` |

Rust 1.98.0; Go 1.27.4/linux-amd64; `go-spiffe/v2` v2.10.0; OpenSSL 4.1.1; ML-DSA-87 X.509, P-256/ES256 JWT; Go `crypto/tls` TLS 1.3 (`0x1301`). Kubernetes v1.36.4+k3s1. No private key, raw assertion, token or certificate is part of this evidence.

Both application images used Python 3.13 on Alpine for the separate TCP lane (`python@sha256:758d04216452bb905dc25d2c34792b88c111eb4306b754a4cabb655293fca8a5`). The deployed binding lane used real pod projections; enrollment on the fixture host used the OpenSSL CLI for the CSR and Python/OpenSSL 3.5.10 for the native TLS client. Neither application pod was issued a production workload credential by this probe.

### Reproducing the deployed lanes on the repaired candidate

Use an explicitly selected **disposable** cluster with default storage, DNS, Helm 3 and candidate images preloaded or pullable. Each lane owns a namespace and a private PostgreSQL database. The binding fixture temporarily interrupts audit publication. The destructive lanes replace Auth pods; the restore lane creates a separate database. Namespaces are removed on exit. For `PROBE`, build the stock SDK application for the cluster's Linux architecture (`cd test/native-workload-issuer && CGO_ENABLED=0 go test -mod=readonly -c -o probe`) and place `probe` on `PATH` in a non-root-compatible image with `env`. It contains no credentials. Build `SERVER`, `CONNECTOR` and `RELAY` from the same candidate.

```sh
# Inert release boundary: needs Docker, the Rust toolchain and the two local fixture images.
POSTGRES_IMAGE="$POSTGRES" bash test/native-workload-issuer/qualify-enrollment.sh --policy-boundary
# Sequential deployed check: KUBECONFIG must explicitly point at the disposable cluster.
python3 test/native-workload-issuer/qualify-bindings.py --lane policy --server "$SERVER" --connector "$CONNECTOR" --probe "$PROBE" --python "$PYTHON" --postgres "$POSTGRES"

for lane in bindings foreign peer lock role crash rotate stream expiry replace restore; do
  python3 test/native-workload-issuer/qualify-bindings.py --lane "$lane" --server "$SERVER" --connector "$CONNECTOR" --probe "$PROBE" --python "$PYTHON" --postgres "$POSTGRES" || exit 1
done
python3 test/native-workload-issuer/qualify-tcp.py --server "$SERVER" --connector "$CONNECTOR" --relay "$RELAY" --python "$PYTHON" --postgres "$POSTGRES"
```

Allow the rotation lane to run through the real X.509 and JWT overlap deadlines. A successful control response alone does not qualify application traffic during rotation. Component proofs do not substitute for any failing deployed release criterion.

## WI12: Fresh-install default

Two Auth replicas on PostgreSQL ran `localhost/wi12-pathward-server:1.fresh-f1a0ef7fcf74`.
Both reported image ID `sha256:a039cd276f4b8369682165df5f66447a69680338a377be8e9a5037bd35b52d3d`.
The workloads used connector `localhost/wi11-connector:1.fecc9aew` and probe `localhost/wi11-probe:1.recovery-865a7a6a915b`.

| Gate | Observed result |
| --- | --- |
| `qualify-bindings.py --lane fresh-default` | Installed with `workloadIssuer.trustDomain=wi11.test` and no enable flag or enrollment profile. Both replicas denied both ServiceAccounts before provisioning. After provisioning, both published the same X.509 and JWT keys, the two authorized apps exchanged credentials and completed direct traffic, and an unbound ServiceAccount still received HTTP 403 on both replicas. Definition revisions: payments-api `1198`, ledger `1200`. |
| `qualify-bindings.py --lane restore` | Both replicas rejected a bad checkpoint. A valid restore retained the public bundle and drain; fresh direct traffic succeeded after authenticated resume. Definition revisions: payments-api `1565`, ledger `1567`. |
| Standalone SQLite | Missing or invalid domain failed closed. Explicit opt-out survived restart; explicit activation initialized signers. Restart and suspension preserved keys. Deleting signer or bootstrap state did not regenerate keys. |

These checks qualify the changed default on this local candidate. They do not rerun the full WI11 matrix or qualify a published release image.
