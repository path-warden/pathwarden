# P20 — AWS IAM Identity Center assignment permission/protocol review

**Status:** [owner-approved local implementation and isolated tests](design.md). This permission review authorizes no AWS account, credential, tenant call, or remote write. Sandbox qualification remains a separate REQ-009 release gate.

## Scope and local authority

REQ-009 requires the AWS Identity Center assignment lifecycle to be separately released with its own authority, isolation, offboarding, and real-system acceptance. The P20 plan calls for an independently scoped reader/writer for instance, account, permission set, and principal; durable request/review/expiry; direct-edge consent; asynchronous operation IDs; independent readback; recovery; and a revoke-only drain. Eligibility or approval alone must not write. Existing or unrelated assignments must be retained, and ambiguous pre-existing ownership must be refused ([requirements](requirements.md), REQ-009; [tasks](tasks.md), P20).

The approved design reconciles assignments through durable intent, asynchronous completion, and independent readback. The owner file grants authority for individual tuples; inbound login, Okta ownership and AWS discovery grant none.

## AWS API facts and exact assignment edge

AWS IAM Identity Center’s SSO Admin API models an assignment as the tuple:

`(InstanceArn, TargetType=AWS_ACCOUNT, TargetId=12-digit account, PermissionSetArn, PrincipalType=USER|GROUP, PrincipalId=Identity Center GUID)`.

`CreateAccountAssignment` grants that exact principal access to that account through that permission set; `DeleteAccountAssignment` removes the same exact edge. Both operations require all tuple fields and return an operation-status object. AWS documents `PrincipalId` as an IAM Identity Center user or group ID, not a username, display name, email, or arbitrary external subject. The API does not accept a Pathwarden request ID or idempotency token. Sources: [CreateAccountAssignment](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_CreateAccountAssignment.html), [DeleteAccountAssignment](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_DeleteAccountAssignment.html).

For independent readback, `ListAccountAssignments` answers only the supplied account and permission-set pair and returns principal ID/type records. It is paginated (`MaxResults` 1–100 and `NextToken`); the complete result requires following every token. `ListAccountAssignmentsForPrincipal` answers a different, instance-scoped query and is not a substitute for checking the configured account/permission-set edge. Sources: [ListAccountAssignments](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_ListAccountAssignments.html), [Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam-identity-center.html).

The prerequisite discovery/read calls are separate from assignment writes:

- `sso:ListInstances` identifies instances visible to the caller. AWS can return instances across Regions when `RegionScope=ALL_REGIONS`; enrollment must pin one exact `InstanceArn`, owner account, identity store, and primary Region rather than selecting the first result. ([ListInstances](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_ListInstances.html))
- `sso:DescribeInstance` verifies the enrolled instance and identity-store association. `sso:ListPermissionSets` is paginated and returns permission-set ARNs; `sso:DescribePermissionSet` verifies each explicitly enrolled permission set. Do not treat a permission-set name as its identity. ([ListPermissionSets](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_ListPermissionSets.html))
- Principal lookup must be in the enrolled Identity Store. `identitystore:DescribeUser`/`DescribeGroup` (or an explicitly approved stable-ID lookup) verifies the exact user/group and store. `ListUsers` and `ListGroups` are paginated inventory operations; their docs deprecate display-name/username filtering in favor of ID lookup APIs. Equal names, emails, or external IDs cannot silently adopt a principal. ([ListUsers](https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_ListUsers.html), [ListGroups](https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_ListGroups.html))

### IAM policy/resource scope

The AWS Service Authorization Reference lists the exact assignment permissions as follows:

| Purpose | IAM actions | AWS resource dimensions documented by AWS | Narrow local use |
|---|---|---|---|
| Read enrollment and assignment state | `sso:ListInstances`, `sso:DescribeInstance`, `sso:ListPermissionSets`, `sso:DescribePermissionSet`, `sso:ListAccountAssignments` (optionally `sso:ListAccountAssignmentsForPrincipal`) | `ListInstances` has no resource type; `DescribeInstance` requires `Instance*`; `ListPermissionSets` requires `Instance*`; `DescribePermissionSet` requires `Instance*` and `PermissionSet*`; assignment list requires `Account*`, `Instance*`, and `PermissionSet*`. Instance/permission-set conditions include resource tags and `sso:PrimaryRegion`. | Allow only the enrolled instance/account/permission-set set. Follow all pages. Treat AWS policy scope as a ceiling, never as proof that a configured tuple was read. |
| Create a direct edge | `sso:CreateAccountAssignment` | Required `Account*`, `Instance*`, and `PermissionSet*`; AWS does not expose a resource condition for the `PrincipalId` field. | The writer credential must be separately enrolled and constrained to the smallest account, instance, and permission-set resources that AWS policy supports. Pathwarden must enforce the principal and exact-edge allow-list before calling AWS. |
| Delete a direct edge | `sso:DeleteAccountAssignment` | Required `Account*`, `Instance*`, and `PermissionSet*`; no documented principal resource condition. | Same narrow resource policy, plus an ownership ledger proving the edge is Pathwarden-owned. A revoke-only drain may delete only those recorded owned edges. |
| Complete asynchronous writes | `sso:DescribeAccountAssignmentCreationStatus`, `sso:DescribeAccountAssignmentDeletionStatus` | `Instance*` only, with `sso:PrimaryRegion`/resource-tag conditions in the service reference. | Persist the operation ID and tuple; status permission does not authorize the caller to infer success for another tuple. |

The Service Authorization Reference marks create/delete as Write, list as List, and operation-status calls as Read. It also shows that create/delete cannot be reduced to a principal resource ARN: the principal is a request field, while the resource dimensions are account, instance, and permission set. Therefore an IAM policy alone cannot enforce “only this user/group” or “only Pathwarden-owned edge.” The local enrollment, exact tuple check, ownership ledger, consent record, and independent readback are mandatory compensating controls. Do not request permission-set policy-management actions (`sso:AttachManagedPolicyToPermissionSet`, `sso:PutPermissionsPolicy`, inline-policy, permissions-boundary, or provisioning actions); P20 assigns existing permission sets and does not manage their contents. Source: [IAM Identity Center Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam-identity-center.html).

Identity Store actions are for resolving/validating the enrolled principal, not for creating identities or changing directory membership. P20 must not request `identitystore:CreateUser`, `CreateGroup`, membership mutation, or broad directory administration. Exact action names and resource support must be checked against the AWS Identity Store authorization table for the selected SDK/profile before enrollment; an unavailable narrow action is a qualification failure, not permission to broaden the writer.

## Lifecycle, asynchronous completion, and lost responses

AWS explicitly says to call `DescribeAccountAssignmentCreationStatus` after a successful create response and the corresponding deletion-status API after a successful delete response. The operation status includes `RequestId`, tuple fields, `Status`, creation time, and optional `FailureReason`. Status is asynchronous; an HTTP 200 from create/delete is not proof that the account assignment is effective/removed. Poll to a terminal `SUCCEEDED` or `FAILED`, record the provider status and failure reason in redacted audit, and then perform independent `ListAccountAssignments` readback. Sources: [CreateAccountAssignment](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_CreateAccountAssignment.html), [DeleteAccountAssignment](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_DeleteAccountAssignment.html), [DescribeAccountAssignmentCreationStatus](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_DescribeAccountAssignmentCreationStatus.html), [DescribeAccountAssignmentDeletionStatus](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_DescribeAccountAssignmentDeletionStatus.html), [AccountAssignmentOperationStatus](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_AccountAssignmentOperationStatus.html).

A timeout, connection reset, process crash, or lost response after submitting create/delete is **ambiguous**, not failure and not success. Because these APIs do not provide a caller idempotency token, blindly retrying create can race with the first operation; AWS documents `ConflictException` for a prior successful write that has not propagated and recommends backoff. Persist intent before the request, retain the exact tuple and any returned operation ID, recover by querying the operation status when possible, and reconcile the tuple by complete paginated list readback. If status cannot be recovered or readback is incomplete, mark the operation unknown, do not grant locally, and retry only under a bounded, tuple-keyed recovery policy. A stale/empty/error list cannot authorize or certify removal.

For delete, loss of the response must not cause the worker to abandon revocation. Put the edge into a durable **revoke-only** queue, retry with bounded backoff and conflict handling, poll deletion status, and require independent readback to prove absence. While deletion is unknown or pending, local authorization for that edge fails closed. A provider `ResourceNotFoundException` is not automatically proof that the edge is absent: distinguish missing instance/account/permission set/principal from an already-absent assignment, then read back where possible and retain evidence.

## Readback, ambiguity, and ownership

Readback is authoritative only when it is complete for the exact `(InstanceArn, AccountId, PermissionSetArn)` scope: every page was fetched, no token/permission/throttle/transport error occurred, the response is tied to the enrolled primary Region, and the observation is recorded with timestamp and revision/operation context. A partial page sequence, rate limit, denied call, expired credentials, or ambiguous not-found is an observation failure, not an empty assignment set.

The API reports principal IDs/types but does not report who created an assignment, why it exists, or whether another system owns it. Before enabling writes, inventory the configured scope and refuse to adopt any preexisting matching edge unless an explicit, reviewed ownership/adoption decision records the exact tuple and source. If the same principal has an edge through a different permission set, account, group, or other integration, do not delete it. If a configured human identity can map to multiple Identity Store principals, or a principal ID cannot be proven to belong to the enrolled store, refuse the write/revoke and surface ambiguity. Group assignment is an edge to the group; it must not be expanded into individual user writes without a separately approved policy.

Permission-set contents are also out of P20’s authority. A successful assignment only establishes the Identity Center edge; it does not prove what AWS policies the permission set currently grants. The acceptance record must name the pre-existing permission set ARN and separately record that P20 did not alter its policy contents.

## Consent, expiry, and revoke-only drain policy

A candidate request may be eligible and approved locally without making an AWS call. A write requires fresh, direct consent for the exact edge tuple, operation (grant), requester/subject, expiry, and enrolled AWS instance. Consent is not transferable across accounts, permission sets, principals, or integrations; approval of a local role or login does not imply AWS assignment consent. Persist request, review decision, consent, expiry, tuple, credential/enrollment revision, and operation state without secrets.

The narrow implementation policy proposed for human decision is:

1. Reader-first enrollment of one pinned instance, identity store, account allow-list, permission-set allow-list, principal IDs, and primary Region. Reader-only mode must be usable without any write actions.
2. Separate writer credential and per-edge grant consent. Permit only `CreateAccountAssignment`, `DeleteAccountAssignment`, the two status calls, and the minimum scoped read calls; no instance/permission-set creation or policy management.
3. Durable intent before every AWS call; operation IDs and tuple must survive restart. Never report a grant until terminal create success **and** complete independent readback show the exact edge. Never report revoke until terminal delete success **and** complete readback show absence.
4. At consent expiry, local authority stops immediately. Do not create new edges or renew grants. Continue a durable revoke-only drain for Pathwarden-owned edges until AWS terminal deletion plus readback; preserve unrelated/preexisting edges. If the drain cannot prove absence, keep the integration unhealthy and deny locally rather than claiming cleanup.
5. On writer disable, credential loss, tenant un-enrollment, or ambiguous ownership, stop grant/update work, retain audit and intent, and run only the owned-edge revoke drain. No blanket account, permission-set, group, or principal cleanup.
6. A failed, unknown, partial, or stale observation never becomes an allow or an empty desired set. Recovery must be explicit, bounded, and auditable.

This policy is intentionally narrower than a blanket AWS admin connector. Human approval is still required for whether Pathwarden may own the listed edges, what expiry/drain deadline applies, and whether any group assignment is permitted.

## Fixture versus sandbox acceptance

Fixtures can prove local invariants but cannot qualify AWS protocol or permission behavior. A deterministic fixture should cover: exact tuple validation; no write for eligibility/approval alone; consent and expiry state machine; durable intent and restart at every boundary; lost create/delete response; duplicate/conflict handling; paginated readback with a missing/failed page; ambiguous principal and preexisting edge; unrelated-edge preservation; writer disable; and revoke-only drain. Fixture responses must model `IN_PROGRESS`, `SUCCEEDED`, `FAILED`, failure reasons, throttling, access denial, resource-not-found ambiguity, delayed propagation, and repeated/reordered readback. Fixture evidence must be labeled offline and must not be described as AWS acceptance.

Real acceptance requires an authorized, isolated AWS sandbox account and a dedicated IAM Identity Center instance/identity store, synthetic user and group principals, one or more pre-created permission sets, and a separate test operator. Record account/instance/Region, API/SDK versions, exact IAM policy, every tuple, timestamps, operation IDs, status/failure, complete readback, residual access, and teardown; never record credentials, tokens, or unnecessary directory attributes. Exercise:

- eligible request and local approval with zero AWS writes;
- direct user and (if approved) group assignment, delayed `IN_PROGRESS` completion, terminal success, and independent list readback;
- expiry/offboard with an unrelated preexisting assignment retained;
- crash/restart after intent, after the AWS request, after operation-ID persistence, and before/after readback;
- lost create and delete responses, throttling, `403`/missing action, conflict, and ambiguous not-found;
- incomplete pagination and stale/replica observations, proving no false empty set;
- preexisting matching edge and colliding principal, proving refusal rather than takeover;
- writer disable/credential revocation followed by revoke-only drain and proof of absence.

Sandbox acceptance is still not production-wide qualification: it proves only the enrolled AWS profile and exact policy in that isolated account. No sandbox or fixture result authorizes production credentials, broad account scope, or a parity announcement. Without authorized sandbox access, record an explicit unqualified row rather than a pass.

## Open human decisions / release gates

1. Which AWS partition, primary Region, IAM Identity Center instance, identity store, accounts, permission sets, and stable principal IDs are supported? Is group assignment allowed at all?
2. What exact IAM policy and resource/tag conditions will the sandbox use, given that the AWS API cannot resource-scope `PrincipalId`? What local ownership/adoption rule is acceptable for existing edges?
3. What are the consent, maximum grant lifetime, operation polling deadline, stale-read ceiling, and revoke-only drain deadline? What happens when AWS remains unknown beyond each bound?
4. Which principal lookup actions/profile are approved, and what evidence disambiguates a human from multiple Identity Store records without email-only adoption?
5. What sandbox account and teardown owner will provide real delayed-completion, restart, lost-response, denial, and residual-access evidence?

The isolated profile does not establish AWS interoperability. Record account-specific decisions and independent sandbox evidence before any external qualification or rollout.
