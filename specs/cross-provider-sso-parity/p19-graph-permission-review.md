# P19 — Microsoft Graph workforce permission review

**Status: research input only.** This review records Microsoft Graph v1.0 protocol and permission facts for the separately released Entra workforce reader described by [REQ-009](requirements.md) and P19 in [tasks.md](tasks.md). It is not an implementation, tenant qualification, or readiness claim. No tenant, credential, or remote operation was used.

## Scope and repo authority

The approved design requires Entra workforce pull to have its own Graph scopes and checkpoints, and says ordinary login must not depend on a management reader ([design.md](design.md), “Separately enrolled workforce…” and “Constraints”). P19 explicitly requires assigned/unassigned users, nested-group removal, partial scan, token expiration, full resync and restart; login overage resolution does not grant workforce-sync authority ([tasks.md](tasks.md)). Those are observed repository constraints, not Microsoft protocol guarantees.

## What the v1.0 endpoints actually represent

### Application assignments (direct edges)

- `GET https://graph.microsoft.com/v1.0/servicePrincipals/{id}/appRoleAssignedTo` lists clients—users, groups, or client service principals—with an app-role assignment for the **resource service principal**. Microsoft documents this as the way to list users/groups assigned app roles to an application. It is a collection of assignment records, not a transitive expansion of group membership. [Microsoft Learn: List appRoleAssignments granted for a service principal](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignedto?view=graph-rest-1.0)
- `GET https://graph.microsoft.com/v1.0/servicePrincipals/{id}/appRoleAssignments` instead lists app roles granted **to that service principal** (application permissions it holds). It answers a different question and must not be substituted for the resource application's assigned-user/group edges. [Microsoft Learn: List appRoleAssignments granted to a service principal](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments?view=graph-rest-1.0)
- Both pages warn that recently granted or removed assignments may be delayed by replication. A sync acceptance record must therefore distinguish an observed Graph result from an immediately current Entra state; this is not permission to grant from a partial result.

### Assigned groups versus transitive membership

An app-role assignment whose `principalType` is `Group` identifies a group directly assigned to the application. [Microsoft explicitly says that enterprise application assignments do not cascade to nested groups](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-user-or-group-access-portal). A user who is only a nested member is **not app-assigned** by that edge.

- `GET /groups/{id}/members` is the direct-membership counterpart to `/transitiveMembers`; it does not flatten nested groups. Microsoft lists `GroupMember.ReadBasic.All` as its least-privileged application permission. [Microsoft Learn: List group members](https://learn.microsoft.com/en-us/graph/api/group-list-members?view=graph-rest-1.0)
- `GET /users/{id}/transitiveMemberOf` returns groups, directory roles, and administrative units for the user through direct **or transitive** membership; cast/filter to groups when needed. For another user, the documented least-privileged application permission is `User.Read.All`; the page says application permission is not supported for `/me/transitiveMemberOf`. [Microsoft Learn: List a user's memberships (direct and transitive)](https://learn.microsoft.com/en-us/graph/api/user-list-transitivememberof?view=graph-rest-1.0)
- `GET /groups/{id}/transitiveMembers` returns a flat list of all nested members. Its least-privileged application permission is `GroupMember.ReadBasic.All`; inaccessible object types can be returned with only type and id, and hidden-membership groups require `Member.Read.Hidden`. [Microsoft Learn: List group transitive members](https://learn.microsoft.com/en-us/graph/api/group-list-transitivemembers?view=graph-rest-1.0)

Use a direct user assignment or direct membership of an assigned group for application eligibility. Nested membership may affect a pre-created Pathwarden list **only after** independently establishing app eligibility. Microsoft documents group delta, not an app-role-assignment delta feed; regularly enumerate assignments to the enrolled service principal even when group delta is empty. A login-time overage lookup is evidence of neither assignment nor a complete inventory.

## Minimum application permissions and tenant-wide grant boundary

The Microsoft permission tables state the least-privileged **application** permissions for the relevant calls:

| Need | v1.0 call | Least-privileged application permission | Tenant-wide/admin grant implication |
|---|---|---|---|
| Enumerate principals assigned to an application | `/servicePrincipals/{resourceSpId}/appRoleAssignedTo` | `Application.Read.All` | This is an application permission; it is consented for the app in the tenant, not per end user. The endpoint page does not describe a resource-instance restriction. Treat it as tenant-wide directory/application-read authority unless an independently documented restriction is present. |
| Read a user's direct/transitive memberships using app-only auth | `/users/{id}/transitiveMemberOf` | `User.Read.All` | The page lists this as the least-privileged application permission for another user. It is an app-only directory read grant in the tenant; `/me` cannot be used with application permissions. |
| Enumerate a group's nested members | `/groups/{id}/transitiveMembers` | `GroupMember.ReadBasic.All` | This is an application permission granted in the tenant. It may return limited objects when the app lacks permission for a resource type; that is incomplete evidence, not an authorization allow. Hidden membership additionally requires `Member.Read.Hidden`. |
| Track group objects and direct membership changes | `/groups/delta?$select=id,members` | The [v1.0 permission table](https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/v1.0/includes/permissions/group-delta-permissions.md) also accepts **`GroupMember.Read.All`**. | Use that read-only alternative. Do **not** request the nominally least-privileged `Group-NestingSupport.ReadWrite.All`, any other write role, or `Directory.Read.All`. A pinned service principal and group IDs restrict Pathwarden's queries, not the reach of a stolen app credential. |

“Tenant-wide” here means the normal app-only consent scope shown by Microsoft’s application-permission table; Microsoft’s [client-credentials guidance](https://learn.microsoft.com/en-us/graph/auth-v2-service) says app-only permissions are configured on the app registration and require administrator consent. This is not a claim that every tenant administrator must personally perform consent in every deployment. Individual calls can still fail due to policy, unsupported object types, hidden membership, cloud differences, or missing role/consent. The endpoint docs do not promise a narrower per-application assignment scope for these app-only permissions.

## Delta query: useful for direct membership changes, not a transitive-membership feed

`GET /groups/delta` supports `$select=members`; responses carry `members@delta` IDs and opaque `@odata.nextLink`/`@odata.deltaLink` URLs. Microsoft requires following every next link until a delta link, then saving and replaying the entire returned URL unchanged. [Microsoft Learn: group: delta](https://learn.microsoft.com/en-us/graph/api/group-delta?view=graph-rest-1.0)

The documented model tracks the selected group relationship; it does **not** turn nested groups into a flattened transitive-membership delta stream. Current nested membership still requires a transitive-membership read and complete paging. The group-delta page also limits object-ID filters to 50 groups and says only related-object IDs are returned. General delta guidance says:

- pages can be empty and still have a next link;
- response order is not guaranteed and entities may repeat;
- replication/processing delay can defer a change;
- changes in properties outside the main data store are not tracked;
- a `410 Gone` can require a full synchronization; and
- directory-object delta tokens are valid for seven days, after which a 40x error such as `syncStateNotFound` can require restart.

Sources: [group: delta](https://learn.microsoft.com/en-us/graph/api/group-delta?view=graph-rest-1.0) and [delta query overview — limitations and state tokens](https://learn.microsoft.com/en-us/graph/delta-query-overview).

Therefore, a durable checkpoint is a synchronization cursor, not proof that the local graph is complete. The protocol facts require a restart/full-scan path; they do not authorize retaining stale membership while a cursor is lost or expired.

## Failure and denial acceptance cases

The following are required review/qualification cases derived from the repo P19 acceptance row and the Graph behavior above; they are not claims that the current code passes them:

1. **Lost cursor / expired token:** persist next-link and delta-link URLs durably; if a URL is unavailable, expires, or Graph returns `410 Gone`/`syncStateNotFound`, quarantine the affected snapshot and restart with a full synchronization. Do not convert an incomplete page sequence into an authoritative empty result.
2. **Restart:** crash after receiving a page, before checkpoint commit, and after delta-link commit. Replaying a page must be idempotent; Graph explicitly permits replays and repeated entities. A restart must not drop removals or duplicate grants.
3. **Partial scan:** stop at every page boundary and at token expiry. Until a complete, current observation is committed, required membership/assignment must fail closed or remain explicitly stale; no prefix may grant access.
4. **Permission denial/limited information:** exercise missing consent, a `403`/insufficient-privilege response, hidden-membership denial, and inaccessible object types. A denial is a categorized synchronization failure, not an empty directory. Microsoft Graph’s [error guidance](https://learn.microsoft.com/en-us/graph/errors) defines standard HTTP error responses; endpoint-specific permission tables determine the required grant.
5. **Assignment propagation delay:** add/remove an app-role assignment and verify that the reader records observation delay rather than treating a transient old result as proof of current access.
6. **Nested removal:** remove a user from a nested group and verify both the direct edge change and the resulting transitive effective-membership removal after a complete refresh. A direct-group delta alone is insufficient evidence of the flattened result.

## Separate from login group overage

Microsoft’s overage guidance describes a token-issuance limit: JWT group claims are limited to 200 groups, after which the token carries an overage claim/URL for the signed-in user. The article’s sample uses delegated `/me` or a confidential app with Graph application permissions to look up that user’s groups. [Microsoft Learn: Get signed-in user group list from a group overage claim](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/app-integration/get-signed-in-users-groups-in-access-token)

That mechanism is login-time claim completion for one signed-in subject. It is not an app-assignment inventory, not a workforce full/incremental synchronization cursor, and not evidence of permission to read all users/groups in a tenant. P19 must enroll and qualify a separate Graph reader, with separately recorded scope, tenant, checkpoint, denial, restart, and offboarding behavior. No endpoint fact here supports a readiness or parity claim.

## Review conclusion

Microsoft Graph v1.0 provides the needed primitives, but they have different resource meanings and permission boundaries. The minimum documented app-only grants are still tenant-consented directory/application permissions; transitive membership, direct application assignment, and delta tracking cannot be conflated. P19 remains an independently gated research and acceptance item under REQ-009, with no implementation or readiness conclusion in this document.
