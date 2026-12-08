# Security test coverage matrix

This matrix is executable policy, not a narrative coverage claim. Each row names one success path
and one denial/failure path. `scripts/check-test-coverage-matrix.sh` runs each test by its exact name
and requires exactly one selected passing test; an ignored, renamed, filtered-out, or failing test
therefore fails the gate.

| Criterion | Positive package | Positive test | Negative package | Negative test | Owner job | Prerequisites |
|---|---|---|---|---|---|---|
| REQ-SEC-AUTHENTICATION | pw-auth | tests::join_with_valid_token_returns_cert_and_roles | pw-auth | tests::join_with_bad_token_is_denied | workspace-tests | none |
| REQ-SEC-AUTHORIZATION | pw-rbac | tests::allow_rule_grants_access | pw-rbac | tests::deny_by_default_when_no_rule | workspace-tests | none |
| REQ-SEC-CREDENTIAL-ISSUANCE | pw-ca | tests::ssh_user_cert_issues_with_principal | pw-auth | tests::issue_tls_without_cert_is_unauthorized | workspace-tests | none |
| REQ-SEC-LOCKS | pw-locks | tests::unlocked_principal_passes | pw-locks | tests::locked_principal_is_denied | workspace-tests | none |
| REQ-SEC-AUDIT-DURABILITY | pw-audit | backend_log_tests::persists_durably_with_id_and_survives_a_fresh_handle | pw-audit | backend_log_tests::append_only_does_not_overwrite_same_millisecond_events | workspace-tests | none |
| REQ-SEC-BACKEND-ATOMICITY-WATCHERS | pw-backend | backendtest::tests::memory_watcher_delivers_ordered_events | pw-backend | backendtest::tests::memory_atomic_create_rejects_duplicate | workspace-tests | none |
| REQ-SEC-PROTOCOL-IDENTITY | pw-identity | tests::trusted_header_decodes_same_as_parse_cert_der | pw-identity | tests::the_authorization_bearer_header_is_not_an_identity_source | workspace-tests | none |

Infrastructure-specific PostgreSQL, DynamoDB, SSH/CLI, and Pathways contracts remain owned by their
named runners. Their executed/blocked state is tracked separately because a unit-test name listing
must never be treated as proof that live infrastructure ran.
