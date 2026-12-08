//! Ordinary SSO identities are not local or provisioned accounts. A provider label may change;
//! an accepted reservation prevents another subject, connector, or local login taking that label.
use super::{key, WebUserStore};
use pw_audit::{AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_locks::revocation::account_key;
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};

pub(super) use pw_locks::revocation::{federated_alias_key as alias_key, FEDERATED_ALIAS_PREFIX};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedAlias {
    pub alias: String,
    pub principal: String,
    pub connector: String,
    pub issuer: String,
    pub alias_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedRebind {
    pub alias: String,
    pub expected_principal: String,
    pub expected_revision: String,
    pub proof_alias: String,
    pub expected_new_principal: String,
}


#[derive(Serialize, Deserialize)]
struct AcceptedAlias {
    binding: FederatedAlias,
    release: ReleaseRef,
}

/// Canonical identity used by both ordinary login and fresh OIDC action authentication.
pub fn federated_principal(connector: &str, issuer: &str, subject: Option<&str>, alias: &str) -> Result<String> {
    if alias.is_empty()
        || alias.len() > 255
        || alias == "."
        || alias == ".."
        || alias.trim() != alias
        || alias.contains(['/', ':'])
        || alias.chars().any(char::is_control)
    {
        return Err(Error::access_denied("invalid external login name"));
    }
    let mut digest = Context::new(&SHA256);
    digest.update(b"pathwarden:federated-principal:v1\0");
    for part in [
        connector,
        issuer,
        if subject.is_some() {
            "subject"
        } else {
            "alias"
        },
        subject.unwrap_or(alias),
    ] {
        if part.is_empty() || part.len() > 2048 || part.chars().any(char::is_control) {
            return Err(Error::access_denied("invalid external subject"));
        }
        digest.update(&(part.len() as u32).to_be_bytes());
        digest.update(part.as_bytes());
    }
    Ok(format!("sso:{}", hex::encode(digest.finish().as_ref())))
}

impl WebUserStore {
    async fn accepted_alias(&self, item: &Item) -> Result<FederatedAlias> {
        let row: AcceptedAlias = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("unaccepted federated alias"))?;
        if item.key != alias_key(&row.binding.alias) || row.release.phase != "commit" {
            return Err(Error::access_denied("invalid federated alias authority"));
        }
        self.verify_release(&row.release, &item.revision).await?;
        let mut binding = row.binding;
        binding.revision = Some(item.revision.clone());
        Ok(binding)
    }

    /// Reserve an exact (case-sensitive) provider label only after protocol verification and role
    /// admission. Source checks fence the first write; returned checks fence credential publication.
    /// Old labels remain reserved on rename. No implicit transfer, even for equal verified emails.
    pub async fn bind_federated(
        &self,
        connector: &str,
        issuer: &str,
        subject: Option<&str>,
        alias: &str,
        source_checks: &[Condition],
    ) -> Result<(String, Vec<Condition>)> {
        let principal = federated_principal(connector, issuer, subject, alias)?;
        let reservation = alias_key(alias);
        let mut checks = vec![
            Condition::Absent { key: key(alias) },
            Condition::Absent {
                key: account_key(alias),
            },
        ];
        let revision = match self.backend.get(&reservation).await {
            Ok(item) => {
                let prior = self.accepted_alias(&item).await?;
                if prior.principal != principal
                    || prior.connector != connector
                    || prior.issuer != issuer
                {
                    return Err(Error::access_denied(
                        "federated alias requires operator review",
                    ));
                }
                item.revision
            }
            Err(Error::NotFound(_)) => {
                let mut fence = source_checks.to_vec();
                fence.extend_from_slice(&checks);
                fence.push(Condition::Absent {
                    key: reservation.clone(),
                });
                let event = AuditEvent::new("sso.alias.bound")
                    .with("subject", &principal)
                    .with("connector", connector);
                let op = event.operation_id.clone();
                let event = event.for_operation(&op, "commit");
                let row = AcceptedAlias {
                    binding: FederatedAlias {
                        alias: alias.to_owned(),
                        principal: principal.clone(),
                        issuer: issuer.to_owned(),
                        connector: connector.to_owned(),
                        alias_only: subject.is_none(),
                        revision: None,
                    },
                    release: event.release_ref(),
                };
                let value = serde_json::to_vec(&row)
                    .map_err(|_| Error::internal("encode federated alias"))?;
                self.audit
                    .commit(
                        AuditIntent::new(event, fence.clone(), None),
                        Batch {
                            operation_id: op,
                            checks: fence,
                            writes: vec![Mutation::Put(Item::new(reservation.clone(), value))],
                        },
                    )
                    .await?
                    .committed_revision
            }
            Err(error) => return Err(error),
        };
        checks.push(Condition::Revision {
            key: reservation,
            revision,
        });
        Ok((principal, checks))
    }

    /// Read one receipt-backed reservation for an explicit operator ownership decision.
    pub async fn federated_alias(&self, alias: &str) -> Result<FederatedAlias> {
        let item = self.backend.get(&alias_key(alias)).await?;
        self.accepted_alias(&item).await
    }

    /// Accepted reservations only. Contains provider provenance and labels but never raw subjects,
    /// authentication tokens or assertions. Old and current labels group by the same principal.
    pub async fn federated_aliases(&self) -> Result<Vec<FederatedAlias>> {
        let mut out = Vec::new();
        for item in self
            .backend
            .get_range(FEDERATED_ALIAS_PREFIX, "/federated_aliases0", 0)
            .await?
        {
            out.push(self.accepted_alias(&item).await?);
        }
        Ok(out)
    }
    pub async fn rebind_federated(
        &self,
        actor: &str,
        operation_id: &str,
        request: &FederatedRebind,
        source_checks: &[Condition],
    ) -> Result<(String, Vec<Condition>)> {
        if actor.is_empty() || operation_id.is_empty() {
            return Err(Error::bad_parameter(
                "federated rebind requires actor and operation",
            ));
        }
        let proof_key = alias_key(&request.proof_alias);
        let proof = self.backend.get(&proof_key).await?;
        let proof_binding = self.accepted_alias(&proof).await?;
        if proof_binding.alias_only {
            return Err(Error::access_denied(
                "replacement subject requires an immutable reservation",
            ));
        }
        if proof_binding.principal != request.expected_new_principal {
            return Err(Error::access_denied(
                "replacement subject reservation does not match review",
            ));
        }
        let reservation = alias_key(&request.alias);
        let item = self.backend.get(&reservation).await?;
        let prior = self.accepted_alias(&item).await?;
        if item.revision != request.expected_revision
            || prior.principal != request.expected_principal
        {
            return Err(Error::access_denied("federated alias review is stale"));
        }
        if prior.principal == proof_binding.principal
            && prior.connector == proof_binding.connector
            && prior.issuer == proof_binding.issuer
        {
            return Err(Error::bad_parameter("federated alias is already bound"));
        }
        let mut checks = source_checks.to_vec();
        checks.extend([
            Condition::Revision {
                key: reservation.clone(),
                revision: item.revision,
            },
            Condition::Revision {
                key: proof_key,
                revision: proof_binding.revision.clone().ok_or_else(|| {
                    Error::access_denied("replacement subject reservation lacks revision")
                })?,
            },
            Condition::Absent {
                key: key(&request.alias),
            },
            Condition::Absent {
                key: account_key(&request.alias),
            },
        ]);
        let event = AuditEvent::new("sso.alias.rebound")
            .with("actor", actor)
            .with("alias", &request.alias)
            .with("from_issuer", &prior.issuer)
            .with("to_issuer", &proof_binding.issuer)
            .with("from_principal", &prior.principal)
            .with("to_principal", &proof_binding.principal)
            .with("from_connector", &prior.connector)
            .with("to_connector", &proof_binding.connector)
            .for_operation(operation_id, "commit");
        let row = AcceptedAlias {
            binding: FederatedAlias {
                alias: request.alias.clone(),
                principal: proof_binding.principal.clone(),
                connector: proof_binding.connector.clone(),
                issuer: proof_binding.issuer.clone(),
                alias_only: false,
                revision: None,
            },
            release: event.release_ref(),
        };
        let value =
            serde_json::to_vec(&row).map_err(|_| Error::internal("encode federated rebind"))?;
        let committed = self
            .audit
            .commit(
                AuditIntent::new(event, checks.clone(), None),
                Batch {
                    operation_id: operation_id.to_owned(),
                    checks: checks.clone(),
                    writes: vec![Mutation::Put(Item::new(reservation.clone(), value))],
                },
            )
            .await?
            .committed_revision;
        checks.retain(|check| {
            !matches!(check, Condition::Revision { key, .. } if key == &reservation)
        });
        checks.push(Condition::Revision {
            key: reservation,
            revision: committed,
        });
        Ok((proof_binding.principal, checks))
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn renamed_subject_keeps_principal_and_both_labels_remain_reserved() -> TestResult {
        let store = crate::tests::store().await?;
        let bind = |name| store.bind_federated("one", "https://issuer", Some("42"), name, &[]);
        let (first, _) = bind("old").await?;
        let (second, checks) = bind("new").await?;
        assert_eq!(first, second);
        store.backend.watermark(&checks).await?;
        assert_eq!(bind("new").await?.0, first);
        for (connector, issuer, subject) in [
            ("one", "https://issuer", "43"),
            ("two", "https://issuer", "42"),
            ("one", "https://other", "42"),
        ] {
            assert!(matches!(
                store
                    .bind_federated(connector, issuer, Some(subject), "old", &[])
                    .await,
                Err(Error::AccessDenied(_))
            ));
        }
        assert!(store
            .put(
                "old",
                vec!["admin".into()],
                "pw",
                "operator",
                "collision",
                vec![]
            )
            .await
            .is_err());
        let inventory = store.federated_aliases().await?;
        assert_eq!(
            inventory
                .iter()
                .map(|r| (&*r.alias, &r.principal))
                .collect::<Vec<_>>(),
            vec![("new", &first), ("old", &first)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn verified_label_does_not_adopt_existing_local_account() -> TestResult {
        let store = crate::tests::store().await?;
        store
            .put(
                "root",
                vec!["admin".into()],
                "pw",
                "operator",
                "create-root",
                vec![],
            )
            .await?;
        assert!(store
            .bind_federated("oidc", "https://issuer", Some("42"), "root", &[])
            .await
            .is_err());
        assert!(store.federated_aliases().await?.is_empty());
        assert_eq!(
            store.verify("root", "pw").await?,
            Some(vec!["admin".into()])
        );
        Ok(())
    }

    #[tokio::test]
    async fn unaccepted_replacement_cannot_authorize_a_transfer() -> TestResult {
        let store = crate::tests::store().await?;
        let (old, _) = store.bind_federated("oidc", "issuer", Some("one"), "first", &[]).await?;
        let (new, _) = store.bind_federated("oidc", "issuer", Some("two"), "second", &[]).await?;
        let target = store.backend.get(&alias_key("first")).await?;
        let proof = store.backend.get(&alias_key("second")).await?;
        // Byte-identical data written at another revision lacks an accepted audit release.
        store.backend.put(Item::new(proof.key, proof.value)).await?;
        let request = FederatedRebind {
            alias: "first".into(),
            expected_principal: old,
            expected_revision: target.revision.clone(),
            proof_alias: "second".into(),
            expected_new_principal: new,
        };
        assert!(store.rebind_federated("operator", "review", &request, &[]).await.is_err());
        assert_eq!(store.backend.get(&target.key).await?.revision, target.revision);
        Ok(())
    }

    #[tokio::test]
    async fn rebind_requires_review_and_changes_reserved_subject() -> TestResult {
        let store = crate::tests::store().await?;
        let (old_principal, old_checks) = store
            .bind_federated("oidc", "https://issuer", Some("old"), "alice", &[])
            .await?;
        store.backend.watermark(&old_checks).await?;
        let (new_principal, proof_checks) = store
            .bind_federated("oidc", "https://issuer", Some("new"), "new-alias", &[])
            .await?;
        store.backend.watermark(&proof_checks).await?;
        let revision = store.backend.get(&alias_key("alice")).await?.revision;
        let request = FederatedRebind {
            alias: "alice".into(),
            expected_principal: "wrong".into(),
            expected_revision: revision.clone(),
            proof_alias: "new-alias".into(),
            expected_new_principal: new_principal.clone(),
        };
        assert!(store.rebind_federated("operator", "op-1", &request, &[]).await.is_err());
        let request = FederatedRebind {
            expected_principal: old_principal,
            ..request
        };
        let (rebound, checks) = store
            .rebind_federated("operator", "op-1", &request, &[])
            .await?;
        assert_eq!(rebound, new_principal);
        store.backend.watermark(&checks).await?;
        let aliases = store.federated_aliases().await?;
        assert!(aliases
            .iter()
            .any(|a| a.alias == "alice" && a.principal == new_principal));
        Ok(())
    }
}
