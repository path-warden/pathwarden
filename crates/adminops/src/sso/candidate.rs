use super::{connector_key, ConnectorStore, StoredConnector};
use crate::{okta, sso_secret_policy};
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{authority::AdmissionChecks, Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_sso::{
    registry::{
        BeginLogin, CallbackInput, CandidateVerifier, ConnectorAuthority, ProviderRegistry,
    },
    resource::{SsoConnectorResource, SsoConnectorSpec},
    transaction::{
        self, CandidateDiagnostic, LoginProtocol, LoginTransactionStore, NewLoginTransaction,
        TransactionPurpose,
    },
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};

pub(super) fn head_key(name: &str) -> String {
    format!("/sso/candidates/{}/head", hex::encode(name))
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Projection {
    pub name: String,
    pub revision: u64,
    pub candidate_revision: Option<u64>,
    pub active_revision: Option<u64>,
    pub enabled: bool,
}
#[derive(Serialize)]
pub struct Status {
    #[serde(flatten)]
    pub projection: Projection,
    pub pointer_revision: Option<String>,
    pub default: bool,
}
impl std::ops::Deref for Status {
    type Target = Projection;
    fn deref(&self) -> &Projection {
        &self.projection
    }
}
#[derive(Deserialize, Serialize)]
struct Envelope<T> {
    cluster: String,
    name: String,
    release: ReleaseRef,
    value: T,
}
#[derive(Deserialize, Serialize)]
struct Evidence {
    revision: u64,
    policy: [u8; 32],
    material: [u8; 32],
}
struct Snapshot {
    head: Projection,
    active: Option<ConnectorAuthority>,
    checks: AdmissionChecks,
    policy: [u8; 32],
    roles: BTreeSet<String>,
}
pub struct Controller<'a> {
    pub backend: &'a Arc<dyn Backend>,
    pub audit: &'a Arc<dyn Log>,
    pub providers: &'a ProviderRegistry,
    pub roles: &'a Arc<dyn pw_rbac::RoleStore>,
    pub cluster: &'a str,
    pub actor: &'a str,
    pub name: &'a str,
}
impl Controller<'_> {
    fn key(&self, kind: &str, revision: u64) -> String {
        format!(
            "/sso/candidates/{}/{kind}/{revision}",
            hex::encode(self.name)
        )
    }
    fn put<T: Serialize>(&self, key: String, value: &T, release: &ReleaseRef) -> Result<Mutation> {
        let data = serde_json::to_vec(&Envelope {
            cluster: self.cluster.into(),
            name: self.name.into(),
            release: release.clone(),
            value,
        })
        .map_err(|_| Error::internal("cannot encode candidate record"))?;
        Ok(Mutation::Put(Item::new(key, data)))
    }
    async fn read<T: serde::de::DeserializeOwned>(
        &self,
        key: String,
    ) -> Result<(Option<T>, Condition)> {
        let item = match self.backend.get(&key).await {
            Ok(v) => v,
            Err(Error::NotFound(_)) => return Ok((None, Condition::Absent { key })),
            Err(e) => return Err(e),
        };
        let env: Envelope<T> = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid candidate record"))?;
        if env.cluster != self.cluster
            || env.name != self.name
            || self
                .audit
                .check_release(&env.release)
                .await?
                .committed_revision
                != item.revision
        {
            return Err(Error::access_denied("candidate publication mismatch"));
        }
        Ok((
            Some(env.value),
            Condition::Revision {
                key,
                revision: item.revision,
            },
        ))
    }
    async fn snapshot(&self, mut checks: AdmissionChecks) -> Result<Snapshot> {
        if self.name.is_empty()
            || self.name.len() > 128
            || matches!(self.name, "." | "..")
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(Error::bad_parameter("invalid connector name"));
        }
        if self.providers.static_name_reserved(self.name)? {
            return Err(Error::access_denied(
                "configuration-owned connector: use a distinct name for a copy",
            ));
        }
        let names = self
            .roles
            .list()
            .await?
            .into_iter()
            .map(|r| r.role.name)
            .collect::<Vec<_>>();
        let catalog = self.roles.authority(&names).await?;
        let policy = catalog.policy_digest()?;
        let roles = catalog.roles.into_keys().collect();
        checks.extend(catalog.checks);
        let active = ConnectorStore::new(self.backend.clone(), self.audit.clone())?
            .get_publication(self.name)
            .await?;
        if active.as_ref().is_some_and(|a| a.managed_owner.is_some()) {
            return Err(Error::access_denied(
                "managed connector: use its enrollment",
            ));
        }
        let active_revision = active.as_ref().map(|a| a.resource.revision);
        let (stored, head_check) = self.read::<Projection>(head_key(self.name)).await?;
        let enabled = active.as_ref().is_some_and(|a| a.resource.enabled);
        let head = stored.unwrap_or_else(|| Projection {
            name: self.name.into(),
            revision: active_revision.unwrap_or_default(),
            active_revision,
            enabled,
            candidate_revision: None,
        });
        if head.name != self.name
            || head.active_revision != active_revision
            || head.enabled != enabled
        {
            return Err(Error::access_denied(
                "candidate head no longer matches active connector",
            ));
        }
        checks.add_conditions(vec![
            head_check,
            active
                .as_ref()
                .map(|a| a.check.clone())
                .unwrap_or_else(|| Condition::Absent {
                    key: connector_key(self.name),
                }),
        ]);
        Ok(Snapshot {
            head,
            active,
            checks,
            policy,
            roles,
        })
    }
    async fn status_for(&self, projection: Projection) -> Result<Status> {
        let snapshot =
            okta::default_pointer_snapshot(self.backend, self.audit, self.cluster).await?;
        let default = snapshot
            .as_ref()
            .is_some_and(|(p, _)| p.tenant.is_empty() && p.integration_id == self.name);
        let pointer_revision = snapshot.and_then(|(_, c)| match c {
            Condition::Revision { revision, .. } => Some(revision),
            _ => None,
        });
        Ok(Status {
            projection,
            pointer_revision,
            default,
        })
    }
    pub async fn status(&self, checks: AdmissionChecks) -> Result<Status> {
        let s = self.snapshot(checks).await?;
        s.checks.check()?;
        self.status_for(s.head).await
    }
    fn advance(head: &mut Projection, expected: u64) -> Result<u64> {
        if head.revision != expected {
            return Err(Error::already_exists("candidate head changed"));
        }
        head.revision = expected
            .checked_add(1)
            .ok_or_else(|| Error::bad_parameter("revision exhausted"))?;
        Ok(head.revision)
    }
    fn event(&self, kind: &str, revision: u64, op: &str) -> AuditEvent {
        AuditEvent::new(kind)
            .with("actor", self.actor)
            .with("cluster", self.cluster)
            .with("connector", self.name)
            .with("revision", revision.to_string())
            .for_operation(op, "commit")
    }
    async fn commit(
        &self,
        checks: AdmissionChecks,
        event: AuditEvent,
        head: Projection,
        mut writes: Vec<Mutation>,
        op: &str,
    ) -> Result<Status> {
        writes.push(self.put(head_key(self.name), &head, &event.release_ref())?);
        checks
            .commit(|conditions| async move {
                self.audit
                    .commit(
                        AuditIntent::new(event, conditions.clone(), None),
                        Batch {
                            operation_id: format!("{op}:state"),
                            checks: conditions,
                            writes,
                        },
                    )
                    .await
                    .map(|_| ())
            })
            .await?;
        self.status_for(head).await
    }
    pub async fn save(
        &self,
        checks: AdmissionChecks,
        expected: u64,
        mut resource: SsoConnectorResource,
        op: &str,
    ) -> Result<Status> {
        let mut s = self.snapshot(checks).await?;
        let next = Self::advance(&mut s.head, expected)?;
        if resource.name != self.name {
            return Err(Error::bad_parameter("draft and target names differ"));
        }
        resource.revision = next;
        resource.enabled = true;
        resource.validate(&s.roles)?;
        sso_secret_policy::authorize(self.cluster, &resource)?;
        let event = self.event("sso.connector.candidate_saved", next, op);
        let key = self.key("draft", next);
        s.checks
            .add_conditions(vec![Condition::Absent { key: key.clone() }]);
        s.head.candidate_revision = Some(next);
        let draft = self.put(key, &resource, &event.release_ref())?;
        self.commit(s.checks, event, s.head, vec![draft], op).await
    }
    async fn verifier(
        &self,
        mut s: Snapshot,
        expected: u64,
        candidate: u64,
        historical: bool,
    ) -> Result<(
        Projection,
        SsoConnectorResource,
        [u8; 32],
        CandidateVerifier,
    )> {
        if s.head.revision != expected
            || (!historical && s.head.candidate_revision != Some(candidate))
            || candidate == 0
            || candidate > expected
        {
            return Err(Error::already_exists("selected candidate changed"));
        }
        let (resource, check) = self
            .read::<SsoConnectorResource>(self.key("draft", candidate))
            .await?;
        let resource = resource.ok_or_else(|| Error::not_found("candidate not found"))?;
        if resource.revision != candidate || resource.name != self.name {
            return Err(Error::access_denied("draft identity changed"));
        }
        resource.validate(&s.roles)?;
        sso_secret_policy::authorize(self.cluster, &resource)?;
        s.checks.add_conditions(vec![check]);
        let verifier = self
            .providers
            .candidate_provider_authority(self.backend, &resource, s.checks)
            .await?;
        Ok((s.head, resource, s.policy, verifier))
    }
    fn binding(
        &self,
        tx: &LoginTransactionStore,
        browser: &str,
        expected: u64,
        candidate: u64,
        policy: &[u8; 32],
    ) -> Result<String> {
        if browser.is_empty() || !tx.bound_to(self.backend) {
            return Err(Error::access_denied("test authority mismatch"));
        }
        serde_json::to_string(&(
            "sso-test-v1",
            self.cluster,
            self.name,
            self.actor,
            browser,
            expected,
            candidate,
            policy,
        ))
        .map_err(|_| Error::internal("cannot bind test"))
    }
    pub async fn begin(
        &self,
        checks: AdmissionChecks,
        expected: u64,
        candidate: u64,
        tx: &LoginTransactionStore,
        browser: &str,
    ) -> Result<okta::candidate::TestInitiation> {
        let (_, resource, policy, verifier) = self
            .verifier(self.snapshot(checks).await?, expected, candidate, false)
            .await?;
        let protocol = match resource.spec {
            SsoConnectorSpec::OktaOidc(_) | SsoConnectorSpec::Oidc(_) => LoginProtocol::Oidc,
            SsoConnectorSpec::Saml(_) => LoginProtocol::Saml,
            SsoConnectorSpec::Github(_) => LoginProtocol::Github,
        };
        let tx_state = tx
            .create(NewLoginTransaction {
                purpose: TransactionPurpose::CandidateTest,
                connector: self.name.into(),
                revision: candidate,
                protocol,
                redirect_target: None,
                login_token_id: None,
                tester: Some(self.actor.into()),
                requested_auth_context: Default::default(),
                source_binding: verifier
                    .binding(&self.binding(tx, browser, expected, candidate, &policy)?),
            })
            .await?;
        let selected_callback = verifier
            .select_callback_uri(None)
            .map_err(|error| Error::access_denied(error.message))?;
        if let Some(callback) = selected_callback.as_ref() {
            tx.attach_callback_uri(&tx_state.state, callback.clone()).await?;
        }
        let login = verifier
            .begin(BeginLogin {
                state: tx_state.state.clone(),
                nonce: tx_state.nonce,
                pkce_verifier: tx_state.pkce_verifier,
                return_to: selected_callback,
            })
            .await?;
        if let Some(request) = login.saml_request {
            tx.attach_saml_request(&tx_state.state, request).await?;
        }
        Ok(okta::candidate::TestInitiation {
            state: tx_state.state,
            redirect: login.redirect,
        })
    }
    pub async fn finish(
        &self,
        checks: AdmissionChecks,
        expected: u64,
        candidate: u64,
        tx: &LoginTransactionStore,
        browser: &str,
        state: &str,
        callback: CallbackInput,
    ) -> Result<CandidateDiagnostic> {
        let (_, _, policy, verifier) = self
            .verifier(self.snapshot(checks).await?, expected, candidate, false)
            .await?;
        tx.consume_candidate_test_verified(
            state,
            self.name,
            candidate,
            self.actor,
            &self.binding(tx, browser, expected, candidate, &policy)?,
            callback,
            verifier,
            transaction::TestProofContext {
                audit: self.audit,
                cluster: self.cluster,
                tenant: "",
                enrollment_revision: expected,
                role_policy_digest: policy,
            },
        )
        .await
    }
    async fn pointer(
        &self,
        checks: &mut AdmissionChecks,
        writes: &mut Vec<Mutation>,
        select: bool,
        expected: Option<&str>,
        active: Option<u64>,
        release: ReleaseRef,
    ) -> Result<()> {
        let key = okta::default_key(self.cluster);
        let current =
            okta::default_pointer_snapshot(self.backend, self.audit, self.cluster).await?;
        let owned = current
            .as_ref()
            .is_some_and(|(p, _)| p.tenant.is_empty() && p.integration_id == self.name);
        let check = current
            .as_ref()
            .map(|(_, c)| c.clone())
            .unwrap_or_else(|| Condition::Absent { key: key.clone() });
        let revision = match &check {
            Condition::Revision { revision, .. } => Some(revision.clone()),
            _ => None,
        };
        if select && expected != revision.as_deref() {
            return Err(Error::already_exists("default pointer changed"));
        }
        if select && current.as_ref().is_some_and(|(p, _)| !p.tenant.is_empty()) {
            return Err(Error::access_denied(
                "clear managed default through its scoped enrollment first",
            ));
        }
        if owned || select {
            if let Some(next) = active {
                let pointer = okta::StoredDefault {
                    cluster: self.cluster.into(),
                    tenant: String::new(),
                    integration_id: self.name.into(),
                    connector_revision: next,
                    release,
                };
                writes.push(Mutation::Put(Item::new(
                    key,
                    serde_json::to_vec(&pointer)
                        .map_err(|_| Error::internal("cannot encode default pointer"))?,
                )));
            } else {
                writes.push(Mutation::Delete {
                    key,
                    expected_revision: revision,
                });
            }
        }
        checks.add_conditions(vec![check]);
        Ok(())
    }
    pub async fn activate(
        &self,
        checks: AdmissionChecks,
        expected: u64,
        candidate: u64,
        rollback: bool,
        select: bool,
        pointer_revision: Option<&str>,
        op: &str,
    ) -> Result<Status> {
        let (mut head, mut resource, policy, verifier) = self
            .verifier(self.snapshot(checks).await?, expected, candidate, rollback)
            .await?;
        let next = Self::advance(&mut head, expected)?;
        let material = verifier.material_digest();
        let mut checks = verifier.into_checks();
        let key = self.key("activation", candidate);
        let (marker, check) = self.read::<Evidence>(key.clone()).await?;
        checks.add_conditions(vec![check]);
        let event = self
            .event(
                if rollback {
                    "sso.connector.rolled_back"
                } else {
                    "sso.connector.published"
                },
                next,
                op,
            )
            .with("candidate_revision", candidate.to_string());
        let release = event.release_ref();
        let mut writes = Vec::new();
        if rollback {
            if !marker.is_some_and(|m| {
                m.revision == candidate && m.material == material && m.policy == policy
            }) {
                return Err(Error::access_denied(
                    "prior activation no longer matches role policy or material",
                ));
            }
        } else {
            if marker.is_some() {
                return Err(Error::already_exists("candidate already activated"));
            }
            let (proof, check) = transaction::load_candidate_test_proof_for(
                self.backend,
                self.audit,
                self.cluster,
                "",
                self.name,
                candidate,
                self.actor,
            )
            .await?;
            if proof.enrollment_revision != expected
                || proof.role_policy_digest != policy
                || proof.material_digest != material
            {
                return Err(Error::access_denied(
                    "test no longer matches candidate, policy or material",
                ));
            }
            checks.add_conditions(vec![check]);
            writes.push(self.put(
                key,
                &Evidence {
                    revision: candidate,
                    policy,
                    material,
                },
                &release,
            )?);
        }
        head.active_revision = Some(next);
        head.enabled = true;
        resource.revision = next;
        resource.enabled = true;
        self.pointer(
            &mut checks,
            &mut writes,
            select,
            pointer_revision,
            Some(next),
            release.clone(),
        )
        .await?;
        writes.push(connector_write(resource, Some(material), release)?);
        self.commit(checks, event, head, writes, op).await
    }
    pub async fn disable(
        &self,
        checks: AdmissionChecks,
        expected: u64,
        op: &str,
    ) -> Result<Status> {
        let mut s = self.snapshot(checks).await?;
        let next = Self::advance(&mut s.head, expected)?;
        let mut active = s
            .active
            .ok_or_else(|| Error::not_found("active connector not found"))?;
        let event = self.event("sso.connector.disabled", next, op);
        let release = event.release_ref();
        active.resource.revision = next;
        active.resource.enabled = false;
        s.head.active_revision = Some(next);
        s.head.enabled = false;
        let mut writes = vec![connector_write(
            active.resource,
            active.material_digest,
            release.clone(),
        )?];
        self.pointer(&mut s.checks, &mut writes, false, None, None, release)
            .await?;
        self.commit(s.checks, event, s.head, writes, op).await
    }
}
fn connector_write(
    resource: SsoConnectorResource,
    material_digest: Option<[u8; 32]>,
    release_ref: ReleaseRef,
) -> Result<Mutation> {
    let key = connector_key(&resource.name);
    let value = serde_json::to_vec(&StoredConnector {
        resource,
        managed_owner: None,
        material_digest,
        release_ref,
    })
    .map_err(|_| Error::internal("cannot encode accepted connector"))?;
    Ok(Mutation::Put(Item::new(key, value)))
}
