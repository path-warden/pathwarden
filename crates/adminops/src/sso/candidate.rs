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
    /// Source draft of the active publication. Older heads may not record it.
    #[serde(default)]
    pub published_candidate_revision: Option<u64>,
    /// Historical activations below this floor must never resurrect deleted intent.
    #[serde(default, skip_serializing_if = "is_zero")]
    deleted_revision: u64,
}
fn is_zero(value: &u64) -> bool {
    *value == 0
}
#[derive(Serialize)]
pub struct Status {
    #[serde(flatten)]
    pub projection: Projection,
    pub pointer_revision: Option<String>,
    pub default: bool,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matches_candidate: Option<bool>,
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
pub struct FinishInput<'a> {
    pub checks: AdmissionChecks,
    pub expected: u64,
    pub candidate: u64,
    pub transactions: &'a LoginTransactionStore,
    pub browser: &'a str,
    pub state: &'a str,
    pub callback: CallbackInput,
}

pub struct ActivationInput<'a> {
    pub checks: AdmissionChecks,
    pub expected: u64,
    pub candidate: u64,
    pub rollback: bool,
    pub select: bool,
    pub pointer_revision: Option<&'a str>,
    pub tested_by: Option<&'a str>,
    pub operation: &'a str,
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
            published_candidate_revision: None,
            deleted_revision: 0,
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
            present: projection.candidate_revision.is_some() || projection.active_revision.is_some(),
            matches_candidate: None,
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

    /// Compare the submitted typed resource without returning the stored document.
    pub async fn plan(
        &self, checks: AdmissionChecks, mut desired: SsoConnectorResource,
    ) -> Result<Status> {
        let mut s = self.snapshot(checks).await?;
        if desired.name != self.name {
            return Err(Error::bad_parameter("draft and target names differ"));
        }
        desired.enabled = true;
        desired.revision = s.head.candidate_revision.unwrap_or(1);
        desired.validate(&s.roles)?;
        sso_secret_policy::authorize(self.cluster, &desired)?;
        let matches = if let Some(revision) = s.head.candidate_revision {
            let (stored, check) = self.read::<SsoConnectorResource>(self.key("draft", revision)).await?;
            s.checks.add_conditions(vec![check]);
            stored.ok_or_else(|| Error::access_denied("candidate record missing"))? == desired
        } else {
            false
        };
        s.checks.check()?;
        let mut status = self.status_for(s.head).await?;
        status.matches_candidate = Some(matches);
        Ok(status)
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
            || candidate <= s.head.deleted_revision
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

    /// Read public SP metadata without creating a login or activating the draft.
    pub(crate) async fn metadata(
        &self, checks: AdmissionChecks, expected: u64, candidate: u64,
    ) -> Result<String> {
        let (_, _, _, verifier) = self
            .verifier(self.snapshot(checks).await?, expected, candidate, false)
            .await?;
        verifier.saml_sp_metadata().await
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
    pub async fn finish(&self, input: FinishInput<'_>) -> Result<CandidateDiagnostic> {
        let FinishInput {
            checks,
            expected,
            candidate,
            transactions: tx,
            browser,
            state,
            callback,
        } = input;
        let (_, _, policy, verifier) = self
            .verifier(self.snapshot(checks).await?, expected, candidate, false)
            .await?;
        tx.consume_candidate_test_verified(
            transaction::CandidateTestBinding {
                raw_state: state,
                connector: self.name,
                revision: candidate,
                tester: self.actor,
                expected_source_binding: &self.binding(tx, browser, expected, candidate, &policy)?,
            },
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
    pub async fn activate(&self, input: ActivationInput<'_>) -> Result<Status> {
        let ActivationInput {
            checks,
            expected,
            candidate,
            rollback,
            select,
            pointer_revision,
            tested_by,
            operation: op,
        } = input;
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
        let event = if rollback {
            event
        } else {
            event.with("tested_by", tested_by.unwrap_or(self.actor))
        };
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
                tested_by.unwrap_or(self.actor),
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
        head.published_candidate_revision = Some(candidate);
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
        s.head.published_candidate_revision = None;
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

    pub async fn delete(&self, checks: AdmissionChecks, expected: u64, op: &str) -> Result<Status> {
        let mut s = self.snapshot(checks).await?;
        let next = Self::advance(&mut s.head, expected)?;
        if s.active.is_none() && s.head.candidate_revision.is_none() {
            return Err(Error::not_found("connector not found"));
        }
        let pointer = okta::default_pointer_snapshot(self.backend, self.audit, self.cluster).await?;
        if pointer.as_ref().is_some_and(|(p, _)| p.tenant.is_empty() && p.integration_id == self.name) {
            return Err(Error::access_denied("select a different default before deletion"));
        }
        s.checks.add_conditions(vec![pointer.map(|(_, c)| c).unwrap_or_else(|| {
            Condition::Absent { key: okta::default_key(self.cluster) }
        })]);
        let mut writes = Vec::new();
        if let Some(active) = s.active {
            if active.resource.enabled {
                // Fence a different runtime-ready route in this same commit. Two
                // concurrent deletions cannot each rely on the other as recovery.
                let mut alternative = None;
                for route in self.providers.snapshot().summaries() {
                    if route.name != self.name {
                        if let Ok(authority) = self.providers.provider_authority(&route.name, route.revision).await {
                            alternative = Some(authority.checks);
                            break;
                        }
                    }
                }
                s.checks.extend(alternative.ok_or_else(|| {
                    Error::access_denied("another ready sign-in route is required before deletion")
                })?);
            }
            let Condition::Revision { key, revision } = active.check else {
                return Err(Error::access_denied("active connector lacks revision fence"));
            };
            writes.push(Mutation::Delete { key, expected_revision: Some(revision) });
        }
        s.head.deleted_revision = next;
        s.head.candidate_revision = None;
        s.head.published_candidate_revision = None;
        s.head.active_revision = None;
        s.head.enabled = false;
        self.commit(s.checks, self.event("sso.connector.deleted", next, op), s.head, writes, op).await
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
