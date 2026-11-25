//! Anonymous device handles confer no issuance authority. A verified browser grant authorizes
//! signing; accepted session publication fulfills the handle; a guarded consume releases the key.

use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_ca::{CaOperationState, Issuer, TlsCertReq};
use pw_errs::{Error, Result};
use pw_identity::grants;
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

const TOKEN_TTL: Duration = Duration::from_secs(300);
const PREPARE: &str = "device.tls.prepare";
const CLAIM: &str = "device.tls.effect_claimed";
const OUTCOME: &str = "device.tls.outcome";

#[derive(Serialize, Deserialize)]
pub struct PendingLogin {
    pub token_id: String,
    /// Kept by the initiating client. Never include in a browser URL or log.
    pub poll_secret: String,
    pub expires_at: u64,
    /// Selected at issue time, including an implicit cluster default. The
    /// server enforces this name and revision again before fulfilling the device grant.
    pub connector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_uri: Option<String>,
}
 

#[derive(Clone, Serialize, Deserialize)]
pub struct LoginToken {
    pub id: String,
    pub status: String,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    pub trust: Option<pw_authclient::TrustEnrollment>,
    pub expires_at: u64,
}

#[derive(Serialize, Deserialize)]
struct CredentialMaterial {
    cert_pem: String,
    key_pem: String,
    trust: pw_authclient::TrustEnrollment,
    issuance_release: ReleaseRef,
    release_checks: Vec<Condition>,
}

/// A reference to an accepted, immutable credential outcome, never caller-supplied PEM.
pub(crate) struct DeviceCredentials {
    key: String,
    revision: String,
    operation_id: String,
}

#[derive(Serialize, Deserialize)]
enum TokenState {
    Pending,
    Fulfilled {
        release: ReleaseRef,
        material: CredentialMaterial,
    },
}

#[derive(Serialize, Deserialize)]
struct StoredToken {
    id: String,
    created_at: u64,
    expires_at: u64,
    connector: Option<String>,
    #[serde(default)]
    connector_revision: Option<u64>,
    #[serde(default)]
    return_uri: Option<String>,
    state: TokenState,
}

#[derive(Serialize, Deserialize)]
enum CredentialState {
    Prepared,
    // Different contenders propose different values; accepted audit retries cannot give two
    // invocations ownership of the same effect. A recovered claim never authorizes signing.
    EffectClaimed { owner: String },
    Committed { material: CredentialMaterial },
}

impl CredentialState {
    fn phase(&self) -> &'static str {
        match self {
            Self::Prepared => PREPARE,
            Self::EffectClaimed { .. } => CLAIM,
            Self::Committed { .. } => OUTCOME,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct CredentialJournal {
    operation_id: String,
    token_id: String,
    request_hash: String,
    checks: Vec<Condition>,
    expires_at: SystemTime,
    state: CredentialState,
    release_ref: ReleaseRef,
}

pub struct DeviceLoginStore {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
}

impl DeviceLoginStore {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::bad_parameter(
                "device login requires the authority backend audit log",
            ));
        }
        Ok(Self { backend, audit })
    }

    pub async fn create(&self) -> Result<PendingLogin> {
        self.create_for_with_return(None, None, None).await
    }

    pub async fn create_for(&self, connector: Option<String>) -> Result<PendingLogin> {
        self.create_for_with_return(connector, None, None).await
    }

    pub async fn create_for_with_return(
        &self,
        connector: Option<String>,
        connector_revision: Option<u64>,
        return_uri: Option<String>,
    ) -> Result<PendingLogin> {
        if (connector.is_none() && connector_revision.is_some()) || (return_uri.is_some() && connector_revision.is_none()) {
            return Err(Error::bad_parameter("device return requires a revision-bound connector"));
        }
        if connector.as_deref().is_some_and(|name| {
            name.is_empty()
                || name.len() > 128
                || matches!(name, "." | "..")
                || (name == "local" && connector_revision.is_some())
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        }) {
            return Err(Error::bad_parameter("invalid SSO connector selection"));
        }
        let poll_secret = grants::fresh_nonce()?;
        let id = digest(poll_secret.as_bytes());
        let created_at = unix(SystemTime::now())?;
        let expires_at = created_at
            .checked_add(TOKEN_TTL.as_secs())
            .ok_or_else(|| Error::internal("device login deadline overflow"))?;
        let token = StoredToken {
            id: id.clone(),
            created_at,
            expires_at,
            connector,
            connector_revision,
            return_uri,
            state: TokenState::Pending,
        };
        self.backend
            .create(Item::new(token_key(&id), encoded(&token)?).with_expiry(deadline(expires_at)?))
            .await?;
        Ok(PendingLogin {
            token_id: id,
            poll_secret,
            expires_at,
            connector: token.connector,
            connector_revision: token.connector_revision,
            return_uri: token.return_uri,
        })
    }
    pub async fn pending_guard(&self, token_id: &str) -> Result<Condition> {
        self.pending_guard_inner(token_id, None).await
    }

    pub async fn pending_guard_for(
        &self,
        token_id: &str,
        connector: &str,
        revision: Option<u64>,
    ) -> Result<Condition> {
        self.pending_guard_inner(token_id, Some((connector, revision))).await
    }

    pub(crate) async fn login_guard(&self, id: &str, connector: &str) -> Result<Condition> {
        self.pending_guard_for(id, connector, None).await
    }
    pub async fn return_uri(&self, token_id: &str) -> Result<Option<String>> {
        validate_id(token_id)?;
        let item = self.backend.get(&token_key(token_id)).await?;
        Ok(decode(token_id, &item)?.return_uri)
    }

    async fn pending_guard_inner(
        &self,
        token_id: &str,
        actual: Option<(&str, Option<u64>)>,
    ) -> Result<Condition> {
        validate_id(token_id)?;
        let item = self.backend.get(&token_key(token_id)).await?;
        let token = decode(token_id, &item)?;
        if let Some((actual, revision)) = actual {
            if token.connector.as_deref().is_some_and(|bound| actual != bound)
                || revision.zip(token.connector_revision).is_some_and(|(actual, bound)| actual != bound)
            {
                return Err(Error::access_denied("device login connector binding mismatch"));
            }
        }
        if !matches!(token.state, TokenState::Pending) {
            return Err(Error::access_denied("device login already fulfilled"));
        }
        Ok(Condition::Revision {
            key: item.key,
            revision: item.revision,
        })
    }

    pub async fn poll(&self, token_id: &str, proof: &str) -> Result<LoginToken> {
        self.poll_with_clock(token_id, proof, SystemTime::now).await
    }

    pub(crate) async fn poll_with_clock(
        &self,
        token_id: &str,
        proof: &str,
        clock: impl Fn() -> SystemTime,
    ) -> Result<LoginToken> {
        validate_id(token_id)?;
        if validate_id(proof).is_err() || digest(proof.as_bytes()) != token_id {
            return Err(Error::unauthenticated("device polling proof required"));
        }
        let item = self.backend.get(&token_key(token_id)).await?;
        let token = decode_at(token_id, &item, clock())?;
        let (release, material) = match token.state {
            TokenState::Pending => {
                return Ok(LoginToken {
                    id: token.id,
                    status: "pending".into(),
                    cert_pem: None,
                    key_pem: None,
                    trust: None,
                    expires_at: token.expires_at,
                })
            }
            TokenState::Fulfilled { release, material } => (release, material),
        };
        if release.phase != "session.outcome"
            || material.issuance_release.operation_id != format!("{}:cli-tls", release.operation_id)
        {
            return Err(Error::access_denied("device login outcome binding invalid"));
        }
        self.verify_release(&release, &item.revision).await?;
        self.verify_material(&material, clock).await?;
        let session_id = crate::Manager::stable_id(&release.operation_id, "session");
        let accepted =
            grants::read_session_context(&self.backend, &self.audit, &session_id).await?;
        let session: crate::Session = serde_json::from_slice(&accepted.item.value)
            .map_err(|_| Error::access_denied("invalid device source session"))?;
        if session.release_ref != release {
            return Err(Error::access_denied("device source session mismatch"));
        }
        if !session.authority_checks.iter().any(|check| matches!(check, Condition::Revision { key, .. } if key == crate::CONFIGURATION_KEY)) {
            return Err(Error::access_denied("device source has no configuration authority"));
        }
        grants::verify_conditions(&self.backend, &session.authority_checks).await?;
        let mut checks = session.authority_checks;
        checks.extend([
            Condition::Revision {
                key: accepted.item.key,
                revision: accepted.item.revision,
            },
            Condition::Revision {
                key: item.key.clone(),
                revision: item.revision.clone(),
            },
        ]);
        // A fresh invocation ID is essential: idempotent audit replay must not let two polls
        // both recover the same accepted deletion and both return the private key.
        let operation_id = format!("device-consume:{}", grants::fresh_nonce()?);
        let event = AuditEvent::new("device_login.delivered")
            .for_operation(&operation_id, "device.delivered")
            .with("session_id", session_id.as_str());
        let batch = Batch {
            operation_id: format!("{operation_id}:commit"),
            checks: checks.clone(),
            writes: vec![Mutation::Delete {
                key: item.key,
                expected_revision: Some(item.revision),
            }],
        };
        // An ambiguous delivery is not replayable: the key is returned only after a confirmed
        // accepted consume. Lost responses require a new login, not an exactly-once claim.
        if let Err(error) = self
            .audit
            .commit(
                AuditIntent::new(event, checks, Some(deadline(token.expires_at)?)),
                batch,
            )
            .await
        {
            return match error {
                Error::Unavailable(_) | Error::Indeterminate(_) => {
                    Err(Error::indeterminate("device-login-consume"))
                }
                other => Err(other),
            };
        }
        Ok(LoginToken {
            id: token.id,
            status: "fulfilled".into(),
            cert_pem: Some(material.cert_pem),
            key_pem: Some(material.key_pem),
            trust: Some(material.trust),
            expires_at: token.expires_at,
        })
    }

    pub(crate) async fn prepare_credentials(
        &self,
        token_id: &str,
        issuer: &dyn Issuer,
        request: TlsCertReq,
        mut checks: Vec<Condition>,
    ) -> Result<DeviceCredentials> {
        checks.push(self.pending_guard(token_id).await?);
        let expires = request.expires.ok_or_else(|| {
            Error::bad_parameter("device TLS requires an absolute source deadline")
        })?;
        if request.operation_id.is_empty()
            || request.ttl.is_zero()
            || request.actor != request.username
            || expires <= SystemTime::now()
            || checks.len() < 2
        {
            return Err(Error::bad_parameter("invalid device TLS request"));
        }
        // This deadline bounds *storage* of private key material, not the signed certificate.
        // The CA receives the unmodified, policy-bounded request below.
        let pending = self.backend.get(&token_key(token_id)).await?;
        let token = decode(token_id, &pending)?;
        let expires_at = expires.min(deadline(token.expires_at)?);
        let request_hash = digest(&encoded(&(token_id, &request, &checks))?);
        let key = journal_key(&request.operation_id);
        let item = match self.backend.get(&key).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => {
                let journal = CredentialJournal {
                    operation_id: request.operation_id.clone(),
                    token_id: token_id.into(),
                    request_hash: request_hash.clone(),
                    checks: checks.clone(),
                    expires_at,
                    state: CredentialState::Prepared,
                    release_ref: ReleaseRef {
                        operation_id: request.operation_id.clone(),
                        phase: PREPARE.into(),
                    },
                };
                let result = self
                    .commit_journal(&key, &journal, Condition::Absent { key: key.clone() })
                    .await;
                match self.backend.get(&key).await {
                    Ok(item) => item,
                    Err(Error::NotFound(_)) => {
                        result?;
                        return Err(Error::indeterminate("device TLS preparation"));
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        let mut journal = self.accepted_journal(&item, &request.operation_id).await?;
        if journal.request_hash != request_hash
            || journal.token_id != token_id
            || journal.expires_at != expires_at
        {
            return Err(Error::already_exists(
                "device TLS operation is bound to different inputs",
            ));
        }
        grants::verify_conditions(&self.backend, &journal.checks).await?;
        match &journal.state {
            CredentialState::Committed { material } => {
                self.verify_material(material, SystemTime::now).await?;
                grants::verify_conditions(&self.backend, &material.release_checks).await?;
                return Ok(DeviceCredentials {
                    key,
                    revision: item.revision,
                    operation_id: request.operation_id,
                });
            }
            CredentialState::EffectClaimed { .. } => {
                return Err(Error::indeterminate("device TLS effect"))
            }
            CredentialState::Prepared => {}
        }
        journal.state = CredentialState::EffectClaimed {
            owner: grants::fresh_nonce()?,
        };
        journal.release_ref.phase = CLAIM.into();
        let claim = self
            .commit_journal(
                &key,
                &journal,
                Condition::Revision {
                    key: key.clone(),
                    revision: item.revision,
                },
            )
            .await
            .map_err(|error| match error {
                Error::Unavailable(_) | Error::Indeterminate(_) => {
                    Error::indeterminate("device TLS claim")
                }
                other => other,
            })?;
        // Only this successful claim invocation may call the CA. The CA independently journals
        // the same stable operation, so no recovered claim can repeat key generation or signing.
        let pair = issuer.issue_tls(request.clone()).await?;
        let status = issuer
            .operation_status(&request.operation_id, &request.actor)
            .await?;
        if status.state != CaOperationState::Committed
            || status.operation_id != request.operation_id
            || status.actor != request.actor
            || status.release_ref.as_ref() != Some(&pair.release_ref)
            || status.public_certificate.as_deref() != Some(pair.cert_pem.as_str())
            || status.result_hash.as_deref() != Some(digest(pair.cert_pem.as_bytes()).as_str())
        {
            return Err(Error::indeterminate("device TLS accepted outcome"));
        }
        let trust = pw_authclient::TrustEnrollment::issue_for_certificate(
            issuer,
            &pair.cert_pem,
            &format!("recovery:{}", pair.release_ref.operation_id),
        )
        .await?;
        let material = CredentialMaterial {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            trust,
            issuance_release: pair.release_ref,
            release_checks: status.release_checks,
        };
        self.verify_material(&material, SystemTime::now).await?;
        journal.state = CredentialState::Committed { material };
        journal.release_ref.phase = OUTCOME.into();
        let result = self
            .commit_journal(
                &key,
                &journal,
                Condition::Revision {
                    key: key.clone(),
                    revision: claim,
                },
            )
            .await;
        let current = match self.backend.get(&key).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => {
                result?;
                return Err(Error::indeterminate("device TLS outcome"));
            }
            Err(error) => return Err(error),
        };
        let accepted = self
            .accepted_journal(&current, &request.operation_id)
            .await?;
        if !matches!(accepted.state, CredentialState::Committed { .. }) {
            result?;
            return Err(Error::indeterminate("device TLS outcome"));
        }
        grants::verify_conditions(&self.backend, &accepted.checks).await?;
        Ok(DeviceCredentials {
            key,
            revision: current.revision,
            operation_id: request.operation_id,
        })
    }

    pub(crate) async fn prepare_fulfillment(
        &self,
        token_id: &str,
        release: &ReleaseRef,
        credentials: &DeviceCredentials,
    ) -> Result<(Vec<Condition>, Vec<Mutation>)> {
        if release.phase != "session.outcome"
            || credentials.operation_id != format!("{}:cli-tls", release.operation_id)
        {
            return Err(Error::access_denied(
                "device fulfillment operation mismatch",
            ));
        }
        let source = self.backend.get(&credentials.key).await?;
        if source.revision != credentials.revision {
            return Err(Error::access_denied("device credential outcome changed"));
        }
        let journal = self
            .accepted_journal(&source, &credentials.operation_id)
            .await?;
        if journal.token_id != token_id {
            return Err(Error::access_denied("device credential token mismatch"));
        }
        grants::verify_conditions(&self.backend, &journal.checks).await?;
        let material = match journal.state {
            CredentialState::Committed { material } => material,
            _ => return Err(Error::indeterminate("device credential outcome")),
        };
        self.verify_material(&material, SystemTime::now).await?;
        let mut checks = journal.checks;
        checks.extend(material.release_checks.iter().cloned());
        checks.push(Condition::Revision {
            key: source.key.clone(),
            revision: source.revision.clone(),
        });
        checks.push(self.pending_guard(token_id).await?);
        let item = self.backend.get(&token_key(token_id)).await?;
        let mut token = decode(token_id, &item)?;
        if !matches!(token.state, TokenState::Pending) {
            return Err(Error::access_denied("device login already fulfilled"));
        }
        checks.push(Condition::Revision {
            key: item.key.clone(),
            revision: item.revision,
        });
        token.state = TokenState::Fulfilled {
            release: release.clone(),
            material,
        };
        let writes = vec![
            Mutation::Put(
                Item::new(item.key, encoded(&token)?).with_expiry(deadline(token.expires_at)?),
            ),
            // The final session/grant transaction moves the secret into its one-use delivery
            // record. Retain the audit receipt, not a second copy of the private key.
            Mutation::Delete {
                key: source.key,
                expected_revision: Some(source.revision),
            },
        ];
        Ok((checks, writes))
    }

    async fn commit_journal(
        &self,
        key: &str,
        journal: &CredentialJournal,
        guard: Condition,
    ) -> Result<String> {
        let mut checks = journal.checks.clone();
        checks.push(guard);
        if let CredentialState::Committed { material } = &journal.state {
            checks.extend(material.release_checks.iter().cloned());
        }
        let event = AuditEvent::new(journal.state.phase())
            .for_operation(&journal.operation_id, journal.state.phase())
            .with("request_hash", journal.request_hash.as_str());
        let receipt = self
            .audit
            .commit(
                AuditIntent::new(event, checks.clone(), Some(journal.expires_at)),
                Batch {
                    operation_id: format!("{}:{}", journal.operation_id, journal.state.phase()),
                    checks,
                    writes: vec![Mutation::Put(
                        Item::new(key, encoded(journal)?).with_expiry(journal.expires_at),
                    )],
                },
            )
            .await?;
        Ok(receipt.committed_revision)
    }

    async fn accepted_journal(&self, item: &Item, operation_id: &str) -> Result<CredentialJournal> {
        let journal: CredentialJournal = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid device credential journal"))?;
        if item.key != journal_key(operation_id)
            || journal.operation_id != operation_id
            || journal.release_ref.operation_id != operation_id
            || journal.release_ref.phase != journal.state.phase()
            || item.expires != Some(journal.expires_at)
            || journal.expires_at <= SystemTime::now()
        {
            return Err(Error::access_denied(
                "device credential journal binding invalid",
            ));
        }
        validate_id(&journal.token_id)?;
        self.verify_release(&journal.release_ref, &item.revision)
            .await?;
        Ok(journal)
    }

    async fn verify_release(&self, release: &ReleaseRef, revision: &str) -> Result<()> {
        if self.audit.check_release(release).await?.committed_revision != revision {
            return Err(Error::access_denied(
                "device outcome revision is not accepted",
            ));
        }
        Ok(())
    }

    async fn verify_material(
        &self,
        material: &CredentialMaterial,
        clock: impl FnOnce() -> SystemTime,
    ) -> Result<()> {
        if material.cert_pem.is_empty()
            || material.key_pem.is_empty()
            || material.issuance_release.phase != "outcome"
            || material.release_checks.is_empty()
        {
            return Err(Error::access_denied(
                "device TLS material has no accepted issuance",
            ));
        }
        self.audit.check_release(&material.issuance_release).await?;
        let certificate = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&material.cert_pem)?)?;
        let now = clock();
        if now >= certificate.not_after {
            return Err(Error::unauthenticated(
                "device TLS credential expired before release",
            ));
        }
        material.trust.live_view(&certificate.cluster, now)?;
        Ok(())
    }
}

fn token_key(id: &str) -> String {
    format!("/web_login_tokens/{id}")
}
fn journal_key(operation_id: &str) -> String {
    format!("/device_login_prepared/{}", digest(operation_id.as_bytes()))
}
fn digest(bytes: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}
fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::internal("device login encoding failed"))
}
fn unix(time: SystemTime) -> Result<u64> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::internal("invalid system clock"))
}
fn deadline(seconds: u64) -> Result<SystemTime> {
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or_else(|| Error::access_denied("invalid device login deadline"))
}
fn validate_id(id: &str) -> Result<()> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::bad_parameter("invalid device login token ID"));
    }
    Ok(())
}
fn decode(id: &str, item: &Item) -> Result<StoredToken> {
    decode_at(id, item, SystemTime::now())
}

fn decode_at(id: &str, item: &Item, now: SystemTime) -> Result<StoredToken> {
    validate_id(id)?;
    if item.key != token_key(id) {
        return Err(Error::access_denied("device login token binding invalid"));
    }
    let token: StoredToken = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid device login record"))?;
    if token.id != id
        || token.created_at == 0
        || token.created_at.checked_add(TOKEN_TTL.as_secs()) != Some(token.expires_at)
        || item.expires != Some(deadline(token.expires_at)?)
    {
        return Err(Error::access_denied("device login token identity invalid"));
    }
    if deadline(token.expires_at)? <= now {
        return Err(Error::unauthenticated("device login expired"));
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn token_namespace_and_canonical_id_are_fixed() {
        assert_eq!(token_key("abc"), "/web_login_tokens/abc");
        assert!(validate_id(&"a".repeat(64)).is_ok());
        assert!(validate_id(&"A".repeat(64)).is_err());
        assert!(validate_id(&"a".repeat(63)).is_err());
        assert!(validate_id(&format!("{}g", "a".repeat(63))).is_err());
    }

    #[test]
    fn decoded_records_bind_identity_expiry_and_namespace() -> TestResult {
        let id = "a".repeat(64);
        let created_at = unix(SystemTime::now())?;
        let token = StoredToken {
            id: id.clone(),
            connector: None,
            connector_revision: None,
            return_uri: None,
            created_at,
            expires_at: created_at + 300,
            state: TokenState::Pending,
        };
        let value = encoded(&token)?;
        let expires = deadline(token.expires_at)?;
        assert!(decode(
            &id,
            &Item::new(token_key(&id), value.clone()).with_expiry(expires)
        )
        .is_ok());
        assert!(decode(&id, &Item::new(token_key(&id), value.clone())).is_err());
        assert!(decode(
            &id,
            &Item::new(token_key(&id), value.clone()).with_expiry(expires + Duration::from_secs(1))
        )
        .is_err());
        assert!(decode(
            &id,
            &Item::new(token_key(&"b".repeat(64)), value).with_expiry(expires)
        )
        .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn device_registration_follows_the_bound_revision_across_replicas() -> TestResult {
        let backend: Arc<dyn Backend> = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let a = DeviceLoginStore::new(backend.clone(), audit.clone())?;
        let b = DeviceLoginStore::new(backend, audit)?;
        let bound = a.create_for_with_return(Some("corp".into()),Some(7),Some("https://cli.example/done".into())).await?;
        assert!(b.pending_guard_for(&bound.token_id,"local",None).await.is_err());
        assert!(b.pending_guard_for(&bound.token_id,"other",Some(7)).await.is_err());
        assert!(b.pending_guard_for(&bound.token_id,"corp",Some(8)).await.is_err());
        b.pending_guard_for(&bound.token_id,"corp",Some(7)).await?;
        let chooser = a.create().await?;
        b.pending_guard_for(&chooser.token_id,"corp",Some(7)).await?;
        assert!(b.return_uri(&chooser.token_id).await?.is_none());
        Ok(())
    }
    #[tokio::test]
    async fn anonymous_handles_are_pending_and_cannot_authorize_issuance() -> TestResult {
        let backend: Arc<dyn Backend> = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let store = DeviceLoginStore::new(backend.clone(), audit)?;
        let pending = store.create().await?;
        assert!(store
            .poll(&pending.token_id, &pending.token_id)
            .await
            .is_err());
        let token = store.poll(&pending.token_id, &pending.poll_secret).await?;
        assert_eq!(token.status, "pending");
        assert!(store.pending_guard(&pending.token_id).await.is_ok());
        let other: Arc<dyn Backend> = pw_backend::MemoryBackend::new();
        assert!(DeviceLoginStore::new(other, store.audit.clone()).is_err());
        Ok(())
    }
}
