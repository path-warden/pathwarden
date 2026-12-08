//! Reusable, single-use delegated step-up actions.
//!
//! Transport handlers (web, CLI and desktop) should only authenticate the caller and delegate
//! here.  The record deliberately stores digests rather than request parameters.
use pw_backend::{Backend, Condition, Item, Mutation};
use pw_ca::{canonical_digest, TlsAdmission, TlsCertReq};
use pw_errs::{Error, Result};
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
    signature,
};
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PREFIX: &str = "/actions/challenges/";
const MAX_TTL: u64 = 300;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Web,
    Cli,
    Ssh,
    Kubernetes,
    Database,
    App,
    Admin,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    Approved,
    Denied,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub principal: String,
    pub subject_binding: String,
    pub session_id: String,
    /// Optional protected issuance transaction binding.
    #[serde(default)]
    pub operation_id: Option<String>,
    pub target_digest: String,
    pub action_digest: String,
    pub policy_revision: String,
    pub connector: String,
    pub connector_revision: String,
    pub algorithm: String,
    pub context: String,
    /// Hex encoded Ed25519 public key. Required for CLI/desktop.
    pub requester_key: String,
    pub kind: Kind,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    pub id: String,
    pub challenge: String,
    pub expires_at_unix: u64,
    /// Hex-encoded, domain-separated bytes; a native requester verifies the operation before signing.
    pub signing_payload: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_at: Option<SystemTime>,
    request: Request,
    challenge: String,
    status: Status,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pending {
    pub id: String,
    pub principal: String,
    pub subject_binding: String,
    pub session_id: String,
    pub target_digest: String,
    pub action_digest: String,
    pub policy_revision: String,
    pub connector: String,
    pub connector_revision: String,
    pub algorithm: String,
    pub context: String,
    pub requester_key: String,
    pub kind: Kind,
    pub status: Status,
    pub expires_at_unix: u64,
}
/// The protected service derives this from live authority and the actual requested operation.
pub struct Operation<'a> {
    /// Optional issuance transaction. When supplied by a protected issuance endpoint, the
    /// challenge can only be spent by that exact transaction.
    pub operation_id: Option<&'a str>,
    pub principal: &'a str,
    pub subject_binding: &'a str,
    pub session_id: &'a str,
    pub target_digest: &'a str,
    pub action_digest: &'a str,
    pub policy_revision: &'a str,
    pub context: &'a str,
    pub connector: &'a str,
    pub connector_revision: u64,
    pub kind: Kind,
}

/// A single-use delegated spend authorization.
///
/// Construction is restricted to [`admit`]. The fence and consume mutation remain together so
/// callers cannot accidentally authorize a spend without consuming the exact challenge.
#[derive(Debug)]
pub struct AdmittedSpend {
    verified_at: Option<SystemTime>,
    fence: Condition,
    consume: Mutation,
    operation_id: Option<String>,
    principal: String,
    kind: Kind,
    kube_connect: Option<pw_ca::KubeConnectScope>,
}

impl AdmittedSpend {
    /// When Pathwarden accepted this action's fresh provider callback. Never
    /// refreshed by viewing, polling or spending an approved challenge.
    pub fn verified_at(&self) -> Option<SystemTime> { self.verified_at }

    pub fn fence(&self) -> &Condition {
        &self.fence
    }

    pub(crate) fn into_admin_fence(self, actor: &str, operation_id: &str) -> Result<Condition> {
        if self.kind != Kind::Admin || self.principal != actor || self.operation_id.as_deref() != Some(operation_id) {
            return Err(Error::access_denied("approval does not authorize this admin operation"));
        }
        Ok(self.fence)
    }

    /// Consume this challenge in the protected operation's conditional batch.
    pub fn into_mutation(self) -> Mutation {
        self.consume
    }
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::internal("clock before epoch"))
}
fn key(id: &str) -> String {
    format!(
        "{PREFIX}{}",
        hex::encode(digest(&SHA256, id.as_bytes()).as_ref())
    )
}
fn random() -> Result<String> {
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| Error::internal("secure randomness unavailable"))?;
    Ok(hex::encode(b))
}
fn validate(r: &Request) -> Result<()> {
    for (name, value) in [
        ("principal", &r.principal),
        ("subject", &r.subject_binding),
        ("session", &r.session_id),
        ("target", &r.target_digest),
        ("action", &r.action_digest),
        ("policy revision", &r.policy_revision),
        ("algorithm", &r.algorithm),
        ("context", &r.context),
    ] {
        if value.trim().is_empty() {
            return Err(Error::bad_parameter(format!("{name} is required")));
        }
    }
    if r.ttl_secs == 0 || r.ttl_secs > MAX_TTL {
        return Err(Error::bad_parameter("step-up TTL is outside bounds"));
    }
    if matches!(r.kind, Kind::Cli | Kind::Ssh) && r.requester_key.trim().is_empty() {
        return Err(Error::bad_parameter("native requester key is required"));
    }
    if r.connector.is_empty()
        || r.connector_revision.parse::<u64>().is_err()
        || (!r.requester_key.is_empty()
            && (r.algorithm != "ed25519"
                || r.requester_key.len() != 64
                || hex::decode(&r.requester_key).is_err()))
        || (r.requester_key.is_empty() && r.algorithm != "provider")
    {
        return Err(Error::bad_parameter(
            "invalid connector or requester proof algorithm",
        ));
    }
    Ok(())
}
fn challenge_bytes(id: &str, s: &Stored) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        "pathwarden:delegated-action:v1",
        id,
        &s.challenge,
        &s.request,
    ))
    .map_err(|_| Error::internal("serialize challenge"))
}

/// Create a challenge. The authenticated transport must supply the principal and session values.
pub async fn start(backend: &Arc<dyn Backend>, request: Request) -> Result<Challenge> {
    validate(&request)?;
    let id = format!("a1.{}", random()?);
    let challenge = random()?;
    let issued = now()?;
    let expires = issued
        .checked_add(request.ttl_secs)
        .ok_or_else(|| Error::bad_parameter("step-up expiry overflow"))?;
    let stored = Stored {
        verified_at: None,
        request,
        challenge: challenge.clone(),
        status: Status::Pending,
    };
    let signing_payload = if stored.request.requester_key.is_empty() {
        None
    } else {
        Some(hex::encode(challenge_bytes(&id, &stored)?))
    };
    let bytes =
        serde_json::to_vec(&stored).map_err(|_| Error::internal("serialize action challenge"))?;
    let storage_key = key(&id);
    backend
        .conditional_batch(pw_backend::Batch {
            operation_id: format!("action-start:{id}"),
            checks: vec![Condition::Absent {
                key: storage_key.clone(),
            }],
            writes: vec![Mutation::Put(
                Item::new(storage_key, bytes)
                    .with_expiry(UNIX_EPOCH + Duration::from_secs(expires)),
            )],
        })
        .await?;
    Ok(Challenge {
        id,
        challenge,
        signing_payload,
        expires_at_unix: expires,
    })
}

/// Approve from a provider's verified callback result; no caller-supplied claims are accepted.
pub async fn approve_provider(
    backend: &Arc<dyn Backend>,
    id: &str,
    authentication: &pw_sso::registry::FreshAuthentication,
    mut checks: Vec<Condition>,
) -> Result<()> {
    let item = backend.get(&key(id)).await?;
    let expiry = item
        .expires
        .ok_or_else(|| Error::access_denied("challenge has no expiry"))?;
    let mut stored: Stored = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid challenge"))?;
    if SystemTime::now() >= expiry
        || stored.status != Status::Pending
        || stored.request.subject_binding != authentication.subject_binding
        || stored.request.principal != authentication.username
    {
        return Err(Error::access_denied(
            "approval does not match pending challenge",
        ));
    }
    stored.status = Status::Approved;
    stored.verified_at = Some(SystemTime::now());
    let value = serde_json::to_vec(&stored).map_err(|_| Error::internal("encode approval"))?;
    checks.push(Condition::Revision {
        key: item.key.clone(),
        revision: item.revision,
    });
    backend
        .conditional_batch(pw_backend::Batch {
            operation_id: format!("action-approve:{}", random()?),
            checks,
            writes: vec![Mutation::Put(
                Item::new(item.key, value).with_expiry(expiry),
            )],
        })
        .await?;
    Ok(())
}
/// A requester may cancel before spend, even if the IdP has just approved.
pub async fn reject(
    backend: &Arc<dyn Backend>,
    id: &str,
    status: Status,
    principal: &str,
    subject_binding: &str,
    session_id: &str,
) -> Result<()> {
    if !matches!(status, Status::Denied | Status::Cancelled) {
        return Err(Error::bad_parameter("invalid challenge terminal state"));
    }
    let storage_key = key(id);
    let item = backend.get(&storage_key).await?;
    let mut stored: Stored =
        serde_json::from_slice(&item.value).map_err(|_| Error::not_found("action challenge"))?;
    if stored.request.principal != principal
        || stored.request.subject_binding != subject_binding
        || stored.request.session_id != session_id
    {
        return Err(Error::access_denied("challenge owner mismatch"));
    }
    if stored.status != Status::Pending
        && !(stored.status == Status::Approved && status == Status::Cancelled)
    {
        return Err(Error::access_denied(
            "challenge is no longer cancellable or deniable",
        ));
    }
    stored.status = status;
    let expiry = item
        .expires
        .ok_or_else(|| Error::not_found("action challenge"))?;
    let replacement = Item::new(
        storage_key,
        serde_json::to_vec(&stored).map_err(|_| Error::internal("serialize action challenge"))?,
    )
    .with_expiry(expiry);
    backend
        .compare_and_swap(item, replacement)
        .await
        .map_err(|_| Error::access_denied("challenge changed; retry"))?;
    Ok(())
}
/// Admit a challenge for one exact operation and return a restricted spend capability.
pub async fn admit(
    backend: &Arc<dyn Backend>,
    id: &str,
    expected: &Operation<'_>,
    requester_signature: &[u8],
) -> Result<AdmittedSpend> {
    let item = backend.get(&key(id)).await.map_err(|error| match error {
        Error::NotFound(_) => Error::access_denied("approval is missing, expired or spent"),
        other => other,
    })?;
    let stored: Stored = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid action challenge"))?;
    let r = &stored.request;
    if item
        .expires
        .is_none_or(|expires| expires <= SystemTime::now())
        || stored.status != Status::Approved
        || r.principal != expected.principal
        || r.subject_binding != expected.subject_binding
        || r.session_id != expected.session_id
        || r.operation_id.as_deref() != expected.operation_id
        || r.target_digest != expected.target_digest
        || r.action_digest != expected.action_digest
        || r.policy_revision != expected.policy_revision
        || r.context != expected.context
        || r.connector != expected.connector
        || r.connector_revision.parse::<u64>() != Ok(expected.connector_revision)
        || r.kind != expected.kind
        || (r.kind == Kind::Ssh && (r.requester_key.is_empty() || r.algorithm != "ed25519"))
    {
        return Err(Error::access_denied(
            "approval does not match this operation",
        ));
    }
    if !stored.request.requester_key.is_empty() {
        let key_bytes = hex::decode(&stored.request.requester_key)
            .map_err(|_| Error::access_denied("invalid requester key"))?;
        let message = challenge_bytes(id, &stored)?;
        signature::UnparsedPublicKey::new(&signature::ED25519, key_bytes)
            .verify(&message, requester_signature)
            .map_err(|_| Error::access_denied("invalid requester proof"))?;
    }
    Ok(AdmittedSpend {
        verified_at: stored.verified_at,
        fence: Condition::Revision {
            key: item.key.clone(),
            revision: item.revision.clone(),
        },
        consume: Mutation::Delete {
            key: item.key,
            expected_revision: Some(item.revision),
        },
        operation_id: expected.operation_id.map(str::to_owned),
        principal: expected.principal.to_owned(),
        kind: expected.kind,
        kube_connect: (expected.kind == Kind::Kubernetes).then(|| pw_ca::KubeConnectScope {
            target_digest: expected.target_digest.to_owned(),
            policy_revision: expected.policy_revision.to_owned(),
        }),
    })
}

/// Return the authoritative non-secret operation binding for correlation and UI display.
pub async fn pending(backend: &Arc<dyn Backend>, id: &str) -> Result<Pending> {
    let item = backend.get(&key(id)).await?;
    let stored: Stored =
        serde_json::from_slice(&item.value).map_err(|_| Error::not_found("action challenge"))?;
    let expires_at_unix = item
        .expires
        .ok_or_else(|| Error::not_found("action challenge"))?
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::not_found("action challenge"))?
        .as_secs();
    Ok(Pending {
        id: id.to_owned(),
        principal: stored.request.principal,
        subject_binding: stored.request.subject_binding,
        session_id: stored.request.session_id,
        target_digest: stored.request.target_digest,
        action_digest: stored.request.action_digest,
        policy_revision: stored.request.policy_revision,
        context: stored.request.context,
        algorithm: stored.request.algorithm,
        connector: stored.request.connector,
        connector_revision: stored.request.connector_revision,
        requester_key: stored.request.requester_key,
        kind: stored.request.kind,
        status: stored.status,
        expires_at_unix,
    })
}

impl AdmittedSpend {
    /// Bind and consume this capability for one exact TLS request and role policy.
    pub fn into_tls(self, request: &TlsCertReq, kind: Kind) -> Result<TlsAdmission> {
        if self.operation_id.as_deref() != Some(request.operation_id.as_str())
            || self.principal != request.actor
            || self.kind != kind
            || !matches!(kind, Kind::App | Kind::Kubernetes | Kind::Database)
        {
            return Err(Error::access_denied("TLS request does not match admitted actor"));
        }
        TlsAdmission::new(
            self.consume,
            request.operation_id.clone(),
            request.actor.clone(),
            canonical_digest(request)?,
            self.kube_connect,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::{Batch, MemoryBackend};
    use pw_sso::registry::FreshAuthentication;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[tokio::test]
    async fn requester_and_provider_proofs_spend_only_with_exact_operation() -> Result<()> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[17; 32])
            .map_err(|_| Error::internal("test seed"))?;
        let request = Request {
            principal: "alice".into(),
            subject_binding: "issuer:alice".into(),
            session_id: "parent".into(),
            operation_id: None,
            target_digest: "target".into(),
            action_digest: "command".into(),
            policy_revision: "roles".into(),
            connector: "work".into(),
            connector_revision: "7".into(),
            algorithm: "ed25519".into(),
            context: "exec".into(),
            requester_key: hex::encode(signer.public_key().as_ref()),
            kind: Kind::Cli,
            ttl_secs: 60,
        };
        let other = start(&backend, request.clone()).await?;
        let c = start(&backend, request).await?;
        let bytes = hex::decode(
            c.signing_payload
                .ok_or_else(|| Error::internal("missing transcript"))?,
        )
        .map_err(|_| Error::internal("bad transcript"))?;
        let signature = signer.sign(&bytes);
        let mut op = Operation {
            operation_id: None,
            principal: "alice",
            subject_binding: "issuer:alice",
            session_id: "parent",
            target_digest: "target",
            action_digest: "command",
            policy_revision: "roles",
            connector: "work",
            connector_revision: 7,
            context: "exec",
            kind: Kind::Cli,
        };
        assert!(admit(&backend, &c.id, &op, signature.as_ref())
            .await
            .is_err());
        let mut proof = FreshAuthentication {
            username: "alice".into(),
            subject_binding: "issuer:bob".into(),
        };
        assert!(approve_provider(&backend, &c.id, &proof, vec![])
            .await
            .is_err());
        proof.subject_binding = "issuer:alice".into();
        approve_provider(&backend, &other.id, &proof, vec![]).await?;
        reject(
            &backend,
            &other.id,
            Status::Cancelled,
            "alice",
            "issuer:alice",
            "parent",
        )
        .await?;
        assert_eq!(
            pending(&backend, &other.id).await?.status,
            Status::Cancelled
        );
        assert!(approve_provider(
            &backend,
            &c.id,
            &proof,
            vec![Condition::Present {
                key: "/revoked-session".into()
            }]
        )
        .await
        .is_err());
        approve_provider(&backend, &c.id, &proof, vec![]).await?;
        assert!(admit(&backend, &c.id, &op, &[0; 64]).await.is_err());
        op.action_digest = "different-command";
        assert!(admit(&backend, &c.id, &op, signature.as_ref())
            .await
            .is_err());
        op.action_digest = "command";
        let admitted = admit(&backend, &c.id, &op, signature.as_ref()).await?;
        let fence = admitted.fence().clone();
        let spend = admitted.into_mutation();
        let commit = |id: &str| Batch {
            operation_id: id.to_owned(),
            checks: vec![fence.clone()],
            writes: vec![
                spend.clone(),
                Mutation::Put(Item::new("/accepted-command", b"yes".to_vec())),
            ],
        };
        let mut failed = commit("failed-admission");
        failed.checks.push(Condition::Present {
            key: "/revoked-session".into(),
        });
        assert!(backend.conditional_batch(failed).await.is_err());
        backend.conditional_batch(commit("authorized")).await?;
        assert!(backend.conditional_batch(commit("replay")).await.is_err());
        Ok(())
    }
}
