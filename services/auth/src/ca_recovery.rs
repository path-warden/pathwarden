//! Recovery transport serves phase retrieval, installation and acknowledgement only.

use crate::ApiError;
use axum::extract::{Query, State};
use axum::{Extension, Json};
use http::StatusCode;
use pw_backend::authority::AdmissionChecks;
use pw_ca::{CaType, SignedTrustView};
use pw_errs::{Error, Result};
use pw_identity::TransportContext;
use std::future::Future;
use std::sync::Arc;
use std::time::SystemTime;

/// Enrollment must not release its receipt before the co-located recovery listener can
/// authenticate the new leaf. Implementations read the committed pins, not the join payload.
#[async_trait::async_trait]
pub trait RecoveryPeerPublisher: Send + Sync {
    async fn publish_joined(&self, leaf: &str, recovery_pin: &str) -> Result<()>;
}

/// Recovery has no session, user-issuance, or general Auth dependencies.
pub struct RecoveryState {
    pub ca: Arc<dyn pw_ca::Issuer>,
    pub trust: Arc<pw_federation::TrustStore>,
    pub locks: Arc<dyn pw_locks::LockStore>,
    pub backend: Arc<dyn pw_backend::Backend>,
    pub cluster: String,
}

/// Mount only behind the dedicated recovery mTLS listener, never in the general Auth router.
pub fn router(state: RecoveryState) -> axum::Router {
    axum::Router::new()
        .route("/auth/v1/ca/trust", axum::routing::get(trust_view))
        .route("/auth/v1/ca/trust/ack", axum::routing::post(acknowledge))
        .route("/auth/v1/ca/trust/peer", axum::routing::post(publish_peer))
        .with_state(Arc::new(state))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustQuery {
    #[serde(rename = "type")]
    class: String,
}

struct PeerAuthority {
    cluster: String,
    consumer: String,
    actor: String,
    expires: SystemTime,
    checks: AdmissionChecks,
}

impl PeerAuthority {
    async fn authenticate(state: &RecoveryState, transport: &TransportContext) -> Result<Self> {
        let context = transport
            .auth_context()
            .ok_or_else(|| Error::unauthenticated("recovery requires peer mTLS"))?;
        let certificate = context
            .certificate()
            .ok_or_else(|| Error::unauthenticated("recovery requires a certificate identity"))?;
        if !matches!(certificate.identity.roles.as_slice(), [role] if role == "ca-recovery") {
            return Err(Error::access_denied(
                "recovery requires a recovery-only identity",
            ));
        }
        if context.expires_at() <= SystemTime::now() {
            return Err(Error::unauthenticated("recovery source identity expired"));
        }
        let der = transport
            .peer_certificate_der()
            .ok_or_else(|| Error::unauthenticated("recovery peer provenance is unavailable"))?;
        let mut checks = state
            .locks
            .check_guarded(&certificate.identity.username)
            .await?;
        let anchor = if certificate.cluster == state.cluster {
            state.ca.recovery_anchor().await?
        } else {
            let (remote, remote_checks) =
                state.trust.remote_authority(&certificate.cluster).await?;
            checks.extend(remote_checks);
            remote.leaf_recovery_ca_pem
        };
        // The ingress trusts several recovery CAs. Reverify against this exact enrolled peer:
        // another leaf cannot claim its cluster merely by signing a matching subject name.
        TransportContext::from_verified_der(der, &[anchor], transport.source_ip())?;
        checks.add_conditions(certificate.subject_authority.clone());
        checks.check()?;
        Ok(Self {
            cluster: certificate.cluster.clone(),
            consumer: format!(
                "{}:{}",
                certificate.cluster,
                pw_identity::certificate_fingerprint(der)
            ),
            actor: certificate.identity.username.clone(),
            expires: context.expires_at(),
            checks,
        })
    }
}

async fn source_bounded<T>(
    expires: SystemTime,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let started = SystemTime::now();
    let remaining = expires
        .duration_since(started)
        .ok()
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| Error::unauthenticated("recovery source identity expired"))?;
    let value = tokio::select! {
        biased;
        _ = tokio::time::sleep(remaining) => {
            return Err(Error::unauthenticated("recovery source identity expired"));
        }
        result = work => result?,
    };
    let now = SystemTime::now();
    if now < started || now >= expires {
        return Err(Error::unauthenticated(
            "recovery source time is no longer valid",
        ));
    }
    Ok(value)
}

async fn trust_view(
    State(state): State<Arc<RecoveryState>>,
    Extension(transport): Extension<TransportContext>,
    Query(query): Query<TrustQuery>,
) -> std::result::Result<Json<SignedTrustView>, ApiError> {
    let class = match query.class.as_str() {
        "tls" => CaType::Tls,
        "ssh" => CaType::Ssh,
        "jwt" => CaType::Jwt,
        _ => return Err(Error::bad_parameter("unknown CA trust class").into()),
    };
    let peer = PeerAuthority::authenticate(&state, &transport).await?;
    let view = source_bounded(
        peer.expires,
        peer.checks.commit(|checks| async move {
            state.backend.watermark(&checks).await?;
            state.ca.reconcile_rotations().await?;
            let view = state.ca.trust_view(class).await?;
            state.backend.watermark(&checks).await?;
            view.check(SystemTime::now())?;
            Ok(view.into_signed())
        }),
    )
    .await?;
    Ok(Json(view))
}

async fn acknowledge(
    State(state): State<Arc<RecoveryState>>,
    Extension(transport): Extension<TransportContext>,
    Json(view): Json<SignedTrustView>,
) -> std::result::Result<StatusCode, ApiError> {
    let peer = PeerAuthority::authenticate(&state, &transport).await?;
    source_bounded(
        peer.expires,
        peer.checks.commit(|checks| async move {
            state
                .ca
                .acknowledge_trust(view, &peer.consumer, &peer.actor, checks)
                .await
        }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn publish_peer(
    State(state): State<Arc<RecoveryState>>,
    Extension(transport): Extension<TransportContext>,
    Json(view): Json<SignedTrustView>,
) -> std::result::Result<StatusCode, ApiError> {
    let peer = PeerAuthority::authenticate(&state, &transport).await?;
    if peer.cluster == state.cluster {
        return Err(Error::access_denied("local peers cannot replace local CA authority").into());
    }
    source_bounded(
        peer.expires,
        peer.checks.commit(|checks| async move {
            state
                .trust
                .install_leaf_view(&peer.cluster, view, checks)
                .await
        }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
