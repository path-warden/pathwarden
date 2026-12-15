//! Supervise the opt-in local SPIFFE endpoint. Enrollment keys never enter the consumer volume.
use crate::config::{WorkloadApiConfig, WorkloadPeer};
use async_trait::async_trait;
use base64::Engine as _;
use pw_authclient::workload_svid::{
    DelegateRequest, IssueRequest, IssueResponse, Profile, WorkloadSnapshot,
};
use pw_authclient::Client;
use pw_connector::workload_enrollment::{WorkloadEnrollmentState, WorkloadEnrollmentStore};
use pw_connector::workload_socket::{
    self, BundleSnapshot, JwtCredential, PeerPolicy, ValidatedJwt, WorkloadApiProvider,
    X509Credential,
};
use pw_errs::{Error, Result};
use pw_rbac::workload::{validate_name, validate_spiffe_id, validate_trust_domain};
use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_87};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::time::{timeout_at, Instant};
use tokio_util::sync::CancellationToken;

const LEASE: Duration = Duration::from_secs(30);
fn denied() -> Error {
    Error::access_denied("workload authority unavailable or not permitted")
}
fn malformed() -> Error {
    Error::bad_parameter("malformed workload trust snapshot")
}

pub(super) fn validate_config(api: &WorkloadApiConfig) -> Result<()> {
    validate_trust_domain(&api.trust_domain)?;
    validate_name(&api.delegated_role)?;
    if !api.socket.is_absolute()
        || api.socket.file_name().is_none()
        || api
            .socket
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || api.peers.is_empty()
        || api.peers.len() > 64
    {
        return Err(Error::bad_parameter(
            "workload API requires an absolute Unix socket and 1..64 explicit peers",
        ));
    }
    let mut uids = BTreeSet::new();
    for peer in &api.peers {
        match &peer.query {
            Some(crate::config::PeerQuery::Name { name }) => validate_name(name)?,
            Some(crate::config::PeerQuery::Labels { labels })
                if labels.is_empty()
                    || labels.len() > 16
                    || labels.iter().any(|(k, v)| {
                        [k, v].iter().any(|s| {
                            s.is_empty()
                                || s.len() > 128
                                || s.contains(['*', '?', '{', '}'])
                                || s.chars().any(|c| c.is_control() || c.is_whitespace())
                        })
                    }) =>
            {
                return Err(Error::bad_parameter(
                    "workload query requires bounded literal labels",
                ))
            }
            _ => {}
        }
        if peer.uid == 0
            || !uids.insert(peer.uid)
            || (peer.query.is_none() && !peer.bundles && peer.validate_audiences.is_empty())
            || peer.validate_audiences.len() > 16
            || peer.validate_audiences.iter().any(|a| {
                a.is_empty()
                    || a.len() > 255
                    || a.contains(['*', '?'])
                    || a.chars().any(|c| c.is_control() || c.is_whitespace())
            })
        {
            return Err(Error::bad_parameter(
                "invalid workload peer UID or permissions",
            ));
        }
    }
    Ok(())
}

struct View {
    x509: Vec<u8>,
    jwt: BTreeMap<String, jsonwebtoken::DecodingKey>,
    jwks: Vec<u8>,
}
impl View {
    fn parse(bundle: &Value) -> Result<Self> {
        let keys = bundle["keys"]
            .as_array()
            .filter(|k| k.len() <= 16)
            .ok_or_else(malformed)?;
        let mut x509 = Vec::new();
        let mut jwt = BTreeMap::new();
        let mut public = Vec::new();
        for key in keys {
            match key["use"].as_str() {
                Some("x509-svid") => {
                    let cert = key["x5c"]
                        .as_array()
                        .filter(|c| c.len() == 1)
                        .and_then(|c| c[0].as_str())
                        .filter(|c| !c.is_empty() && c.len() <= 65536)
                        .ok_or_else(malformed)?;
                    base64::engine::general_purpose::STANDARD
                        .decode_vec(cert, &mut x509)
                        .map_err(|_| malformed())?;
                }
                Some("jwt-svid")
                    if key["kty"] == "EC" && key["alg"] == "ES256" && key["crv"] == "P-256" =>
                {
                    let kid = key["kid"]
                        .as_str()
                        .filter(|kid| !kid.is_empty())
                        .ok_or_else(malformed)?;
                    let x = key["x"].as_str().ok_or_else(malformed)?;
                    let y = key["y"].as_str().ok_or_else(malformed)?;
                    let verifier = jsonwebtoken::DecodingKey::from_ec_components(x, y)
                        .map_err(|_| malformed())?;
                    if jwt.insert(kid.to_owned(), verifier).is_some() {
                        return Err(malformed());
                    }
                    public.push(json!({"kty":"EC","alg":"ES256","crv":"P-256","use":"jwt-svid","kid":kid,"x":x,"y":y}));
                }
                _ => return Err(malformed()),
            }
        }
        Ok(Self {
            x509,
            jwt,
            jwks: serde_json::to_vec(&json!({"keys":public})).map_err(|_| malformed())?,
        })
    }
    fn verify(&self, domain: &str, audience: &str, token: &str) -> Result<ValidatedJwt> {
        use jsonwebtoken::{Algorithm, Validation};
        if token.len() > 32768 {
            return Err(denied());
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| denied())?;
        if header.alg != Algorithm::ES256 {
            return Err(denied());
        }
        let key = header
            .kid
            .as_ref()
            .and_then(|k| self.jwt.get(k))
            .ok_or_else(denied)?;
        let mut validation = Validation::new(Algorithm::ES256);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["aud", "exp", "sub"]);
        let claims =
            jsonwebtoken::decode::<serde_json::Map<String, Value>>(token, key, &validation)
                .map_err(|_| denied())?
                .claims;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| denied())?
            .as_secs();
        if claims
            .get("exp")
            .and_then(Value::as_u64)
            .is_none_or(|exp| exp <= now)
        {
            return Err(denied());
        }
        let id = claims["sub"].as_str().ok_or_else(denied)?;
        validate_spiffe_id(id, domain).map_err(|_| denied())?;
        Ok(ValidatedJwt {
            spiffe_id: id.to_owned(),
            claims,
        })
    }
}

struct Runtime {
    client: Client,
    projection: String,
    domain: String,
    peers: BTreeMap<u32, WorkloadPeer>,
}
impl Runtime {
    async fn snapshot(&self, after: Option<pw_backend::ChangeCursor>) -> Result<WorkloadSnapshot> {
        let assertion = WorkloadEnrollmentStore::read_projection(&self.projection)?;
        let snapshot = self
            .client
            .workload_snapshot(&self.domain, &assertion, after)
            .await
            .map_err(|_| denied())?;
        if snapshot.domain != self.domain
            || snapshot.revision.is_empty()
            || snapshot.high_water.is_empty()
            || snapshot.valid_until <= SystemTime::now()
        {
            return Err(denied());
        }
        Ok(snapshot)
    }
    async fn acknowledge(&self, snap: &WorkloadSnapshot) -> Result<()> {
        for ack in &snap.pending_acks {
            if ack.bundle != snap.bundle {
                return Err(malformed());
            }
            self.client
                .acknowledge_workload_snapshot(
                    ack,
                    &WorkloadEnrollmentStore::read_projection(&self.projection)?,
                )
                .await
                .map_err(|_| denied())?;
        }
        Ok(())
    }
    async fn issue(&self, uid: u32, profile: Profile) -> Result<IssueResponse> {
        let query = self
            .peers
            .get(&uid)
            .and_then(|p| p.query.clone())
            .ok_or_else(denied)?
            .into();
        let ttl = match profile {
            Profile::X509 { .. } => 900,
            Profile::Jwt { .. } => 300,
        };
        let response = self
            .client
            .issue_workload_svid(&IssueRequest {
                operation_id: uuid::Uuid::new_v4().to_string(),
                query,
                assertion_jwt: WorkloadEnrollmentStore::read_projection(&self.projection)?,
                local_peer_uid: uid,
                profile,
                requested_expiry: SystemTime::now() + Duration::from_secs(ttl),
            })
            .await
            .map_err(|_| denied())?;
        if response.expires_at <= SystemTime::now()
            || response.credentials.is_empty()
            || response.credentials.len() > 64
        {
            return Err(denied());
        }
        for credential in &response.credentials {
            validate_spiffe_id(&credential.spiffe_id, &self.domain)?;
        }
        Ok(response)
    }
}
struct Session {
    runtime: Arc<Runtime>,
    revision: String,
    high_water: String,
    material: View,
    cursor: tokio::sync::watch::Receiver<pw_backend::ChangeCursor>,
    stop: CancellationToken,
}
impl Session {
    async fn check(&self) -> Result<()> {
        if self.stop.is_cancelled() {
            return Err(denied());
        }
        let cursor = *self.cursor.borrow();
        let snapshot = self
            .runtime
            .snapshot(Some(cursor))
            .await
            .inspect_err(|_| self.stop.cancel())?;
        if self.revision != snapshot.revision
            || self.high_water != snapshot.high_water
            || self.stop.is_cancelled()
        {
            self.stop.cancel();
            return Err(denied());
        }
        Ok(())
    }
    fn bundle(&self, bytes: &[u8]) -> BundleSnapshot {
        BundleSnapshot {
            bundles: BTreeMap::from([(
                format!("spiffe://{}", self.runtime.domain),
                bytes.to_owned(),
            )]),
        }
    }
}
#[async_trait]
impl WorkloadApiProvider for Session {
    async fn fetch_x509(&self, peer_uid: u32, csr_pem: String) -> Result<Vec<X509Credential>> {
        let response = self
            .runtime
            .issue(peer_uid, Profile::X509 { csr_pem })
            .await?;
        self.check().await?;
        if self.material.x509.is_empty() {
            return Err(denied());
        }
        response
            .credentials
            .into_iter()
            .map(|c| {
                Ok(X509Credential {
                    spiffe_id: c.spiffe_id,
                    cert_der: pw_ca::pem_to_der(&c.credential)?,
                    bundle_der: self.material.x509.clone(),
                    expires_at: response.expires_at,
                })
            })
            .collect()
    }
    async fn fetch_jwt(
        &self,
        peer_uid: u32,
        audiences: Vec<String>,
        spiffe_id: Option<String>,
    ) -> Result<Vec<JwtCredential>> {
        let response = self
            .runtime
            .issue(peer_uid, Profile::Jwt { audiences })
            .await?;
        self.check().await?;
        let allowed: Vec<_> = response
            .credentials
            .into_iter()
            .filter(|c| spiffe_id.as_ref().is_none_or(|id| id == &c.spiffe_id))
            .map(|c| JwtCredential {
                spiffe_id: c.spiffe_id,
                svid: c.credential,
            })
            .collect();
        if allowed.is_empty() {
            return Err(denied());
        }
        Ok(allowed)
    }
    async fn x509_bundles(&self, peer_uid: u32) -> Result<BundleSnapshot> {
        if !self.runtime.peers.get(&peer_uid).is_some_and(|p| p.bundles) {
            return Err(denied());
        }
        self.check().await?;
        Ok(self.bundle(&self.material.x509))
    }
    async fn jwt_bundles(&self, peer_uid: u32) -> Result<BundleSnapshot> {
        if !self.runtime.peers.get(&peer_uid).is_some_and(|p| p.bundles) {
            return Err(denied());
        }
        self.check().await?;
        Ok(self.bundle(&self.material.jwks))
    }
    async fn validate_jwt(
        &self,
        peer_uid: u32,
        audience: String,
        svid: String,
    ) -> Result<ValidatedJwt> {
        if !self
            .runtime
            .peers
            .get(&peer_uid)
            .is_some_and(|p| p.validate_audiences.contains(&audience))
        {
            return Err(denied());
        }
        self.check().await?;
        self.material.verify(&self.runtime.domain, &audience, &svid)
    }
}

pub(super) async fn serve_generation(
    addr: &str,
    ca: &[u8],
    state: &WorkloadEnrollmentState,
    api: &WorkloadApiConfig,
    parent_wait: Duration,
    state_dir: &Path,
) -> Result<()> {
    let dir = api
        .socket
        .parent()
        .ok_or_else(malformed)?
        .canonicalize()
        .map_err(|_| Error::bad_parameter("workload socket directory must exist"))?;
    let private_dir = state_dir
        .canonicalize()
        .map_err(|_| Error::bad_parameter("invalid enrollment directory"))?;
    if dir.starts_with(&private_dir) || private_dir.starts_with(&dir) {
        return Err(Error::bad_parameter(
            "separate the application socket and enrollment volumes",
        ));
    }
    let socket = dir.join(api.socket.file_name().ok_or_else(malformed)?);
    let pem = state.cert_pem.as_ref().ok_or_else(denied)?;
    let parent = pw_identity::parse_cert_der(&pw_ca::pem_to_der(pem)?)?;
    let client = Client::new_with_identity_pem(addr, pem, &state.private_key_pem, ca)?;
    let key = KeyPair::generate_for(&PKCS_ML_DSA_87)
        .map_err(|_| Error::internal("issuer holder key generation failed"))?;
    let csr_pem = CertificateParams::default()
        .serialize_request(&key)
        .and_then(|r| r.pem())
        .map_err(|_| Error::internal("issuer CSR encoding failed"))?;
    let operation_id = pw_authclient::operation_key(
        "pathwarden.workload.delegate",
        &[
            pem.as_bytes(),
            csr_pem.as_bytes(),
            api.delegated_role.as_bytes(),
        ],
    );
    let child = client
        .delegate_workload(&DelegateRequest {
            binding: state.binding.clone(),
            pod_uid: state.pod_uid.clone().ok_or_else(denied)?,
            delegated_role: api.delegated_role.clone(),
            csr_pem,
            operation_id,
        })
        .await
        .map_err(|_| denied())?;
    let cert = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&child.cert_pem)?)?;
    if !cert.is_workload_issuer()
        || cert.renewable
        || cert.identity.roles != [pw_identity::WORKLOAD_ISSUER_ROLE]
        || cert.identity.username != parent.identity.username
        || cert.cluster != parent.cluster
        || cert.not_after > parent.not_after
    {
        return Err(denied());
    }
    let duration = cert
        .not_after
        .min(child.expires_at)
        .duration_since(SystemTime::now())
        .map_err(|_| denied())?;
    let until = Instant::now() + parent_wait.min(duration / 2);
    let runtime = Arc::new(Runtime {
        client: Client::new_with_identity_pem(addr, &child.cert_pem, &key.serialize_pem(), ca)?,
        projection: state.issue_token_file.clone(),
        domain: api.trust_domain.clone(),
        peers: api.peers.iter().map(|p| (p.uid, p.clone())).collect(),
    });
    while Instant::now() < until {
        let retry = match timeout_at(until, run_session(&socket, runtime.clone(), until)).await {
            Ok(Ok(())) => false,
            Ok(Err(e)) => {
                tracing::warn!(error=%e,"workload endpoint not ready; fresh snapshot required");
                true
            }
            Err(_) => return Ok(()),
        };
        if retry {
            tokio::time::sleep_until((Instant::now() + Duration::from_secs(1)).min(until)).await;
        }
    }
    Ok(())
}

async fn run_session(path: &Path, runtime: Arc<Runtime>, until: Instant) -> Result<()> {
    let start = Instant::now();
    let snapshot = runtime.snapshot(None).await?;
    let material = View::parse(&snapshot.bundle)?;
    runtime.acknowledge(&snapshot).await?;
    let deadline = |start: Instant, until_wall: SystemTime| -> Result<Instant> {
        Ok((start + LEASE)
            .min(
                Instant::now()
                    + until_wall
                        .duration_since(SystemTime::now())
                        .map_err(|_| denied())?
                        .min(LEASE),
            )
            .min(until))
    };
    let mut expiry = deadline(start, snapshot.valid_until)?;
    let stop = CancellationToken::new();
    let _guard = stop.clone().drop_guard();
    let peers = runtime
        .peers
        .iter()
        .map(|(uid, p)| {
            (
                *uid,
                PeerPolicy {
                    issue: p.query.is_some(),
                    bundles: p.bundles,
                    validate_audiences: p.validate_audiences.clone(),
                },
            )
        })
        .collect();
    let (position, cursor) = tokio::sync::watch::channel(snapshot.cursor);
    let session = Arc::new(Session {
        runtime: runtime.clone(),
        revision: snapshot.revision.clone(),
        high_water: snapshot.high_water.clone(),
        material,
        cursor,
        stop: stop.clone(),
    });
    let serving = workload_socket::serve(path, peers, session, stop.clone());
    tokio::pin!(serving);
    let monitor = async {
        let mut cursor = snapshot.cursor;
        loop {
            let op = async {
                tokio::time::sleep(Duration::from_millis(750)).await;
                let start = Instant::now();
                let next = runtime.snapshot(Some(cursor)).await?;
                if !next.cursor.has_reached(cursor) {
                    return Err(denied());
                }
                cursor = next.cursor;
                if next.revision != snapshot.revision
                    || next.high_water != snapshot.high_water
                    || next.bundle != snapshot.bundle
                {
                    return Ok::<_, Error>(None);
                }
                runtime.acknowledge(&next).await?;
                position.send_replace(cursor);
                Ok(Some(deadline(start, next.valid_until)?))
            };
            let Some(next) = timeout_at(expiry, op).await.map_err(|_| denied())?? else {
                return Ok::<_, Error>(());
            };
            expiry = next;
        }
    };
    let observed = tokio::select! {result=&mut serving=>return result,result=monitor=>result,_=stop.cancelled()=>Ok(())};
    stop.cancel();
    serving.await?;
    observed
}
