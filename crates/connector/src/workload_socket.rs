//! Unix-only SPIFFE Workload API with kernel-bound peer admission.
#![allow(
    clippy::result_large_err,
    reason = "The gRPC transport returns tonic::Status by value; do not box on this boundary."
)]
use async_trait::async_trait;
use futures::{stream, Stream};
use pw_errs::{Error, Result};
use rustix::fs::{flock, FlockOperation};
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    path::Path,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tonic::{transport::server::Connected, Request, Response, Status};

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/_.rs"));
}
use proto::{
    spiffe_workload_api_server::{SpiffeWorkloadApi, SpiffeWorkloadApiServer},
    *,
};

#[derive(Clone, Debug)]
pub struct PeerPolicy {
    pub issue: bool,
    pub bundles: bool,
    pub validate_audiences: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct X509Credential {
    pub spiffe_id: String,
    pub cert_der: Vec<u8>,
    pub bundle_der: Vec<u8>,
    pub expires_at: SystemTime,
}
#[derive(Clone, Debug)]
pub struct JwtCredential {
    pub spiffe_id: String,
    pub svid: String,
}
#[derive(Clone, Debug)]
pub struct BundleSnapshot {
    pub bundles: BTreeMap<String, Vec<u8>>,
}
#[derive(Clone, Debug)]
pub struct ValidatedJwt {
    pub spiffe_id: String,
    pub claims: serde_json::Map<String, serde_json::Value>,
}

/// Auth-facing operations. Implementations must re-read enrollment proof and authority on every call.
#[async_trait]
pub trait WorkloadApiProvider: Send + Sync + 'static {
    async fn fetch_x509(&self, peer_uid: u32, csr_pem: String) -> Result<Vec<X509Credential>>;
    async fn fetch_jwt(
        &self,
        peer_uid: u32,
        audiences: Vec<String>,
        spiffe_id: Option<String>,
    ) -> Result<Vec<JwtCredential>>;
    async fn x509_bundles(&self, peer_uid: u32) -> Result<BundleSnapshot>;
    async fn jwt_bundles(&self, peer_uid: u32) -> Result<BundleSnapshot>;
    async fn validate_jwt(
        &self,
        peer_uid: u32,
        audience: String,
        svid: String,
    ) -> Result<ValidatedJwt>;
}

#[derive(Clone, Debug)]
struct PeerUid(u32);
struct PeerStream {
    inner: UnixStream,
    uid: u32,
    _permit: OwnedSemaphorePermit,
    _uid_permit: OwnedSemaphorePermit,
}
impl Connected for PeerStream {
    type ConnectInfo = PeerUid;
    fn connect_info(&self) -> Self::ConnectInfo {
        PeerUid(self.uid)
    }
}
impl tokio::io::AsyncRead for PeerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        b: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, b)
    }
}
impl tokio::io::AsyncWrite for PeerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        b: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Service {
    peers: BTreeMap<u32, PeerPolicy>,
    requests: std::sync::Mutex<BTreeMap<u32, (std::time::Instant, u32)>>,
    provider: Arc<dyn WorkloadApiProvider>,
    invalidation: CancellationToken,
}
type BoxStream<T> = Pin<Box<dyn Stream<Item = std::result::Result<T, Status>> + Send>>;
fn denied(e: Error) -> Status {
    Status::permission_denied(e.to_string())
}
fn uid<T>(r: &Request<T>) -> std::result::Result<u32, Status> {
    r.extensions()
        .get::<PeerUid>()
        .map(|p| p.0)
        .ok_or_else(|| Status::unauthenticated("missing kernel peer credentials"))
}
fn meta<T>(r: &Request<T>) -> std::result::Result<(), Status> {
    if ["uid", "x-uid", "peer-uid", "x-peer-uid", "x-workload-uid"]
        .iter()
        .any(|k| r.metadata().contains_key(*k))
    {
        return Err(Status::permission_denied(
            "client-supplied UID is not attestation",
        ));
    }
    let mut vals = r.metadata().get_all("workload.spiffe.io").iter();
    let Some(v) = vals.next() else {
        return Err(Status::invalid_argument(
            "required workload.spiffe.io: true metadata",
        ));
    };
    if vals.next().is_some() || v.to_str().ok() != Some("true") {
        return Err(Status::invalid_argument(
            "invalid workload.spiffe.io metadata",
        ));
    }
    Ok(())
}
fn policy(s: &Service, u: u32) -> std::result::Result<&PeerPolicy, Status> {
    if u == 0 {
        return Err(Status::permission_denied("root peer is not admitted"));
    }
    let p = s
        .peers
        .get(&u)
        .ok_or_else(|| Status::permission_denied("peer UID is not admitted"))?;
    if s.invalidation.is_cancelled() {
        return Err(Status::unavailable("authority session ended"));
    }
    let now = std::time::Instant::now();
    let mut rates = s
        .requests
        .lock()
        .map_err(|_| Status::unavailable("workload limits unavailable"))?;
    let (start, requests) = rates.entry(u).or_insert((now, 0));
    if now.duration_since(*start) >= Duration::from_secs(1) {
        *start = now;
        *requests = 0;
    }
    if *requests >= 16 {
        return Err(Status::resource_exhausted("peer request rate exceeded"));
    }
    *requests += 1;
    Ok(p)
}
fn x509_msg(c: X509Credential, key: Vec<u8>) -> X509svid {
    X509svid {
        spiffe_id: c.spiffe_id,
        x509_svid: c.cert_der,
        x509_svid_key: key,
        bundle: c.bundle_der,
        hint: String::new(),
    }
}
fn claim(v: serde_json::Value) -> prost_types::Value {
    use prost_types::value::Kind;
    let kind = match v {
        serde_json::Value::Null => Kind::NullValue(0),
        serde_json::Value::Bool(x) => Kind::BoolValue(x),
        serde_json::Value::Number(x) => Kind::NumberValue(x.as_f64().unwrap_or(0.0)),
        serde_json::Value::String(x) => Kind::StringValue(x),
        serde_json::Value::Array(x) => Kind::ListValue(prost_types::ListValue {
            values: x.into_iter().map(claim).collect(),
        }),
        serde_json::Value::Object(x) => Kind::StructValue(prost_types::Struct {
            fields: x.into_iter().map(|(k, v)| (k, claim(v))).collect(),
        }),
    };
    prost_types::Value { kind: Some(kind) }
}

/// Regenerate, never replay. Cancellation wins even if the producer becomes ready in the same poll.
fn replacements<T, F, Fut>(stop: CancellationToken, produce: F) -> BoxStream<T>
where
    T: Send + 'static,
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = std::result::Result<(T, Duration), Status>> + Send + 'static,
{
    Box::pin(stream::try_unfold(
        (Duration::ZERO, stop, produce),
        |(wait, stop, produce)| async move {
            tokio::select! {biased; _=stop.cancelled()=>Ok(None), result=async {tokio::time::sleep(wait).await;produce().await}=>{
                let (msg,life)=result?;
                let jitter=u64::from(uuid::Uuid::new_v4().as_bytes()[0]);
                let refresh=(life.mul_f64(0.45 + (jitter as f64 / 2550.0))).min(Duration::from_millis(21000 + 16*jitter));
                if refresh.is_zero() {return Err(Status::unavailable("credential expired"));}
                Ok(Some((msg,(refresh,stop,produce))))
            }}
        },
    ))
}

#[async_trait]
impl SpiffeWorkloadApi for Service {
    type FetchX509SVIDStream = BoxStream<X509svidResponse>;
    type FetchX509BundlesStream = BoxStream<X509BundlesResponse>;
    type FetchJWTBundlesStream = BoxStream<JwtBundlesResponse>;
    async fn fetch_x509svid(
        &self,
        r: Request<X509svidRequest>,
    ) -> std::result::Result<Response<Self::FetchX509SVIDStream>, Status> {
        meta(&r)?;
        let u = uid(&r)?;
        if !policy(self, u)?.issue {
            return Err(Status::permission_denied("issuance is not permitted"));
        }
        let p = self.provider.clone();
        Ok(Response::new(replacements(
            self.invalidation.clone(),
            move || {
                let p = p.clone();
                async move {
                    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)
                        .map_err(|_| Status::internal("key generation failed"))?;
                    let csr = rcgen::CertificateParams::default()
                        .serialize_request(&key)
                        .and_then(|r| r.pem())
                        .map_err(|_| Status::internal("CSR generation failed"))?;
                    let creds = p.fetch_x509(u, csr).await.map_err(denied)?;
                    let expires = creds
                        .iter()
                        .map(|c| c.expires_at)
                        .min()
                        .ok_or_else(|| Status::permission_denied("no remaining identity"))?;
                    let life = expires
                        .duration_since(SystemTime::now())
                        .map_err(|_| Status::unavailable("expired credential"))?;
                    let key_der = key.serialize_der();
                    let svids = creds
                        .into_iter()
                        .map(|c| x509_msg(c, key_der.clone()))
                        .collect();
                    Ok((
                        X509svidResponse {
                            svids,
                            crl: Vec::new(),
                            federated_bundles: Default::default(),
                        },
                        life,
                    ))
                }
            },
        )))
    }
    async fn fetch_x509_bundles(
        &self,
        r: Request<X509BundlesRequest>,
    ) -> std::result::Result<Response<Self::FetchX509BundlesStream>, Status> {
        meta(&r)?;
        let u = uid(&r)?;
        if !policy(self, u)?.bundles {
            return Err(Status::permission_denied("bundle access is not permitted"));
        }
        let p = self.provider.clone();
        Ok(Response::new(replacements(
            self.invalidation.clone(),
            move || {
                let p = p.clone();
                async move {
                    let b = p.x509_bundles(u).await.map_err(denied)?;
                    Ok((
                        X509BundlesResponse {
                            crl: vec![],
                            bundles: b.bundles.into_iter().collect(),
                        },
                        Duration::from_secs(60),
                    ))
                }
            },
        )))
    }
    async fn fetch_jwtsvid(
        &self,
        r: Request<JwtsvidRequest>,
    ) -> std::result::Result<Response<JwtsvidResponse>, Status> {
        meta(&r)?;
        let u = uid(&r)?;
        let p = policy(self, u)?;
        if !p.issue {
            return Err(Status::permission_denied("issuance is not permitted"));
        }
        if r.get_ref().audience.is_empty() || r.get_ref().audience.len() > 16 {
            return Err(Status::invalid_argument("bounded audience set required"));
        }
        for a in &r.get_ref().audience {
            if a.is_empty() || a.len() > 256 {
                return Err(Status::invalid_argument("invalid audience"));
            }
        }
        let input = r.into_inner();
        let id = (!input.spiffe_id.is_empty()).then_some(input.spiffe_id);
        let c = tokio::select! {biased; _=self.invalidation.cancelled()=>return Err(Status::unavailable("authority session ended")), result=self.provider.fetch_jwt(u,input.audience,id)=>result.map_err(denied)?};
        Ok(Response::new(JwtsvidResponse {
            svids: c
                .into_iter()
                .map(|x| Jwtsvid {
                    spiffe_id: x.spiffe_id,
                    svid: x.svid,
                    hint: String::new(),
                })
                .collect(),
        }))
    }
    async fn fetch_jwt_bundles(
        &self,
        r: Request<JwtBundlesRequest>,
    ) -> std::result::Result<Response<Self::FetchJWTBundlesStream>, Status> {
        meta(&r)?;
        let u = uid(&r)?;
        if !policy(self, u)?.bundles {
            return Err(Status::permission_denied("bundle access is not permitted"));
        }
        let p = self.provider.clone();
        Ok(Response::new(replacements(
            self.invalidation.clone(),
            move || {
                let p = p.clone();
                async move {
                    let b = p.jwt_bundles(u).await.map_err(denied)?;
                    Ok((
                        JwtBundlesResponse {
                            bundles: b.bundles.into_iter().collect(),
                        },
                        Duration::from_secs(60),
                    ))
                }
            },
        )))
    }
    async fn validate_jwtsvid(
        &self,
        r: Request<ValidateJwtsvidRequest>,
    ) -> std::result::Result<Response<ValidateJwtsvidResponse>, Status> {
        meta(&r)?;
        let u = uid(&r)?;
        let p = policy(self, u)?;
        if !p
            .validate_audiences
            .iter()
            .any(|a| a == &r.get_ref().audience)
        {
            return Err(Status::permission_denied(
                "receiver audience is not configured",
            ));
        }
        if r.get_ref().svid.is_empty() {
            return Err(Status::invalid_argument("empty SVID"));
        }
        let input = r.into_inner();
        let v = tokio::select! {biased; _=self.invalidation.cancelled()=>return Err(Status::unavailable("authority session ended")), result=self.provider.validate_jwt(u,input.audience,input.svid)=>result.map_err(denied)?};
        let claims = prost_types::Struct {
            fields: v.claims.into_iter().map(|(k, x)| (k, claim(x))).collect(),
        };
        Ok(Response::new(ValidateJwtsvidResponse {
            spiffe_id: v.spiffe_id,
            claims: Some(claims),
        }))
    }
}

pub async fn serve(
    path: &Path,
    peers: BTreeMap<u32, PeerPolicy>,
    provider: Arc<dyn WorkloadApiProvider>,
    shutdown: CancellationToken,
) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::bad_parameter("socket path has no trusted directory"))?;
    let dir = std::fs::symlink_metadata(parent).map_err(Error::unavailable)?;
    if !dir.is_dir() || dir.uid() != rustix::process::geteuid().as_raw() || dir.mode() & 0o022 != 0
    {
        return Err(Error::access_denied(
            "socket directory must be owned by the agent and not group/world writable",
        ));
    }
    let lock_path = path.with_extension("lock");
    let lock = OpenOptions::new()
        .create(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(Error::unavailable)?;
    flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Error::access_denied("workload socket already has an owner"))?;
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if !std::fs::symlink_metadata(path)
                .map_err(Error::unavailable)?
                .file_type()
                .is_socket()
            {
                return Err(Error::access_denied("workload socket path is not a socket"));
            }
        }
        match UnixStream::connect(path).await {
            Ok(_) => return Err(Error::access_denied("workload socket already serves")),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                tokio::fs::remove_file(path)
                    .await
                    .map_err(Error::unavailable)?;
            }
            Err(e) => return Err(Error::unavailable(e)),
        }
    }
    let listener = UnixListener::bind(path).map_err(Error::unavailable)?;
    #[cfg(unix)]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(Error::unavailable)?;
    let cleanup = path.to_owned();
    let limit = Arc::new(Semaphore::new(64));
    let uid_limits: Arc<BTreeMap<u32, Arc<Semaphore>>> = Arc::new(
        peers
            .keys()
            .copied()
            .filter(|uid| *uid != 0)
            .map(|uid| (uid, Arc::new(Semaphore::new(2))))
            .collect(),
    );
    let incoming = stream::unfold(
        (listener, limit, uid_limits),
        |(l, limit, uid_limits)| async move {
            loop {
                match l.accept().await {
                    Ok((s, _)) => {
                        let Ok(cred) = s.peer_cred() else { continue };
                        let uid = cred.uid();
                        let Some(uid_limit) = uid_limits.get(&uid) else {
                            drop(s);
                            continue;
                        };
                        let Ok(uid_permit) = uid_limit.clone().try_acquire_owned() else {
                            drop(s);
                            continue;
                        };
                        let Ok(permit) = limit.clone().try_acquire_owned() else {
                            drop(uid_permit);
                            drop(s);
                            continue;
                        };
                        break Some((
                            Ok::<PeerStream, Infallible>(PeerStream {
                                inner: s,
                                uid,
                                _permit: permit,
                                _uid_permit: uid_permit,
                            }),
                            (l, limit, uid_limits),
                        ));
                    }
                    Err(_) => break None,
                }
            }
        },
    );
    let svc = Service {
        peers,
        requests: Default::default(),
        provider,
        invalidation: shutdown.clone(),
    };
    let server = tonic::transport::Server::builder()
        .max_concurrent_streams(8)
        .concurrency_limit_per_connection(8)
        .add_service(SpiffeWorkloadApiServer::new(svc).max_decoding_message_size(40 * 1024))
        .serve_with_incoming_shutdown(incoming, shutdown.cancelled());
    tokio::pin!(server);
    let result = tokio::select! {result=&mut server=>result,_=shutdown.cancelled()=>Ok(())};
    let _ = tokio::fs::remove_file(cleanup).await;
    drop(lock);
    result.map_err(Error::unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    struct DenyProvider;
    #[async_trait]
    impl WorkloadApiProvider for DenyProvider {
        async fn fetch_x509(&self, _: u32, _: String) -> Result<Vec<X509Credential>> {
            Err(Error::access_denied("test"))
        }
        async fn fetch_jwt(
            &self,
            _: u32,
            _: Vec<String>,
            _: Option<String>,
        ) -> Result<Vec<JwtCredential>> {
            Err(Error::access_denied("test"))
        }
        async fn x509_bundles(&self, _: u32) -> Result<BundleSnapshot> {
            Err(Error::access_denied("test"))
        }
        async fn jwt_bundles(&self, _: u32) -> Result<BundleSnapshot> {
            Err(Error::access_denied("test"))
        }
        async fn validate_jwt(&self, _: u32, _: String, _: String) -> Result<ValidatedJwt> {
            Err(Error::access_denied("test"))
        }
    }
    #[tokio::test]
    async fn cancelled_stream_never_publishes_or_replays() {
        use futures::StreamExt;
        let stop = CancellationToken::new();
        let mut updates =
            replacements(stop.clone(), || async { Ok((17, Duration::from_secs(30))) });
        assert!(matches!(updates.next().await, Some(Ok(17))));
        stop.cancel();
        assert!(updates.next().await.is_none());
    }
    #[test]
    fn metadata_and_peer_policy_cannot_claim_another_uid() {
        let mut req = Request::new(());
        assert!(meta(&req).is_err());
        assert!(uid(&req).is_err());
        req.metadata_mut().insert(
            "workload.spiffe.io",
            tonic::metadata::MetadataValue::from_static("true"),
        );
        assert!(meta(&req).is_ok());
        req.metadata_mut().append(
            "workload.spiffe.io",
            tonic::metadata::MetadataValue::from_static("true"),
        );
        assert!(meta(&req).is_err());
        req.metadata_mut().insert(
            "workload.spiffe.io",
            tonic::metadata::MetadataValue::from_static("true"),
        );
        req.metadata_mut()
            .insert("x-uid", tonic::metadata::MetadataValue::from_static("123"));
        assert!(meta(&req).is_err());
        let svc = Service {
            peers: BTreeMap::from([(
                123,
                PeerPolicy {
                    issue: false,
                    bundles: true,
                    validate_audiences: vec![],
                },
            )]),
            requests: Default::default(),
            provider: Arc::new(DenyProvider),
            invalidation: CancellationToken::new(),
        };
        assert!(policy(&svc, 0).is_err());
        assert!(policy(&svc, 124).is_err());
        assert!(policy(&svc, 123).is_ok());
    }
    #[tokio::test]
    async fn uds_binds_and_cleans_up_on_cancellation() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "pw-workload-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        assert!(tokio::fs::create_dir_all(&root).await.is_ok());
        let socket = root.join("workload.sock");
        let cancel = CancellationToken::new();
        let task_socket = socket.clone();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            serve(
                &task_socket,
                BTreeMap::from([(
                    1000,
                    PeerPolicy {
                        issue: false,
                        bundles: true,
                        validate_audiences: vec!["ledger".into()],
                    },
                )]),
                Arc::new(DenyProvider),
                task_cancel,
            )
            .await
        });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(socket.exists());
        let connection = UnixStream::connect(&socket).await;
        assert!(connection.is_ok());
        drop(connection);
        cancel.cancel();
        let joined = task.await;
        assert!(joined.is_ok());
        assert!(joined.ok().and_then(|r| r.ok()).is_some());
        assert!(!socket.exists());
        let _ = tokio::fs::remove_file(root.join("workload.lock")).await;
        let _ = tokio::fs::remove_dir(root).await;
    }
}
