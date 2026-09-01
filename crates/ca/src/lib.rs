//! Certificate authority: SSH, TLS, and JWT issuance with key sealing and graceful rotation
//! (design.md §3.3; Requirements 3, 6).
//!
//! Three CA classes share one [`Issuer`] interface. CA private keys are sealed at rest
//! ([`seal::Encryptor`]). Rotation keeps every prior key active so verifiers accept signatures from
//! the old and new CA during the grace period ([`Issuer::ca_certs`] returns all active keys).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod seal;

pub use seal::Encryptor;

use async_trait::async_trait;
use base64::Engine;
use parking_lot::RwLock;
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use pw_identity::{Identity, RouteToApp, RouteToDatabase, Traits};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Backend keys under which the sealed CA material for each class is persisted (Requirement 14).
const CA_TLS_KEY: &str = "/ca/tls";
const CA_JWT_KEY: &str = "/ca/jwt";
const CA_SSH_KEY: &str = "/ca/ssh";

/// The three CA classes pathwarden manages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaType {
    Ssh,
    Tls,
    Jwt,
}

/// A PEM-encoded certificate and its private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPair {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Request for a TLS client/leaf certificate.
#[derive(Debug, Clone)]
pub struct TlsCertReq {
    pub username: String,
    pub roles: Vec<String>,
    pub traits: Traits,
    pub cluster: String,
    pub ttl: Duration,
    pub renewable: bool,
    pub bot_name: Option<String>,
    pub pinned_ip: Option<std::net::IpAddr>,
    pub route_to_app: Option<RouteToApp>,
    pub route_to_database: Option<RouteToDatabase>,
    /// Target leaf cluster for a cross-cluster (trusted-clusters) request; encoded as
    /// `OID_ROUTE_TO_CLUSTER` (Requirement 5.1). `None` for ordinary local certs.
    pub route_to_cluster: Option<String>,
    /// Bot-instance id and monotonic generation for a renewable bot cert; encoded as
    /// `OID_BOT_INSTANCE`/`OID_GENERATION` only when `Some` (teleport-parity-hardening Req 1.1, 1.7).
    pub bot_instance: Option<String>,
    pub generation: Option<u64>,
    /// When true, stamp the per-session MFA marker (`OID_MFA_VERIFIED`) into the cert: this cert was
    /// issued through a fresh, single-use WebAuthn step-up (specs/per-session-mfa-and-ttl; REQ-133).
    pub mfa_verified: bool,
}

/// Request for an SSH user certificate.
#[derive(Debug, Clone)]
pub struct SshUserReq {
    pub username: String,
    pub principals: Vec<String>,
    pub ttl: Duration,
}

/// Request for an SSH host certificate.
#[derive(Debug, Clone)]
pub struct SshHostReq {
    pub node_name: String,
    pub principals: Vec<String>,
    pub ttl: Duration,
}

/// Request for an application JWT.
#[derive(Debug, Clone)]
pub struct JwtAppReq {
    pub username: String,
    pub roles: Vec<String>,
    pub traits: Traits,
    pub app_name: String,
    pub session_id: String,
    pub audience: String,
    pub ttl: Duration,
}

/// JWT claims issued for app access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppJwtClaims {
    pub sub: String,
    pub roles: Vec<String>,
    pub traits: Traits,
    pub app_name: String,
    pub session_id: String,
    pub iss: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
}

/// The certificate authority contract.
#[async_trait]
pub trait Issuer: Send + Sync {
    async fn issue_tls(&self, req: TlsCertReq) -> Result<CertPair>;
    async fn issue_ssh_user(&self, req: SshUserReq) -> Result<CertPair>;
    async fn issue_ssh_host(&self, req: SshHostReq) -> Result<CertPair>;
    async fn issue_jwt_app(&self, req: JwtAppReq) -> Result<(String, SystemTime)>;
    /// All active CA public certificates/keys for `t`, newest first (supports rotation grace).
    async fn ca_certs(&self, t: CaType) -> Result<Vec<String>>;
    /// Begin a rotation: a new key is added while the old remains active.
    async fn rotate(&self, t: CaType) -> Result<()>;
    /// The JWT signing material: the newest private key PEM and all active public key PEMs. Used to
    /// sign/verify upgrade artifacts (Requirement 15.4) via `dyn Issuer` without the concrete type.
    fn jwt_keys(&self) -> Result<(String, Vec<String>)>;
}

// --- concrete in-backend-less CA used by the auth service -------------------------------------

#[derive(Clone, Serialize, Deserialize)]
struct TlsCa {
    cert_pem: String,
    key_sealed: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct JwtCa {
    kid: String,
    public_pem: String,
    private_sealed: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct SshCa {
    /// Sealed OpenSSH-format Ed25519 CA private key.
    private_sealed: Vec<u8>,
    /// OpenSSH-format CA public key (authorized_keys line form).
    public_openssh: String,
}

/// In-memory certificate authority. Holds active keys per class, newest last. When constructed via
/// [`CertAuthority::load_or_init`], the sealed key material is persisted to (and reloaded from) a
/// [`Backend`], so the same CA survives a restart — required for trusted-cluster federation, where a
/// leaf stores the root's CA (Requirement 14). [`CertAuthority::new`] keeps the prior in-memory-only
/// behavior for tests and dev.
pub struct CertAuthority {
    cluster: String,
    enc: Encryptor,
    tls: RwLock<Vec<TlsCa>>,
    jwt: RwLock<Vec<JwtCa>>,
    ssh: RwLock<Vec<SshCa>>,
    /// When set, key material is persisted here on init and on rotation.
    store: Option<Arc<dyn Backend>>,
}

impl CertAuthority {
    /// Construct an in-memory-only CA, generating one key of each class. `enc` seals all private
    /// material. Key material is **not** persisted; a restart produces a fresh CA. Use
    /// [`CertAuthority::load_or_init`] for a durable CA.
    pub fn new(cluster: impl Into<String>, enc: Encryptor) -> Result<Self> {
        let cluster = cluster.into();
        let tls = generate_tls_ca(&cluster, &enc)?;
        let jwt = generate_jwt_ca(&enc)?;
        let ssh = generate_ssh_ca(&enc)?;
        Ok(CertAuthority {
            cluster,
            enc,
            tls: RwLock::new(vec![tls]),
            jwt: RwLock::new(vec![jwt]),
            ssh: RwLock::new(vec![ssh]),
            store: None,
        })
    }

    /// Load the sealed CA material for each class from `store`; if a class is absent, generate it,
    /// seal it with `enc`, and persist it. On a restart against the same backend and the same
    /// `PATHWARD_ENCRYPTION_KEY`, the identical CA keys are restored, so certificates signed before
    /// the restart still validate and a leaf's stored copy of this cluster's CA stays valid
    /// (Requirement 14).
    ///
    /// If a class is present but cannot be decrypted with `enc`, this returns
    /// [`Error::AccessDenied`] (the sealing key changed) rather than silently regenerating — the
    /// caller surfaces it as a fatal startup error.
    pub async fn load_or_init(
        cluster: impl Into<String>,
        enc: Encryptor,
        store: Arc<dyn Backend>,
    ) -> Result<Self> {
        let cluster = cluster.into();

        let tls = match load_class::<TlsCa>(&store, CA_TLS_KEY).await? {
            Some(v) => {
                // Probe the newest key to detect a changed sealing key before serving any request.
                if let Some(last) = v.last() {
                    enc.open(&last.key_sealed)?;
                }
                v
            }
            None => {
                let v = vec![generate_tls_ca(&cluster, &enc)?];
                persist_class(&store, CA_TLS_KEY, &v).await?;
                v
            }
        };
        let jwt = match load_class::<JwtCa>(&store, CA_JWT_KEY).await? {
            Some(v) => {
                if let Some(last) = v.last() {
                    enc.open(&last.private_sealed)?;
                }
                v
            }
            None => {
                let v = vec![generate_jwt_ca(&enc)?];
                persist_class(&store, CA_JWT_KEY, &v).await?;
                v
            }
        };
        let ssh = match load_class::<SshCa>(&store, CA_SSH_KEY).await? {
            Some(v) => {
                if let Some(last) = v.last() {
                    enc.open(&last.private_sealed)?;
                }
                v
            }
            None => {
                let v = vec![generate_ssh_ca(&enc)?];
                persist_class(&store, CA_SSH_KEY, &v).await?;
                v
            }
        };

        Ok(CertAuthority {
            cluster,
            enc,
            tls: RwLock::new(tls),
            jwt: RwLock::new(jwt),
            ssh: RwLock::new(ssh),
            store: Some(store),
        })
    }

    /// Return the JWT CA signing material: the newest private key PEM and all active public key
    /// PEMs (for browser web-session JWT issuance/verification, supporting rotation).
    pub fn jwt_signing_material(&self) -> Result<(String, Vec<String>)> {
        let guard = self.jwt.read();
        let newest = guard
            .last()
            .ok_or_else(|| Error::unavailable("no active JWT CA"))?;
        let private_pem = String::from_utf8(self.enc.open(&newest.private_sealed)?)
            .map_err(|e| Error::internal(format!("jwt key utf8: {e}")))?;
        let publics = guard.iter().map(|c| c.public_pem.clone()).collect();
        Ok((private_pem, publics))
    }

    fn newest_tls(&self) -> Result<(String, String)> {
        let guard = self.tls.read();
        let ca = guard
            .last()
            .ok_or_else(|| Error::unavailable("no active TLS CA"))?;
        let key_pem = String::from_utf8(self.enc.open(&ca.key_sealed)?)
            .map_err(|e| Error::internal(format!("ca key utf8: {e}")))?;
        Ok((ca.cert_pem.clone(), key_pem))
    }
}

/// Load and JSON-decode a persisted CA class (`Vec<T>`) from `store`, or `None` if absent.
async fn load_class<T: DeserializeOwned>(
    store: &Arc<dyn Backend>,
    key: &str,
) -> Result<Option<Vec<T>>> {
    match store.get(key).await {
        Ok(item) => {
            let v: Vec<T> = serde_json::from_slice(&item.value)
                .map_err(|e| Error::internal(format!("ca persist decode {key}: {e}")))?;
            Ok(Some(v))
        }
        Err(Error::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// JSON-encode and upsert a CA class (`&[T]`) into `store` under `key`.
async fn persist_class<T: Serialize>(store: &Arc<dyn Backend>, key: &str, v: &[T]) -> Result<()> {
    let bytes = serde_json::to_vec(v)
        .map_err(|e| Error::internal(format!("ca persist encode {key}: {e}")))?;
    store.put(Item::new(key.to_string(), bytes)).await?;
    Ok(())
}

fn now_secs() -> Result<u64> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::internal("system clock before epoch"))
}

fn oid_vec(s: &str) -> Result<Vec<u64>> {
    s.split('.')
        .map(|part| {
            part.parse::<u64>()
                .map_err(|error| Error::internal(format!("invalid certificate OID {s}: {error}")))
        })
        .collect()
}

fn generate_tls_ca(cluster: &str, enc: &Encryptor) -> Result<TlsCa> {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    let key = KeyPair::generate().map_err(|e| Error::internal(format!("ca keygen: {e}")))?;
    let mut params = CertificateParams::new(Vec::new())
        .map_err(|e| Error::internal(format!("ca params: {e}")))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("pathwarden {cluster} TLS CA"));
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let cert = params
        .self_signed(&key)
        .map_err(|e| Error::internal(format!("ca self-sign: {e}")))?;
    Ok(TlsCa {
        cert_pem: cert.pem(),
        key_sealed: enc.seal(key.serialize_pem().as_bytes())?,
    })
}

fn generate_jwt_ca(enc: &Encryptor) -> Result<JwtCa> {
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| Error::internal(format!("jwt keygen: {e}")))?;
    let public_pem = key.public_key_pem();
    let kid = key_id(public_pem.as_bytes());
    Ok(JwtCa {
        kid,
        public_pem,
        private_sealed: enc.seal(key.serialize_pem().as_bytes())?,
    })
}

fn generate_ssh_ca(enc: &Encryptor) -> Result<SshCa> {
    use rand_core::OsRng;
    use ssh_key::{Algorithm, PrivateKey};
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .map_err(|e| Error::internal(format!("ssh ca keygen: {e}")))?;
    let public_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|e| Error::internal(format!("ssh ca pub encode: {e}")))?;
    let private_openssh = key
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|e| Error::internal(format!("ssh ca priv encode: {e}")))?;
    Ok(SshCa {
        private_sealed: enc.seal(private_openssh.as_bytes())?,
        public_openssh,
    })
}

fn key_id(public: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, public);
    hex::encode(&digest.as_ref()[..8])
}

#[async_trait]
impl Issuer for CertAuthority {
    async fn issue_tls(&self, req: TlsCertReq) -> Result<CertPair> {
        use rcgen::{
            CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair, SanType,
        };

        let (ca_cert_pem, ca_key_pem) = self.newest_tls()?;
        let ca_key = KeyPair::from_pem(&ca_key_pem)
            .map_err(|e| Error::internal(format!("load ca key: {e}")))?;
        let ca_params = CertificateParams::from_ca_cert_pem(&ca_cert_pem)
            .map_err(|e| Error::internal(format!("load ca cert: {e}")))?;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| Error::internal(format!("reconstruct ca: {e}")))?;

        let leaf_key =
            KeyPair::generate().map_err(|e| Error::internal(format!("leaf keygen: {e}")))?;
        let mut params = CertificateParams::new(Vec::new())
            .map_err(|e| Error::internal(format!("leaf params: {e}")))?;

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, req.username.clone());
        // StreetAddress (OID 2.5.4.9) carries the cluster name; rcgen has no named variant for it.
        dn.push(DnType::CustomDnType(vec![2, 5, 4, 9]), req.cluster.clone());
        if let Some(first) = req.roles.first() {
            dn.push(DnType::OrganizationName, first.clone());
        }
        params.distinguished_name = dn;
        params.subject_alt_names.push(SanType::DnsName(
            req.username
                .clone()
                .try_into()
                .map_err(|e| Error::bad_parameter(format!("username not a valid SAN: {e}")))?,
        ));

        let now = SystemTime::now();
        let not_before = now - Duration::from_secs(60);
        let not_after = now + req.ttl;
        params.not_before = offset_dt(not_before)?;
        params.not_after = offset_dt(not_after)?;

        // Authoritative roles + traits + flags as custom extensions.
        let roles_json = serde_json::to_vec(&req.roles)
            .map_err(|e| Error::internal(format!("roles json: {e}")))?;
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &oid_vec(pw_identity::OID_ROLES)?,
                roles_json,
            ));
        let traits_json = serde_json::to_vec(&req.traits)
            .map_err(|e| Error::internal(format!("traits json: {e}")))?;
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &oid_vec(pw_identity::OID_TRAITS)?,
                traits_json,
            ));
        if req.renewable {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_RENEWABLE)?,
                    vec![1u8],
                ));
        }
        if let Some(bot) = &req.bot_name {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_BOT_NAME)?,
                    bot.as_bytes().to_vec(),
                ));
        }
        if let Some(ip) = &req.pinned_ip {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_PINNED_IP)?,
                    ip.to_string().into_bytes(),
                ));
        }
        if let Some(route) = &req.route_to_app {
            let route_json = serde_json::to_vec(route)
                .map_err(|e| Error::internal(format!("route json: {e}")))?;
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_ROUTE_TO_APP)?,
                    route_json,
                ));
        }
        if let Some(route) = &req.route_to_database {
            let route_json = serde_json::to_vec(route)
                .map_err(|e| Error::internal(format!("database route json: {e}")))?;
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_ROUTE_TO_DATABASE)?,
                    route_json,
                ));
        }
        if let Some(cluster) = &req.route_to_cluster {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_ROUTE_TO_CLUSTER)?,
                    cluster.as_bytes().to_vec(),
                ));
        }
        // Bot-instance id + generation counter for renewable bot certs (Req 1.1); absent otherwise (1.7).
        if let Some(instance) = &req.bot_instance {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_BOT_INSTANCE)?,
                    instance.as_bytes().to_vec(),
                ));
        }
        if let Some(generation) = req.generation {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_GENERATION)?,
                    generation.to_string().into_bytes(),
                ));
        }
        // Per-session MFA marker: presence encodes truth, mirroring OID_RENEWABLE (REQ-133/137).
        if req.mfa_verified {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &oid_vec(pw_identity::OID_MFA_VERIFIED)?,
                    vec![1u8],
                ));
        }

        let leaf = params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .map_err(|e| Error::internal(format!("sign leaf: {e}")))?;
        Ok(CertPair {
            cert_pem: leaf.pem(),
            key_pem: leaf_key.serialize_pem(),
        })
    }

    async fn issue_ssh_user(&self, req: SshUserReq) -> Result<CertPair> {
        self.issue_ssh(
            ssh_key::certificate::CertType::User,
            &req.username,
            &req.principals,
            req.ttl,
        )
    }

    async fn issue_ssh_host(&self, req: SshHostReq) -> Result<CertPair> {
        self.issue_ssh(
            ssh_key::certificate::CertType::Host,
            &req.node_name,
            &req.principals,
            req.ttl,
        )
    }

    async fn issue_jwt_app(&self, req: JwtAppReq) -> Result<(String, SystemTime)> {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        let guard = self.jwt.read();
        let ca = guard
            .last()
            .ok_or_else(|| Error::unavailable("no active JWT CA"))?;
        let key_pem = String::from_utf8(self.enc.open(&ca.private_sealed)?)
            .map_err(|e| Error::internal(format!("jwt key utf8: {e}")))?;
        let enc_key = EncodingKey::from_ec_pem(key_pem.as_bytes())
            .map_err(|e| Error::internal(format!("jwt enc key: {e}")))?;
        let iat = now_secs()?;
        let exp = iat + req.ttl.as_secs();
        let claims = AppJwtClaims {
            sub: req.username,
            roles: req.roles,
            traits: req.traits,
            app_name: req.app_name,
            session_id: req.session_id,
            iss: self.cluster.clone(),
            aud: req.audience,
            iat,
            exp,
        };
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(ca.kid.clone());
        let token = encode(&header, &claims, &enc_key)
            .map_err(|e| Error::internal(format!("jwt encode: {e}")))?;
        Ok((token, SystemTime::UNIX_EPOCH + Duration::from_secs(exp)))
    }

    async fn ca_certs(&self, t: CaType) -> Result<Vec<String>> {
        match t {
            CaType::Tls => Ok(self
                .tls
                .read()
                .iter()
                .rev()
                .map(|c| c.cert_pem.clone())
                .collect()),
            CaType::Jwt => Ok(self
                .jwt
                .read()
                .iter()
                .rev()
                .map(|c| c.public_pem.clone())
                .collect()),
            CaType::Ssh => Ok(self
                .ssh
                .read()
                .iter()
                .rev()
                .map(|c| c.public_openssh.clone())
                .collect()),
        }
    }

    async fn rotate(&self, t: CaType) -> Result<()> {
        // Append the new key under the write lock, snapshot the class, then (if durable) re-persist
        // the whole class outside the lock — the guard is not held across the await.
        match t {
            CaType::Tls => {
                let ca = generate_tls_ca(&self.cluster, &self.enc)?;
                let snapshot = {
                    let mut g = self.tls.write();
                    g.push(ca);
                    g.clone()
                };
                if let Some(store) = &self.store {
                    persist_class(store, CA_TLS_KEY, &snapshot).await?;
                }
            }
            CaType::Jwt => {
                let ca = generate_jwt_ca(&self.enc)?;
                let snapshot = {
                    let mut g = self.jwt.write();
                    g.push(ca);
                    g.clone()
                };
                if let Some(store) = &self.store {
                    persist_class(store, CA_JWT_KEY, &snapshot).await?;
                }
            }
            CaType::Ssh => {
                let ca = generate_ssh_ca(&self.enc)?;
                let snapshot = {
                    let mut g = self.ssh.write();
                    g.push(ca);
                    g.clone()
                };
                if let Some(store) = &self.store {
                    persist_class(store, CA_SSH_KEY, &snapshot).await?;
                }
            }
        }
        Ok(())
    }

    fn jwt_keys(&self) -> Result<(String, Vec<String>)> {
        self.jwt_signing_material()
    }
}

impl CertAuthority {
    fn issue_ssh(
        &self,
        cert_type: ssh_key::certificate::CertType,
        key_id: &str,
        principals: &[String],
        ttl: Duration,
    ) -> Result<CertPair> {
        use rand_core::OsRng;
        use ssh_key::certificate::Builder;
        use ssh_key::{Algorithm, PrivateKey};

        let guard = self.ssh.read();
        let ca = guard
            .last()
            .ok_or_else(|| Error::unavailable("no active SSH CA"))?;
        let ca_key_openssh = String::from_utf8(self.enc.open(&ca.private_sealed)?)
            .map_err(|e| Error::internal(format!("ssh ca utf8: {e}")))?;
        let ca_key = PrivateKey::from_openssh(&ca_key_openssh)
            .map_err(|e| Error::internal(format!("load ssh ca: {e}")))?;

        let subject_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
            .map_err(|e| Error::internal(format!("ssh subject keygen: {e}")))?;
        let valid_after = now_secs()?;
        let valid_before = valid_after + ttl.as_secs();
        let mut builder = Builder::new_with_random_nonce(
            &mut OsRng,
            subject_key.public_key(),
            valid_after,
            valid_before,
        )
        .map_err(|e| Error::internal(format!("ssh builder: {e}")))?;
        builder
            .cert_type(cert_type)
            .map_err(|e| Error::internal(format!("ssh cert type: {e}")))?;
        builder
            .key_id(key_id)
            .map_err(|e| Error::internal(format!("ssh key id: {e}")))?;
        for p in principals {
            builder
                .valid_principal(p)
                .map_err(|e| Error::internal(format!("ssh principal: {e}")))?;
        }
        let cert = builder
            .sign(&ca_key)
            .map_err(|e| Error::internal(format!("ssh sign: {e}")))?;
        let cert_openssh = cert
            .to_openssh()
            .map_err(|e| Error::internal(format!("ssh cert encode: {e}")))?;
        let key_openssh = subject_key
            .to_openssh(ssh_key::LineEnding::LF)
            .map_err(|e| Error::internal(format!("ssh key encode: {e}")))?
            .to_string();
        Ok(CertPair {
            cert_pem: cert_openssh,
            key_pem: key_openssh,
        })
    }
}

fn offset_dt(t: SystemTime) -> Result<time::OffsetDateTime> {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| Error::internal("time before epoch"))?
        .as_secs() as i64;
    time::OffsetDateTime::from_unix_timestamp(secs)
        .map_err(|e| Error::internal(format!("offset datetime: {e}")))
}

/// Decode the DER of the first certificate in a PEM string (helper for callers/tests).
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let mut in_der = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        if line.starts_with("-----BEGIN") {
            in_der = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if in_der {
            b64.push_str(line.trim());
        }
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| Error::bad_parameter(format!("pem base64: {e}")))
}

/// Convenience for callers building an [`Identity`] from a TLS request's principal fields.
pub fn identity_of(req: &TlsCertReq) -> Identity {
    Identity {
        username: req.username.clone(),
        roles: req.roles.clone(),
        traits: req.traits.clone(),
        mfa_verified: req.mfa_verified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_identity::parse_cert_der;
    use pw_test_support::{required, TestResult};
    use std::collections::BTreeMap;

    fn ca() -> TestResult<CertAuthority> {
        Ok(CertAuthority::new(
            "test-cluster",
            Encryptor::from_master(b"unit-test-key")?,
        )?)
    }

    fn sample_traits() -> Traits {
        let mut t: BTreeMap<String, Vec<String>> = BTreeMap::new();
        t.insert("logins".into(), vec!["alice".into(), "root".into()]);
        t.insert("env".into(), vec!["prod".into()]);
        t
    }

    #[tokio::test]
    async fn tls_roundtrips_every_oid() -> TestResult {
        let ca = ca()?;
        let route = RouteToApp {
            name: "web".into(),
            session_id: "sess-1".into(),
            target_port: 8080,
            cluster: "test-cluster".into(),
        };
        let database_route = RouteToDatabase {
            resource: "payments".into(),
            protocol: "postgresql".into(),
            session_id: "db-sess-1".into(),
        };
        let req = TlsCertReq {
            username: "alice".into(),
            roles: vec!["viewer".into(), "dev".into()],
            traits: sample_traits(),
            cluster: "test-cluster".into(),
            ttl: Duration::from_secs(3600),
            renewable: true,
            bot_name: Some("bot-7".into()),
            pinned_ip: Some("10.0.0.5".parse()?),
            route_to_app: Some(route.clone()),
            route_to_cluster: Some("leaf-east".into()),
            bot_instance: Some("inst-abc".into()),
            generation: Some(7),
            mfa_verified: false,
            route_to_database: Some(database_route.clone()),
        };
        let pair = ca.issue_tls(req).await?;
        let der = pem_to_der(&pair.cert_pem)?;
        let parsed = parse_cert_der(&der)?;

        assert_eq!(parsed.identity.username, "alice");
        assert_eq!(parsed.identity.roles, vec!["viewer", "dev"]);
        assert_eq!(parsed.cluster, "test-cluster");
        assert_eq!(parsed.identity.traits, sample_traits());
        assert!(parsed.renewable);
        assert_eq!(parsed.bot_name.as_deref(), Some("bot-7"));
        assert_eq!(parsed.pinned_ip, Some("10.0.0.5".parse()?));
        assert_eq!(parsed.route_to_app, Some(route));
        assert_eq!(parsed.route_to_database, Some(database_route));
        assert_eq!(parsed.route_to_cluster.as_deref(), Some("leaf-east"));
        assert_eq!(parsed.bot_instance.as_deref(), Some("inst-abc"));
        assert_eq!(parsed.generation, Some(7));
        // This req did not set mfa_verified, so the marker must be absent.
        assert!(!parsed.identity.mfa_verified);
        Ok(())
    }

    #[tokio::test]
    async fn mfa_verified_flag_stamps_and_omits_the_marker() -> TestResult {
        let ca = ca()?;
        // With the flag set, the issued cert carries the MFAVerified marker (REQ-133).
        let mut req = tls_req("alice");
        req.mfa_verified = true;
        let pair = ca.issue_tls(req).await?;
        let parsed = parse_cert_der(&pem_to_der(&pair.cert_pem)?)?;
        assert!(parsed.identity.mfa_verified, "flag set -> marker present");

        // Without it, no marker (REQ-137).
        let pair = ca.issue_tls(tls_req("bob")).await?;
        let parsed = parse_cert_der(&pem_to_der(&pair.cert_pem)?)?;
        assert!(!parsed.identity.mfa_verified, "flag unset -> no marker");
        Ok(())
    }

    #[tokio::test]
    async fn non_renewable_cert_has_no_renewable_flag() -> TestResult {
        let ca = ca()?;
        let req = TlsCertReq {
            username: "bob".into(),
            roles: vec!["viewer".into()],
            traits: Traits::new(),
            cluster: "c".into(),
            ttl: Duration::from_secs(600),
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
        };
        let pair = ca.issue_tls(req).await?;
        let parsed = parse_cert_der(&pem_to_der(&pair.cert_pem)?)?;
        assert!(!parsed.renewable);
        assert_eq!(parsed.bot_name, None);
        // A non-renewable cert embeds neither the instance nor the generation OID (Req 1.7).
        assert_eq!(parsed.bot_instance, None);
        assert_eq!(parsed.generation, None);
        Ok(())
    }

    #[tokio::test]
    async fn tls_rotation_keeps_old_ca_active() -> TestResult {
        let ca = ca()?;
        let before = ca.ca_certs(CaType::Tls).await?;
        assert_eq!(before.len(), 1);
        ca.rotate(CaType::Tls).await?;
        let after = ca.ca_certs(CaType::Tls).await?;
        assert_eq!(after.len(), 2, "old + new CA both active during grace");
        // Newest is first; the old CA is still present.
        let old_ca = required(before.first(), "initial TLS CA list is empty")?;
        assert!(after.contains(old_ca));
        Ok(())
    }

    #[tokio::test]
    async fn jwt_issues_and_decodes() -> TestResult {
        use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
        let ca = ca()?;
        let req = JwtAppReq {
            username: "carol".into(),
            roles: vec!["app".into()],
            traits: Traits::new(),
            app_name: "grafana".into(),
            session_id: "s9".into(),
            audience: "grafana.example.com".into(),
            ttl: Duration::from_secs(3600),
        };
        let (token, exp) = ca.issue_jwt_app(req).await?;
        assert!(exp > SystemTime::now());

        let pubs = ca.ca_certs(CaType::Jwt).await?;
        let public_key = required(pubs.first(), "JWT CA list is empty")?;
        let key = DecodingKey::from_ec_pem(public_key.as_bytes())?;
        let mut v = Validation::new(Algorithm::ES256);
        v.set_audience(&["grafana.example.com"]);
        let data = decode::<AppJwtClaims>(&token, &key, &v)?;
        assert_eq!(data.claims.sub, "carol");
        assert_eq!(data.claims.app_name, "grafana");
        assert_eq!(data.claims.iss, "test-cluster");
        Ok(())
    }

    fn tls_req(username: &str) -> TlsCertReq {
        TlsCertReq {
            username: username.into(),
            roles: vec!["viewer".into()],
            traits: Traits::new(),
            cluster: "c".into(),
            ttl: Duration::from_secs(3600),
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_cluster: None,
            bot_instance: None,
            generation: None,
            mfa_verified: false,
            route_to_database: None,
        }
    }

    #[tokio::test]
    async fn load_or_init_persists_then_reloads_identical_keys() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let ca1 = CertAuthority::load_or_init(
            "c",
            Encryptor::from_master(b"persist-key")?,
            backend.clone(),
        )
        .await?;
        let tls1 = ca1.ca_certs(CaType::Tls).await?;
        let ssh1 = ca1.ca_certs(CaType::Ssh).await?;
        let jwt1 = ca1.ca_certs(CaType::Jwt).await?;
        // A cert issued before the "restart".
        let pre = ca1.issue_tls(tls_req("alice")).await?;
        drop(ca1);

        // Reload with the SAME sealing key + backend: every class must come back identical.
        let ca2 = CertAuthority::load_or_init(
            "c",
            Encryptor::from_master(b"persist-key")?,
            backend.clone(),
        )
        .await?;
        assert_eq!(ca2.ca_certs(CaType::Tls).await?, tls1, "TLS CA persists");
        assert_eq!(ca2.ca_certs(CaType::Ssh).await?, ssh1, "SSH CA persists");
        assert_eq!(ca2.ca_certs(CaType::Jwt).await?, jwt1, "JWT CA persists");

        // The pre-restart cert chains to the reloaded CA: its issuer CA cert is byte-identical (so
        // the signing key is preserved), and the reloaded CA can still open its sealed key to issue.
        assert!(
            !pre.cert_pem.is_empty(),
            "pre-restart certificate was issued"
        );
        assert!(
            ca2.issue_tls(tls_req("bob")).await.is_ok(),
            "reloaded CA still issues"
        );
        Ok(())
    }

    #[tokio::test]
    async fn load_or_init_changed_sealing_key_is_access_denied() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let ca1 =
            CertAuthority::load_or_init("c", Encryptor::from_master(b"key-1")?, backend.clone())
                .await?;
        drop(ca1);
        // A different sealing key must NOT silently regenerate the CA — it must fail closed.
        let err =
            CertAuthority::load_or_init("c", Encryptor::from_master(b"key-2")?, backend.clone())
                .await;
        assert!(
            matches!(err, Err(Error::AccessDenied(_))),
            "changed key denies, not regenerates"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rotation_history_survives_reload() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let ca1 = CertAuthority::load_or_init("c", Encryptor::from_master(b"k")?, backend.clone())
            .await?;
        ca1.rotate(CaType::Tls).await?;
        let before = ca1.ca_certs(CaType::Tls).await?;
        assert_eq!(before.len(), 2, "old + new TLS CA after rotate");
        drop(ca1);

        let ca2 = CertAuthority::load_or_init("c", Encryptor::from_master(b"k")?, backend.clone())
            .await?;
        let after = ca2.ca_certs(CaType::Tls).await?;
        assert_eq!(
            after, before,
            "rotated CA set (both keys, newest-first) persists across reload"
        );
        Ok(())
    }

    #[tokio::test]
    async fn new_ca_does_not_persist() -> TestResult {
        // The in-memory constructor must not touch a backend; two `new` CAs differ.
        let a = CertAuthority::new("c", Encryptor::from_master(b"k")?)?;
        let b = CertAuthority::new("c", Encryptor::from_master(b"k")?)?;
        assert_ne!(
            a.ca_certs(CaType::Tls).await?,
            b.ca_certs(CaType::Tls).await?,
            "non-persistent CAs generate fresh keys each time"
        );
        Ok(())
    }

    #[tokio::test]
    async fn ssh_user_cert_issues_with_principal() -> TestResult {
        let ca = ca()?;
        let req = SshUserReq {
            username: "alice".into(),
            principals: vec!["alice".into(), "root".into()],
            ttl: Duration::from_secs(3600),
        };
        let pair = ca.issue_ssh_user(req).await?;
        let cert = ssh_key::Certificate::from_openssh(&pair.cert_pem)?;
        assert!(cert.valid_principals().iter().any(|p| p == "alice"));
        assert_eq!(cert.cert_type(), ssh_key::certificate::CertType::User);
        Ok(())
    }
}
