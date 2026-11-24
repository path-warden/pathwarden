//! Audited, sealed serving identities survive a restart during a TLS trust handoff.

use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_ca::{CaType, CertPair, Encryptor, Issuer, RotationPhase, TlsCertReq, TrustView};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

const RENEW_MARGIN: Duration = Duration::from_secs(120);
const CERT_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, Serialize, Deserialize)]
struct Material {
    cert_pem: String,
    key_pem: String,
    issuance: ReleaseRef,
    generation: u64,
}

impl Material {
    fn expires(&self) -> Result<SystemTime> {
        Ok(pw_identity::parse_cert_der(&pw_ca::pem_to_der(&self.cert_pem)?)?.not_after)
    }
    fn pair(&self) -> CertPair {
        CertPair {
            cert_pem: self.cert_pem.clone(),
            key_pem: self.key_pem.clone(),
            release_ref: self.issuance.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    cluster: String,
    name: String,
    serving: Material,
    pending: Option<Material>,
    release: ReleaseRef,
}

pub(super) struct Selection {
    pub pair: CertPair,
    pub generation: u64,
    pub pending: Option<CertPair>,
    pub switch_at: Option<SystemTime>,
}

pub(super) struct Store {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    enc: Arc<Encryptor>,
    cluster: String,
    name: String,
    key: String,
}

impl Store {
    pub fn new(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        enc: Arc<Encryptor>,
        cluster: String,
        name: String,
    ) -> Result<Self> {
        if !audit.is_bound_to(backend.as_ref()) {
            return Err(Error::access_denied(
                "serving identity audit/backend mismatch",
            ));
        }
        let digest = Sha256::digest(
            serde_json::to_vec(&(&cluster, &name))
                .map_err(|_| Error::internal("serving identity scope encoding"))?,
        );
        Ok(Self {
            backend,
            audit,
            enc,
            cluster,
            name,
            key: format!("/proxy/serving-identities/{digest:x}"),
        })
    }

    async fn load(&self) -> Result<(Option<Record>, Condition)> {
        match self.backend.get(&self.key).await {
            Ok(item) => {
                let record: Record = serde_json::from_slice(&self.enc.open(&item.value)?)
                    .map_err(|_| Error::access_denied("invalid sealed serving identity"))?;
                if record.cluster != self.cluster || record.name != self.name {
                    return Err(Error::access_denied("serving identity scope mismatch"));
                }
                let receipt = self.audit.check_release(&record.release).await?;
                if receipt.committed_revision != item.revision {
                    return Err(Error::access_denied(
                        "serving identity publication proof mismatch",
                    ));
                }
                Ok((
                    Some(record),
                    Condition::Revision {
                        key: self.key.clone(),
                        revision: item.revision,
                    },
                ))
            }
            Err(Error::NotFound(_)) => Ok((
                None,
                Condition::Absent {
                    key: self.key.clone(),
                },
            )),
            Err(error) => Err(error),
        }
    }

    async fn verify(&self, material: &Material, view: &TrustView) -> Result<()> {
        let der = pw_ca::pem_to_der(&material.cert_pem)?;
        let source = pw_identity::parse_cert_der(&der)?;
        if source.cluster != self.cluster
            || source.identity.username != self.name
            || source.identity.roles.len() != 1
            || source.identity.roles.first().map(String::as_str) != Some("proxy")
        {
            return Err(Error::access_denied("serving certificate scope mismatch"));
        }
        pw_identity::TransportContext::from_verified_der(&der, view.public_keys(), None)?;
        self.audit.check_release(&material.issuance).await?;
        self.backend.watermark(&source.subject_authority).await?;
        view.check(SystemTime::now())
    }

    async fn issue(
        &self,
        ca: &dyn Issuer,
        view: &TrustView,
        required_until: Option<SystemTime>,
    ) -> Result<Material> {
        // X.509 NotAfter has whole-second precision. Round up, never truncate the
        // last already-issued old-only view's subsecond deadline.
        let ttl = match required_until {
            Some(end) => {
                let seconds = end
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_err(|_| Error::unavailable("serving handoff predates epoch"))?
                    .as_secs()
                    .checked_add(1)
                    .ok_or_else(|| Error::unavailable("serving lifetime overflow"))?;
                SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_secs(seconds))
                    .ok_or_else(|| Error::unavailable("serving deadline overflow"))?
                    .duration_since(SystemTime::now())
                    .map_err(|_| Error::unavailable("serving handoff deadline elapsed"))?
                    .max(CERT_TTL)
            }
            None => CERT_TTL,
        };
        let pair = ca
            .issue_tls(TlsCertReq {
                username: self.name.clone(),
                checks: view.authority_checks(),
                roles: vec!["proxy".into()],
                traits: Default::default(),
                cluster: self.cluster.clone(),
                ttl,
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                host_binding: None,
                generation: None,
                mfa_verified: false,
                operation_id: uuid::Uuid::new_v4().to_string(),
                actor: "system".into(),
                expires: None,
            })
            .await?;
        let material = Material {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            issuance: pair.release_ref,
            generation: view.generation(),
        };
        let expiry = material.expires()?;
        if required_until.is_some_and(|end| expiry < end) {
            return Err(Error::unavailable(
                "issued serving identity cannot cover trust handoff",
            ));
        }
        self.verify(&material, view).await?;
        Ok(material)
    }

    async fn save(
        &self,
        mut record: Record,
        condition: Condition,
        view: &TrustView,
    ) -> Result<Record> {
        let operation = uuid::Uuid::new_v4().to_string();
        let event = AuditEvent::new("proxy.serving_identity.published")
            .for_operation(&operation, "outcome")
            .with("actor", "system")
            .with("cluster", &self.cluster)
            .with("name", &self.name)
            .with(
                "certificate",
                pw_identity::certificate_fingerprint(&pw_ca::pem_to_der(&record.serving.cert_pem)?),
            );
        record.release = event.release_ref();
        let value = self.enc.seal(
            &serde_json::to_vec(&record)
                .map_err(|_| Error::internal("serving identity encoding"))?,
        )?;
        let mut checks = view.authority_checks();
        checks.push(condition);
        // The publication proof is durable; validity comes from the certificates
        // and current finite view, not an expiring permission to read a cache row.
        self.audit
            .commit(
                AuditIntent::new(event, checks.clone(), None),
                Batch {
                    operation_id: operation,
                    checks,
                    writes: vec![Mutation::Put(Item::new(self.key.clone(), value))],
                },
            )
            .await?;
        Ok(record)
    }

    pub async fn refresh(&self, ca: &dyn Issuer, view: &TrustView) -> Result<Selection> {
        let now = SystemTime::now();
        view.check(now)?;
        let status = ca.rotation_status(CaType::Tls).await?;
        if status.phase != view.phase()
            || status.generation != view.generation()
            || status.operation_id != view.as_signed().operation_id
        {
            return Err(Error::unavailable(
                "serving identity phase changed during refresh",
            ));
        }
        let (stored, condition) = self.load().await?;
        let handoff = status
            .old_only_until
            .filter(|end| status.phase == RotationPhase::Committed && now < *end);
        let mut changed = false;
        let mut record = if let Some(end) = handoff {
            let mut record = stored.ok_or_else(|| {
                Error::unavailable("old serving identity absent during trust handoff")
            })?;
            if Some(record.serving.generation) != status.previous_generation
                || record.serving.expires()? < end
            {
                return Err(Error::unavailable(
                    "old serving identity cannot cover live old-only views",
                ));
            }
            self.verify(&record.serving, view).await?;
            let ready = record
                .pending
                .as_ref()
                .map(|next| {
                    Ok::<_, Error>(next.generation == view.generation() && next.expires()? > end)
                })
                .transpose()?
                .unwrap_or(false);
            if !ready {
                let required = end
                    .checked_add(RENEW_MARGIN)
                    .ok_or_else(|| Error::unavailable("staged serving lifetime overflow"))?;
                record.pending = Some(self.issue(ca, view, Some(required)).await?);
                changed = true;
            }
            record
        } else {
            let required_until = (status.phase == RotationPhase::Prepared)
                .then_some(status.old_only_until)
                .flatten();
            let minimum = now
                .checked_add(RENEW_MARGIN)
                .ok_or_else(|| Error::unavailable("serving renewal deadline overflow"))?;
            let usable = |material: &Material, minimum| -> Result<bool> {
                let end = material.expires()?;
                Ok(material.generation == view.generation()
                    && end > minimum
                    && required_until.is_none_or(|required| end >= required))
            };
            match stored {
                Some(mut record) => {
                    if !usable(&record.serving, minimum)? {
                        record.serving = match record.pending.take() {
                            Some(material) if usable(&material, now)? => material,
                            _ => self.issue(ca, view, required_until).await?,
                        };
                        changed = true;
                    }
                    record
                }
                None => {
                    let serving = self.issue(ca, view, required_until).await?;
                    let release = serving.issuance.clone();
                    changed = true;
                    Record {
                        cluster: self.cluster.clone(),
                        name: self.name.clone(),
                        serving,
                        pending: None,
                        release,
                    }
                }
            }
        };
        self.verify(&record.serving, view).await?;
        if let Some(next) = &record.pending {
            self.verify(next, view).await?;
        }
        if changed {
            record = self.save(record, condition, view).await?;
        }
        view.check(SystemTime::now())?;
        Ok(Selection {
            pair: record.serving.pair(),
            generation: record.serving.generation,
            pending: record.pending.as_ref().map(Material::pair),
            switch_at: handoff,
        })
    }
}

/// One publication owner serializes positioned CA changes, renewal, and timed presentation.
pub(super) struct Runtime {
    ca: Arc<dyn Issuer>,
    store: Store,
    ingress: Arc<pw_proxy::Ingress>,
    client: Arc<pw_authclient::Client>,
    peers: Arc<pw_auth::ProxyAssertionPeers>,
    consumer: String,
    state: tokio::sync::Mutex<(Selection, TrustView)>,
}

impl Runtime {
    pub fn new(
        ca: Arc<dyn Issuer>,
        store: Store,
        ingress: Arc<pw_proxy::Ingress>,
        client: Arc<pw_authclient::Client>,
        peers: Arc<pw_auth::ProxyAssertionPeers>,
        selection: Selection,
        view: TrustView,
    ) -> Self {
        Self {
            ca,
            store,
            ingress,
            client,
            peers,
            consumer: format!("proxy-serving:{}", uuid::Uuid::new_v4()),
            state: tokio::sync::Mutex::new((selection, view)),
        }
    }

    fn install(&self, pair: &CertPair, view: &TrustView, changed: bool) -> Result<()> {
        if changed {
            self.peers.register(&pw_ca::pem_to_der(&pair.cert_pem)?)?;
            self.ingress.reload_server_identity_for_trust(
                &pair.cert_pem,
                &pair.key_pem,
                view,
                Vec::new(),
            )?;
            self.client
                .set_identity(&pair.cert_pem, &pair.key_pem, view.clone())?;
        } else {
            self.ingress.reload_ca_trust(view, Vec::new())?;
            self.client.set_trust(view.clone())?;
        }
        Ok(())
    }

    pub async fn refresh(&self) -> Result<()> {
        let mut state = self.state.lock().await;
        let now = SystemTime::now();
        // This key and its issuance/publication proof were already durable before
        // staging. Activation at the durable deadline needs no new signing or I/O.
        if state.0.switch_at.is_some_and(|end| now >= end) && state.1.check(now).is_ok() {
            if let Some(pair) = state.0.pending.as_ref() {
                self.install(pair, &state.1, true)?;
            }
            if let Some(pair) = state.0.pending.take() {
                state.0.pair = pair;
                state.0.generation = state.1.generation();
                state.0.switch_at = None;
            }
        }
        self.ca.reconcile_rotations().await?;
        let view = self.ca.trust_view(CaType::Tls).await?;
        let selection = self.store.refresh(self.ca.as_ref(), &view).await?;
        self.install(
            &selection.pair,
            &view,
            selection.pair.cert_pem != state.0.pair.cert_pem,
        )?;
        let mut checks = view.authority_checks();
        checks.extend(
            pw_identity::parse_cert_der(&pw_ca::pem_to_der(&selection.pair.cert_pem)?)?
                .subject_authority,
        );
        *state = (selection, view.clone());
        // Prepared is acknowledged only after a durable old-root identity covers
        // every old-only view, and the complete serving/client snapshot is installed.
        self.ca
            .acknowledge_trust(view.into_signed(), &self.consumer, "system", checks)
            .await
    }

    pub fn task(self: &Arc<Self>) -> pw_backend::authority::AuthorityTask {
        let runtime = self.clone();
        pw_backend::authority::AuthorityTask::spawn(
            "proxy identity renewal",
            move |shutdown| async move {
                let mut retry = false;
                loop {
                    let delay = {
                        let state = runtime.state.lock().await;
                        let interval = Duration::from_secs(if retry { 1 } else { 60 });
                        if retry {
                            interval
                        } else {
                            state.0.switch_at.map_or(interval, |end| {
                                end.duration_since(SystemTime::now())
                                    .unwrap_or(Duration::ZERO)
                                    .min(interval)
                            })
                        }
                    };
                    let result = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        result = async {
                            tokio::time::sleep(delay).await;
                            tokio::time::timeout(Duration::from_secs(5), runtime.refresh()).await
                                .map_err(|_| Error::unavailable("proxy identity refresh deadline exceeded"))?
                        } => result,
                    };
                    match result {
                        Ok(()) => retry = false,
                        Err(error @ (Error::Unavailable(_) | Error::HistoryUnavailable(_))) => {
                            tracing::warn!(%error, "proxy identity unavailable; finite serving bounds remain enforced");
                            retry = true;
                        }
                        Err(error) => return Err(error),
                    }
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::{required, TestResult};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn handshake(ingress: &pw_proxy::Ingress, roots: &[String]) -> TestResult<bool> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let config = pw_tls::client_config(roots, None, &[pw_mux::ALPN_HTTP11])?;
        let serve = async {
            let (tcp, _) = listener.accept().await?;
            if let Ok(mut accepted) = ingress.accept_local(tcp).await {
                accepted.stream.write_all(b"accepted").await?;
                accepted.stream.shutdown().await?;
            }
            Ok::<_, std::io::Error>(())
        };
        let connect = async {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
                .await?;
            let mut reply = [0; 8];
            tls.read_exact(&mut reply).await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(reply == *b"accepted")
        };
        let (server, client) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(serve, connect)
        })
        .await?;
        server?;
        Ok(matches!(client, Ok(true)))
    }

    async fn runtime(
        ca: Arc<pw_ca::CertAuthority>,
        store: Store,
    ) -> TestResult<(Arc<Runtime>, Arc<pw_proxy::Ingress>)> {
        let view = ca.trust_view(CaType::Tls).await?;
        let selection = store.refresh(ca.as_ref(), &view).await?;
        let ingress = Arc::new(pw_proxy::Ingress::from_pem(
            &selection.pair.cert_pem,
            &selection.pair.key_pem,
            view.public_keys(),
        )?);
        ingress.reload_ca_trust(&view, Vec::new())?;
        let client = Arc::new(pw_authclient::Client::with_trust_identity(
            "localhost:443",
            &selection.pair.cert_pem,
            &selection.pair.key_pem,
            view.clone(),
        )?);
        let peers = Arc::new(pw_auth::ProxyAssertionPeers::default());
        peers.register(&pw_ca::pem_to_der(&selection.pair.cert_pem)?)?;
        let runtime = Arc::new(Runtime::new(
            ca,
            store,
            ingress.clone(),
            client,
            peers,
            selection,
            view,
        ));
        runtime.refresh().await?;
        Ok((runtime, ingress))
    }

    #[tokio::test]
    async fn prepared_serving_identity_covers_full_old_only_lifetime() -> TestResult {
        let backend: Arc<dyn Backend> = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let enc = Arc::new(Encryptor::from_master(b"serving-lifetime-rounding")?);
        let ca = Arc::new(
            pw_ca::CertAuthority::load_or_init_with_policy(
                "handoff",
                enc.clone(),
                backend.clone(),
                audit.clone(),
                pw_ca::RotationPolicy::new(CERT_TTL * 2, Duration::from_secs(1), CERT_TTL)?,
            )
            .await?,
        );
        let store = Store::new(backend, audit, enc, "handoff".into(), "localhost".into())?;
        let (runtime, ingress) = runtime(ca.clone(), store).await?;
        ca.prepare_rotation(CaType::Tls, "full-lifetime", "test", Vec::new())
            .await?;
        let status = ca.rotation_status(CaType::Tls).await?;
        runtime.refresh().await?;
        let state = runtime.state.lock().await;
        let source = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&state.0.pair.cert_pem)?)?;
        assert!(source.not_after >= required(status.old_only_until, "old-only deadline")?);
        assert!(handshake(&ingress, state.1.public_keys()).await?);
        drop(state);
        ca.commit_rotation(CaType::Tls, "full-lifetime", "test", Vec::new())
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn restart_preserves_old_only_clients_until_durable_handoff() -> TestResult {
        let backend: Arc<dyn Backend> = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let enc = Arc::new(Encryptor::from_master(b"serving-handoff")?);
        let policy = pw_ca::RotationPolicy::new(
            Duration::from_secs(10),
            Duration::from_secs(1),
            Duration::from_secs(3),
        )?;
        let ca = Arc::new(
            pw_ca::CertAuthority::load_or_init_with_policy(
                "handoff",
                enc.clone(),
                backend.clone(),
                audit.clone(),
                policy,
            )
            .await?,
        );
        let store = || {
            Store::new(
                backend.clone(),
                audit.clone(),
                enc.clone(),
                "handoff".into(),
                "localhost".into(),
            )
        };
        let (first, ingress) = runtime(ca.clone(), store()?).await?;
        let old = ca.trust_view(CaType::Tls).await?;
        ca.prepare_rotation(CaType::Tls, "handoff-test", "test", Vec::new())
            .await?;
        first.refresh().await?;
        let prepared = ca.trust_view(CaType::Tls).await?;
        let next_roots = prepared.prepared_public_keys().to_vec();
        ca.commit_rotation(CaType::Tls, "handoff-test", "test", Vec::new())
            .await?;
        first.refresh().await?;
        assert!(
            handshake(&ingress, old.public_keys()).await?,
            "commit must not strand clients holding an unexpired old-only view"
        );
        drop(first);
        drop(ingress);
        drop(ca);

        let restored = Arc::new(
            pw_ca::CertAuthority::load_or_init_with_policy(
                "handoff",
                enc.clone(),
                backend.clone(),
                audit.clone(),
                policy,
            )
            .await?,
        );
        let end = required(
            restored.rotation_status(CaType::Tls).await?.old_only_until,
            "old-only deadline",
        )?;
        let (second, ingress) = runtime(restored.clone(), store()?).await?;
        assert!(
            handshake(&ingress, old.public_keys()).await?,
            "restart must recover the sealed old serving key, not present the new signer early"
        );
        tokio::time::sleep(end.duration_since(SystemTime::now())? + Duration::from_millis(20))
            .await;
        second.refresh().await?;
        assert!(
            handshake(&ingress, &next_roots).await?,
            "the staged replacement must be presented after the old-only deadline"
        );
        assert!(
            !handshake(&ingress, old.public_keys()).await?,
            "the old serving certificate must not remain selected after handoff"
        );
        Ok(())
    }
}
