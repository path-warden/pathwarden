use super::*;
use std::collections::BTreeMap;

pub(super) trait CaMaterial {
    const CLASS: CaType;
    fn public_key(&self) -> &str;
}
impl CaMaterial for TlsCa {
    const CLASS: CaType = CaType::Tls;
    fn public_key(&self) -> &str {
        &self.cert_pem
    }
}
impl CaMaterial for JwtCa {
    const CLASS: CaType = CaType::Jwt;
    fn public_key(&self) -> &str {
        &self.public_pem
    }
}
impl CaMaterial for SshCa {
    const CLASS: CaType = CaType::Ssh;
    fn public_key(&self) -> &str {
        &self.public_openssh
    }
}

pub(super) fn class_key(class: CaType) -> &'static str {
    match class {
        CaType::Tls => CA_TLS_KEY,
        CaType::Jwt => CA_JWT_KEY,
        CaType::Ssh => CA_SSH_KEY,
    }
}
fn ledger_key(class: CaType) -> String {
    format!("{}/trust-ledger", class_key(class))
}
fn history_key(class: CaType, generation: u64) -> String {
    format!("{}/recording-history/{generation}", class_key(class))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct RotationMetadata {
    pub(super) phase: RotationPhase,
    pub(super) active_generation: u64,
    pub(super) prepared_generation: Option<u64>,
    pub(super) previous_generation: Option<u64>,
    pub(super) operation_id: String,
    pub(super) overlap_deadline: Option<SystemTime>,
    pub(super) old_only_until: Option<SystemTime>,
    pub(super) cleanup_deadline: Option<SystemTime>,
    pub(super) observed_at: Option<SystemTime>,
}
impl RotationMetadata {
    pub(super) fn stable() -> Self {
        Self {
            phase: RotationPhase::Stable,
            active_generation: 1,
            prepared_generation: None,
            previous_generation: None,
            operation_id: "genesis".into(),
            overlap_deadline: None,
            old_only_until: None,
            cleanup_deadline: None,
            observed_at: None,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ClassState<T> {
    pub(super) classes: BTreeMap<u64, Arc<T>>,
    pub(super) revision: String,
    pub(super) metadata: RotationMetadata,
}
impl<T> ClassState<T> {
    pub(super) fn validate(&self) -> Result<()> {
        let m = &self.metadata;
        let active = m.active_generation;
        let deadlines =
            matches!((m.overlap_deadline, m.cleanup_deadline), (Some(a), Some(b)) if b > a);
        let old_deadline = matches!((m.old_only_until, m.overlap_deadline),
            (Some(old), Some(cutoff)) if old <= cutoff);
        let shape = match m.phase {
            RotationPhase::Stable => {
                active == 1
                    && m.operation_id == "genesis"
                    && m.prepared_generation.is_none()
                    && m.previous_generation.is_none()
                    && m.overlap_deadline.is_none()
                    && m.old_only_until.is_none()
                    && m.cleanup_deadline.is_none()
                    && self.classes.len() == 1
            }
            RotationPhase::Prepared => {
                m.prepared_generation == active.checked_add(1)
                    && m.prepared_generation.is_some()
                    && m.previous_generation.is_none()
                    && old_deadline
                    && deadlines
                    && self.classes.len() == 2
            }
            RotationPhase::Committed | RotationPhase::Retiring => {
                m.prepared_generation.is_none()
                    && m.previous_generation.and_then(|g| g.checked_add(1)) == Some(active)
                    && old_deadline
                    && deadlines
                    && self.classes.len() == 2
            }
            RotationPhase::Retired => {
                m.prepared_generation.is_none()
                    && m.previous_generation.is_none()
                    && old_deadline
                    && deadlines
                    && self.classes.len() == 1
            }
        };
        if active == 0
            || m.operation_id.is_empty()
            || !shape
            || !self.classes.contains_key(&active)
            || m.prepared_generation
                .is_some_and(|g| !self.classes.contains_key(&g))
            || m.previous_generation
                .is_some_and(|g| !self.classes.contains_key(&g))
        {
            return Err(Error::access_denied(
                "invalid durable CA phase or generation set",
            ));
        }
        Ok(())
    }
    pub(super) fn check_signing_time(&self, now: SystemTime) -> Result<()> {
        if self.metadata.observed_at.is_some_and(|last| now < last)
            || (self.metadata.phase == RotationPhase::Prepared
                && self
                    .metadata
                    .overlap_deadline
                    .is_some_and(|cutoff| now >= cutoff))
        {
            return Err(Error::access_denied(
                "CA signing cutoff or clock continuity lost",
            ));
        }
        Ok(())
    }
    pub(super) fn newest(&self) -> Result<&T> {
        self.classes
            .get(&self.metadata.active_generation)
            .map(Arc::as_ref)
            .ok_or_else(|| Error::access_denied("active CA generation absent"))
    }
    pub(super) fn live_generations(&self, now: SystemTime) -> Result<[Option<u64>; 2]> {
        self.check_signing_time(now)?;
        let previous = if self.metadata.phase == RotationPhase::Committed
            && self
                .metadata
                .overlap_deadline
                .is_some_and(|cutoff| now < cutoff)
        {
            self.metadata.previous_generation
        } else {
            None
        };
        Ok([Some(self.metadata.active_generation), previous])
    }
    pub(super) fn checks(&self, key: &str) -> Vec<Condition> {
        vec![Condition::Revision {
            key: key.into(),
            revision: self.revision.clone(),
        }]
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct ConsumerAck {
    consumer_id: String,
    actor: String,
    phase: RotationPhase,
    generation: u64,
    operation_id: String,
    valid_until: SystemTime,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct TrustLedger {
    issued_until: BTreeMap<u64, SystemTime>,
    consumers: Vec<ConsumerAck>,
    observed_at: Option<SystemTime>,
    release_ref: Option<ReleaseRef>,
}
struct LedgerSnapshot {
    value: TrustLedger,
    condition: Condition,
}
impl TrustLedger {
    fn pending(&self, metadata: &RotationMetadata, now: SystemTime) -> Vec<String> {
        let expected = metadata
            .prepared_generation
            .unwrap_or(metadata.active_generation);
        self.consumers
            .iter()
            .filter(|ack| {
                ack.valid_until > now
                    && (ack.phase != metadata.phase
                        || ack.generation != expected
                        || ack.operation_id != metadata.operation_id)
            })
            .map(|ack| ack.consumer_id.clone())
            .collect()
    }
    fn prune(&mut self, now: SystemTime) {
        self.consumers.retain(|ack| ack.valid_until > now);
        self.issued_until.retain(|_, until| *until > now);
    }
}
impl AuthorityStore {
    fn class_writer(&self, class: CaType) -> &tokio::sync::Mutex<()> {
        &self.class_writers[match class {
            CaType::Tls => 0,
            CaType::Jwt => 1,
            CaType::Ssh => 2,
        }]
    }
    async fn trust_ledger(&self, class: CaType, now: SystemTime) -> Result<LedgerSnapshot> {
        let key = ledger_key(class);
        match self.backend.get(&key).await {
            Ok(item) => {
                let value: TrustLedger = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid CA trust ledger"))?;
                let release = value
                    .release_ref
                    .as_ref()
                    .ok_or_else(|| Error::access_denied("unaccepted CA trust ledger"))?;
                self.verify(release, &item.revision).await?;
                // Another replica can advance the ledger after our durable clock sample.
                if value.observed_at.is_some_and(|last| last > now && SystemTime::now() < last) {
                    return Err(Error::access_denied(
                        "CA trust ledger clock moved backwards",
                    ));
                }
                Ok(LedgerSnapshot {
                    value,
                    condition: Condition::Revision {
                        key,
                        revision: item.revision,
                    },
                })
            }
            Err(Error::NotFound(_)) => Ok(LedgerSnapshot {
                value: TrustLedger::default(),
                condition: Condition::Absent { key },
            }),
            Err(error) => Err(error),
        }
    }
    /// Every attempt merges into a freshly verified ledger. Only its revision may
    /// change across attempts: never refresh a stale actor, CA or genesis predicate.
    async fn update_ledger<T: Serialize + Sync>(
        &self, class: CaType, mut request: OperationRequest<'_, T>, valid_until: SystemTime,
        acknowledged: Option<&TrustView>, update: impl Fn(&mut TrustLedger) -> Result<()> + Send + Sync,
    ) -> Result<()> {
        request.checks.push(Condition::Revision {
            key: GENESIS_KEY.into(), revision: self.backend.get(GENESIS_KEY).await?.revision,
        });
        for _ in 0..8 {
            let now = self.observe_time().await?;
            let mut ledger = self.trust_ledger(class, now).await?;
            let now = ledger.value.observed_at.unwrap_or(now).max(now);
            if now >= valid_until {
                return Err(Error::access_denied("CA trust view deadline expired"));
            }
            ledger.value.prune(now);
            update(&mut ledger.value)?;
            ledger.value.observed_at = Some(now);
            let mut checks = request.checks.clone();
            checks.push(ledger.condition.clone());
            let id = format!("{}:{}", request.id, uuid::Uuid::new_v4());
            let result = async {
                let started = self.begin(OperationRequest {
                    kube_connect: None,
                    id: &id, checks, credential_id: None, ..request
                }).await?;
                if let Some(view) = acknowledged {
                    self.check_trust(view).await?;
                }
                self.publish_ledger(class, ledger.value, &started).await
            }.await;
            match result {
                Err(error @ Error::AlreadyExists(_)) => {
                    self.backend.watermark(&request.checks).await?;
                    if self.trust_ledger(class, now).await?.condition == ledger.condition {
                        return Err(error);
                    }
                }
                result => return result,
            }
        }
        Err(Error::unavailable("CA trust ledger contention"))
    }
    async fn publish_ledger(
        &self,
        class: CaType,
        mut ledger: TrustLedger,
        started: &StartedOperation,
    ) -> Result<()> {
        ledger.release_ref = Some(started.operation.outcome_event().release_ref());
        let value =
            serde_json::to_vec(&ledger).map_err(|_| Error::internal("CA trust ledger encode"))?;
        let hash = digest(&value);
        self.finish(
            started,
            vec![Mutation::Put(Item::new(ledger_key(class), value))],
            &hash,
            None,
        )
        .await?;
        Ok(())
    }
}

impl TrustView {
    /// Conditions for use against this view's issuing cluster backend, never a foreign backend.
    pub fn authority_checks(&self) -> Vec<Condition> {
        vec![Condition::Revision {
            key: class_key(self.ca_type()).into(),
            revision: self.as_signed().authority_revision.clone(),
        }]
    }
}

impl CertAuthority {
    pub async fn trust_view(&self, class: CaType) -> Result<TrustView> {
        match class {
            CaType::Tls => self.issue_view(&self.tls).await,
            CaType::Jwt => self.issue_view(&self.jwt).await,
            CaType::Ssh => self.issue_view(&self.ssh).await,
        }
    }
    async fn issue_view<T: CaMaterial + Serialize + DeserializeOwned + Send + Sync>(
        &self,
        cache: &RwLock<Arc<ClassState<T>>>,
    ) -> Result<TrustView> {
        let _writer = self.state.class_writer(T::CLASS).lock().await;
        let key = class_key(T::CLASS);
        let snapshot = self.state.pin(key, cache).await?;
        self.state.check_signing(&snapshot).await?;
        let now = self.state.observe_time().await?;
        let live = snapshot.live_generations(now)?;
        let mut valid_until = now
            .checked_add(self.policy.trust_view_ttl)
            .ok_or_else(|| Error::bad_parameter("trust view deadline overflow"))?;
        // Prepared views are old-authority views and use the durable, fixed deadline.
        if snapshot.metadata.phase == RotationPhase::Prepared {
            valid_until = valid_until.min(
                snapshot
                    .metadata
                    .old_only_until
                    .ok_or_else(|| Error::access_denied("CA old-only deadline absent"))?,
            );
        } else if live[1].is_some() {
            valid_until = valid_until.min(
                snapshot
                    .metadata
                    .overlap_deadline
                    .ok_or_else(|| Error::access_denied("CA overlap deadline absent"))?,
            );
        }
        if valid_until <= now {
            return Err(Error::access_denied("CA trust view deadline expired"));
        }
        let mut public_keys = Vec::with_capacity(2);
        for generation in live.into_iter().flatten() {
            let material = snapshot
                .classes
                .get(&generation)
                .ok_or_else(|| Error::access_denied("live CA generation absent"))?;
            public_keys.push(material.public_key().to_owned());
        }
        let prepared_public_keys = snapshot
            .metadata
            .prepared_generation
            .map(|generation| {
                snapshot
                    .classes
                    .get(&generation)
                    .map(|material| material.public_key().to_owned())
                    .ok_or_else(|| Error::access_denied("prepared CA generation absent"))
            })
            .transpose()?
            .into_iter()
            .collect();
        let mut view = SignedTrustView {
            cluster: self.state.cluster.clone(),
            ca_type: T::CLASS,
            phase: snapshot.metadata.phase,
            generation: snapshot.metadata.active_generation,
            prepared_generation: snapshot.metadata.prepared_generation,
            prepared_public_keys,
            operation_id: snapshot.metadata.operation_id.clone(),
            authority_revision: snapshot.revision.clone(),
            issued_at: now,
            valid_until,
            overlap_deadline: snapshot.metadata.overlap_deadline,
            public_keys,
            signature: String::new(),
        };
        self.state.update_ledger(T::CLASS, OperationRequest {
            kind: OperationKind::Internal, credential_id: None, id: "ca-view",
            kube_connect: None,
            action: "ca.trust_view.issued", actor: "system:ca-view", resource: key,
            arguments: &view, checks: snapshot.checks(key), expires: None,
        }, valid_until, None, |ledger| {
            for generation in live.into_iter().flatten() {
                ledger.issued_until.entry(generation)
                    .and_modify(|until| *until = (*until).max(valid_until))
                    .or_insert(valid_until);
            }
            Ok(())
        }).await?;
        // The maximum already-issued lifetime is durable before this signature can escape.
        let pem = String::from_utf8(self.enc.open(&self.recovery.key_sealed)?)
            .map_err(|_| Error::internal("recovery private key encoding"))?;
        let private = rcgen::KeyPair::from_pem(&pem)
            .map_err(|_| Error::internal("recovery private key unavailable"))?;
        let rng = ring::rand::SystemRandom::new();
        let signing = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &private.serialize_der(),
            &rng,
        )
        .map_err(|_| Error::internal("recovery signing key unavailable"))?;
        view.signature = base64::engine::general_purpose::STANDARD.encode(
            signing
                .sign(&rng, &view.signing_bytes()?)
                .map_err(|_| Error::internal("trust view signing failed"))?
                .as_ref(),
        );
        let view = TrustView::new(view);
        self.state.check_trust(&view).await?;
        Ok(view)
    }
    pub async fn rotation_status(&self, class: CaType) -> Result<RotationStatus> {
        let metadata = match class {
            CaType::Tls => self
                .state
                .pin(CA_TLS_KEY, &self.tls)
                .await?
                .metadata
                .clone(),
            CaType::Jwt => self
                .state
                .pin(CA_JWT_KEY, &self.jwt)
                .await?
                .metadata
                .clone(),
            CaType::Ssh => self
                .state
                .pin(CA_SSH_KEY, &self.ssh)
                .await?
                .metadata
                .clone(),
        };
        let now = self.state.observe_time().await?;
        let ledger = self.state.trust_ledger(class, now).await?;
        let pending_consumers = ledger.value.pending(&metadata, now);
        Ok(RotationStatus {
            phase: metadata.phase,
            generation: metadata.active_generation,
            prepared_generation: metadata.prepared_generation,
            previous_generation: metadata.previous_generation,
            overlap_deadline: metadata.overlap_deadline,
            old_only_until: metadata.old_only_until,
            cleanup_deadline: metadata.cleanup_deadline,
            operation_id: metadata.operation_id,
            pending_consumers,
        })
    }
    pub async fn acknowledge_trust(
        &self,
        signed: SignedTrustView,
        consumer_id: &str,
        actor: &str,
        mut checks: Vec<Condition>,
    ) -> Result<()> {
        if consumer_id.is_empty()
            || consumer_id.len() > 512
            || actor.is_empty()
            || actor.len() > 512
        {
            return Err(Error::bad_parameter(
                "bounded authenticated consumer identity and actor required",
            ));
        }
        let class = signed.ca_type;
        let _writer = self.state.class_writer(class).lock().await;
        let now = self.state.observe_time().await?;
        let view = signed.verify(&self.recovery.cert_pem, &self.state.cluster, class, now)?;
        let metadata = match class {
            CaType::Tls => self
                .state
                .pin(CA_TLS_KEY, &self.tls)
                .await?
                .metadata
                .clone(),
            CaType::Jwt => self
                .state
                .pin(CA_JWT_KEY, &self.jwt)
                .await?
                .metadata
                .clone(),
            CaType::Ssh => self
                .state
                .pin(CA_SSH_KEY, &self.ssh)
                .await?
                .metadata
                .clone(),
        };
        if view.phase() != metadata.phase
            || view.generation() != metadata.active_generation
            || view.prepared_generation() != metadata.prepared_generation
            || view.as_signed().operation_id != metadata.operation_id
            || view.overlap_deadline() != metadata.overlap_deadline
        {
            return Err(Error::access_denied(
                "acknowledgement does not match current CA phase",
            ));
        }
        checks.extend(view.authority_checks());
        let ack = ConsumerAck {
            consumer_id: consumer_id.into(),
            actor: actor.into(),
            phase: view.phase(),
            generation: view.prepared_generation().unwrap_or(view.generation()),
            operation_id: metadata.operation_id,
            valid_until: view.valid_until(),
        };
        self.state.update_ledger(class, OperationRequest {
            kind: OperationKind::Internal, credential_id: None, id: "ca-ack",
            kube_connect: None,
            action: "ca.trust_view.acknowledged", actor, resource: consumer_id,
            arguments: &(view.as_signed(), consumer_id), checks, expires: None,
        }, view.valid_until(), Some(&view), |ledger| {
            let at_capacity = ledger.consumers.len() >= 4096;
            match ledger
            .consumers
            .iter_mut()
            .find(|old| old.consumer_id == consumer_id)
        {
            Some(old) if old.actor != actor => {
                return Err(Error::access_denied("consumer lease actor changed"))
            }
            Some(old) => *old = ack.clone(),
            None if at_capacity => {
                return Err(Error::unavailable("CA consumer lease capacity reached"))
            }
            None => ledger.consumers.push(ack.clone()),
        }
            Ok(())
        }).await?;
        self.state.check_trust(&view).await
    }
    pub async fn prepare_rotation(
        &self,
        class: CaType,
        operation_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<()> {
        Issuer::rotate(self, class, operation_id, actor, checks).await
    }
    pub async fn commit_rotation(
        &self,
        class: CaType,
        operation_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<()> {
        if actor.is_empty() || operation_id.is_empty() {
            return Err(Error::bad_parameter("rotation identity and actor required"));
        }
        match class {
            CaType::Tls => {
                self.advance_class(&self.tls, Some((operation_id, actor, checks)))
                    .await
            }
            CaType::Jwt => {
                self.advance_class(&self.jwt, Some((operation_id, actor, checks)))
                    .await
            }
            CaType::Ssh => {
                self.advance_class(&self.ssh, Some((operation_id, actor, checks)))
                    .await
            }
        }
    }
    pub async fn reconcile_rotations(&self) -> Result<()> {
        self.advance_class(&self.tls, None).await?;
        self.advance_class(&self.jwt, None).await?;
        self.advance_class(&self.ssh, None).await
    }
    async fn advance_class<T: CaMaterial + Serialize + DeserializeOwned + Send + Sync>(
        &self,
        cache: &RwLock<Arc<ClassState<T>>>,
        explicit: Option<(&str, &str, Vec<Condition>)>,
    ) -> Result<()> {
        let _writer = self.state.class_writer(T::CLASS).lock().await;
        let key = class_key(T::CLASS);
        let current = self.state.pin(key, cache).await?;
        let now = self.state.observe_time().await?;
        let ledger = self.state.trust_ledger(T::CLASS, now).await?;
        let mut metadata = current.metadata.clone();
        let mut classes = current.classes.clone();
        let mut checks = current.checks(key);
        checks.push(ledger.condition);
        let requested = explicit.is_some();
        let actor = if let Some((operation_id, actor, supplied)) = explicit {
            if metadata.operation_id != operation_id || metadata.phase != RotationPhase::Prepared {
                return Err(Error::access_denied("requested rotation is not prepared"));
            }
            checks.extend(supplied);
            actor
        } else {
            "system:ca-reconcile"
        };
        let mut archived = None;
        match metadata.phase {
            RotationPhase::Prepared => {
                if !ledger.value.pending(&metadata, now).is_empty() {
                    if requested {
                        return Err(Error::access_denied("prepared CA consumer barrier pending"));
                    }
                    return Ok(());
                }
                let next = metadata
                    .prepared_generation
                    .take()
                    .ok_or_else(|| Error::access_denied("prepared CA generation absent"))?;
                metadata.previous_generation = Some(metadata.active_generation);
                metadata.active_generation = next;
                metadata.phase = RotationPhase::Committed;
            }
            RotationPhase::Committed
                if metadata
                    .overlap_deadline
                    .is_some_and(|cutoff| now >= cutoff) =>
            {
                metadata.phase = RotationPhase::Retiring;
            }
            RotationPhase::Retiring
                if metadata
                    .cleanup_deadline
                    .is_some_and(|cutoff| now >= cutoff) =>
            {
                let generation = metadata
                    .previous_generation
                    .take()
                    .ok_or_else(|| Error::access_denied("retiring CA generation absent"))?;
                let material = classes
                    .remove(&generation)
                    .ok_or_else(|| Error::access_denied("retiring CA material absent"))?;
                let path = history_key(T::CLASS, generation);
                checks.push(Condition::Absent { key: path.clone() });
                archived = Some((path, generation, material.public_key().to_owned()));
                metadata.phase = RotationPhase::Retired;
            }
            _ => return Ok(()),
        }
        metadata.observed_at = Some(now);
        let id = format!("{}:phase:{}", metadata.operation_id, uuid::Uuid::new_v4());
        let started = self
            .state
            .begin(OperationRequest {
                kind: OperationKind::Internal,
                credential_id: None,
                kube_connect: None,
                id: &id,
                action: "ca.rotation.phase_changed",
                actor,
                resource: key,
                arguments: &metadata,
                checks,
                expires: None,
            })
            .await?;
        let writes = if let Some((path, generation, public_key)) = archived {
            let record = HistoricalKey {
                cluster: self.state.cluster.clone(),
                class: T::CLASS,
                generation,
                public_key,
                release_ref: started.operation.outcome_event().release_ref(),
            };
            vec![Mutation::Put(Item::new(
                path,
                serde_json::to_vec(&record)
                    .map_err(|_| Error::internal("historical CA key encode"))?,
            ))]
        } else {
            Vec::new()
        };
        let published = self
            .state
            .publish(key, classes, metadata, &started, writes)
            .await?;
        let mut cached = cache.write();
        if cached.revision == current.revision {
            *cached = published;
        }
        Ok(())
    }
    pub(super) async fn rotate_class<T, F>(
        &self,
        key: &str,
        cache: &RwLock<Arc<ClassState<T>>>,
        operation_id: &str,
        actor: &str,
        mut checks: Vec<Condition>,
        generate: F,
    ) -> Result<()>
    where
        T: CaMaterial + Serialize + DeserializeOwned + Send + Sync,
        F: FnOnce() -> Result<T> + Send,
    {
        let _writer = self.state.class_writer(T::CLASS).lock().await;
        let current = self.state.pin(key, cache).await?;
        if !matches!(
            current.metadata.phase,
            RotationPhase::Stable | RotationPhase::Retired
        ) {
            return Err(Error::access_denied(
                "CA already has an unfinished rotation",
            ));
        }
        let now = self.state.observe_time().await?;
        let overlap = now
            .checked_add(self.policy.overlap)
            .ok_or_else(|| Error::bad_parameter("rotation cutoff overflow"))?;
        let cleanup = overlap
            .checked_add(self.policy.cleanup)
            .ok_or_else(|| Error::bad_parameter("rotation cleanup overflow"))?;
        let ledger = self.state.trust_ledger(T::CLASS, now).await?;
        if ledger
            .value
            .issued_until
            .get(&current.metadata.active_generation)
            .is_some_and(|until| *until > overlap)
        {
            return Err(Error::access_denied(
                "rotation cutoff precedes an already-issued trust view",
            ));
        }
        let old_only_until = now
            .checked_add(self.policy.trust_view_ttl)
            .ok_or_else(|| Error::bad_parameter("old-only deadline overflow"))?
            .max(
                ledger
                    .value
                    .issued_until
                    .get(&current.metadata.active_generation)
                    .copied()
                    .unwrap_or(now),
            )
            .min(overlap);
        if old_only_until <= now {
            return Err(Error::access_denied("rotation old-only deadline expired"));
        }
        let next = current
            .metadata
            .active_generation
            .checked_add(1)
            .ok_or_else(|| Error::unavailable("CA generation exhausted"))?;
        let metadata = RotationMetadata {
            phase: RotationPhase::Prepared,
            active_generation: current.metadata.active_generation,
            prepared_generation: Some(next),
            previous_generation: None,
            operation_id: operation_id.into(),
            overlap_deadline: Some(overlap),
            old_only_until: Some(old_only_until),
            cleanup_deadline: Some(cleanup),
            observed_at: Some(now),
        };
        checks.extend(current.checks(key));
        checks.push(ledger.condition);
        let started = self
            .state
            .begin(OperationRequest {
                kind: OperationKind::Internal,
                credential_id: None,
                kube_connect: None,
                id: operation_id,
                action: "ca.rotation.prepared",
                actor,
                resource: key,
                arguments: &metadata,
                checks,
                expires: None,
            })
            .await?;
        let mut classes = current.classes.clone();
        classes.insert(next, Arc::new(generate()?));
        let published = self
            .state
            .publish(key, classes, metadata, &started, Vec::new())
            .await?;
        let mut cached = cache.write();
        if cached.revision == current.revision {
            *cached = published;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct HistoricalKey {
    cluster: String,
    class: CaType,
    generation: u64,
    public_key: String,
    release_ref: ReleaseRef,
}

/// Recording-only public-key capability. It cannot issue a live TrustView or sign credentials.
#[derive(Clone)]
pub struct RecordingVerifier {
    state: Arc<AuthorityStore>,
}
impl CertAuthority {
    pub fn recording_verifier(&self) -> RecordingVerifier {
        RecordingVerifier {
            state: self.state.clone(),
        }
    }
}
impl RecordingVerifier {
    pub async fn public_key(
        &self,
        class: CaType,
        generation: u64,
        operation_id: &str,
        actor: &str,
        checks: Vec<Condition>,
    ) -> Result<String> {
        match class {
            CaType::Tls => {
                self.lookup::<TlsCa>(generation, operation_id, actor, checks)
                    .await
            }
            CaType::Jwt => {
                self.lookup::<JwtCa>(generation, operation_id, actor, checks)
                    .await
            }
            CaType::Ssh => {
                self.lookup::<SshCa>(generation, operation_id, actor, checks)
                    .await
            }
        }
    }
    async fn lookup<T: CaMaterial + DeserializeOwned>(
        &self,
        generation: u64,
        operation_id: &str,
        actor: &str,
        mut checks: Vec<Condition>,
    ) -> Result<String> {
        let path = history_key(T::CLASS, generation);
        let public = match self.state.backend.get(&path).await {
            Ok(item) => {
                let record: HistoricalKey = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid historical CA key"))?;
                self.state
                    .verify(&record.release_ref, &item.revision)
                    .await?;
                if record.cluster != self.state.cluster
                    || record.class != T::CLASS
                    || record.generation != generation
                {
                    return Err(Error::access_denied("historical CA key scope mismatch"));
                }
                checks.push(Condition::Revision {
                    key: path.clone(),
                    revision: item.revision,
                });
                record.public_key
            }
            Err(Error::NotFound(_)) => {
                let key = class_key(T::CLASS);
                let snapshot = self
                    .state
                    .decode::<T>(self.state.backend.get(key).await?)
                    .await?;
                if snapshot.metadata.prepared_generation == Some(generation) {
                    return Err(Error::access_denied(
                        "prepared CA generation has no recording authority",
                    ));
                }
                checks.extend(snapshot.checks(key));
                snapshot
                    .classes
                    .get(&generation)
                    .ok_or_else(|| Error::access_denied("recording CA generation absent"))?
                    .public_key()
                    .to_owned()
            }
            Err(error) => return Err(error),
        };
        let started = self
            .state
            .begin(OperationRequest {
                kind: OperationKind::Internal,
                credential_id: None,
                kube_connect: None,
                id: operation_id,
                action: "ca.recording_key.read",
                actor,
                resource: &path,
                arguments: &(T::CLASS, generation),
                checks,
                expires: None,
            })
            .await?;
        self.state
            .finish(&started, Vec::new(), &digest(public.as_bytes()), None)
            .await?;
        Ok(public)
    }
}
