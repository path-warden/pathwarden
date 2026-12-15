use super::*;

const CLOCK_KEY: &str = "/ca/clock";

#[derive(Serialize, Deserialize)]
struct ClockRecord {
    cluster: String,
    observed_at: SystemTime,
    release_ref: ReleaseRef,
}

impl AuthorityStore {
    /// Serialize local observers; the backend CAS also fences other authority processes.
    /// A persisted high-water mark prevents a restart from reopening an expired phase.
    pub(super) async fn observe_time(&self) -> Result<SystemTime> {
        self.observe_time_at(SystemTime::now()).await
    }

    async fn observe_time_at(&self, floor: SystemTime) -> Result<SystemTime> {
        let _writer = self.clock_writer.lock().await;
        let last = (*self.clock_seen.lock())
            .ok_or_else(|| Error::access_denied("CA clock continuity is lost"))?;
        let mut high_water = floor.max(last);
        let mut uncertain = false;
        let genesis = self.backend.get(GENESIS_KEY).await?;
        let genesis_check = Condition::Revision {
            key: GENESIS_KEY.into(),
            revision: genesis.revision.clone(),
        };
        for _ in 0..8 {
            let condition = match self.backend.get(CLOCK_KEY).await {
                Ok(item) => {
                    let record: ClockRecord = serde_json::from_slice(&item.value)
                        .map_err(|_| Error::access_denied("invalid durable CA clock"))?;
                    self.verify(&record.release_ref, &item.revision).await?;
                    if record.cluster != self.cluster {
                        return Err(Error::access_denied(
                            "durable CA clock belongs to another cluster",
                        ));
                    }
                    high_water = high_water.max(record.observed_at);
                    Condition::Revision {
                        key: CLOCK_KEY.into(),
                        revision: item.revision,
                    }
                }
                Err(Error::NotFound(_)) => Condition::Absent {
                    key: CLOCK_KEY.into(),
                },
                Err(error) => return Err(error),
            };
            // Sample after the durable read: another authority may have advanced it
            // while we were awaiting storage. That is not local clock rollback.
            let now = SystemTime::now();
            uncertain |= now < high_water;
            high_water = high_water.max(now);
            let id = format!("ca-clock:{}", uuid::Uuid::new_v4());
            let event = AuditEvent::new("ca.clock.observed")
                .for_operation(&id, "outcome")
                .with("actor", "system:ca-clock")
                .with("cluster", self.cluster.as_str())
                .with(
                    "observed_at",
                    serde_json::to_string(&high_water)
                        .map_err(|_| Error::internal("CA clock timestamp encode"))?,
                );
            let release_ref = event.release_ref();
            let record = ClockRecord {
                cluster: self.cluster.clone(),
                observed_at: high_water,
                release_ref: release_ref.clone(),
            };
            let value =
                serde_json::to_vec(&record).map_err(|_| Error::internal("CA clock encode"))?;
            let continuity = self.status.lease()?;
            let receipt = match continuity
                .guard(self.audit.commit(
                    AuditIntent::new(event, vec![genesis_check.clone()], None),
                    Batch {
                        operation_id: id,
                        checks: vec![condition, genesis_check.clone()],
                        writes: vec![Mutation::Put(Item::new(CLOCK_KEY, value))],
                    },
                ))
                .await
            {
                Ok(receipt) => receipt,
                Err(Error::AlreadyExists(_))
                    if self.backend.get(GENESIS_KEY).await?.revision == genesis.revision =>
                {
                    // A concurrent observer won. Re-read its authenticated high-water
                    // mark, retaining any anomaly already observed and the genesis fence.
                    continue;
                }
                Err(error) => return Err(error),
            };
            self.verify(&release_ref, &receipt.committed_revision)
                .await?;
            *self.clock_seen.lock() = if uncertain { None } else { Some(high_water) };
            if uncertain {
                return Err(Error::access_denied(
                    "CA clock precedes its durable high-water mark",
                ));
            }
            return Ok(now);
        }
        Err(Error::unavailable("CA clock observation contention"))
    }

    pub(super) async fn check_trust(&self, view: &TrustView) -> Result<()> {
        self.observe_time().await?;
        let now = SystemTime::now();
        let result = view.check(now);
        if result.is_err() {
            // Persist the actual terminal observation, not a sample preceding an async write.
            self.observe_time_at(now).await?;
        }
        result
    }

    pub(super) async fn check_signing<T>(&self, snapshot: &ClassState<T>) -> Result<()> {
        self.observe_time().await?;
        let now = SystemTime::now();
        let result = snapshot.check_signing_time(now);
        if result.is_err() {
            self.observe_time_at(now).await?;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::BatchReceipt;
    use pw_test_support::TestResult;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct RacingLog {
        inner: BackendLog,
        remaining: AtomicUsize,
        barrier: tokio::sync::Barrier,
    }

    #[async_trait]
    impl Log for RacingLog {
        async fn emit(&self, event: AuditEvent) -> Result<AuditReceipt> {
            self.inner.emit(event).await
        }
        async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<BatchReceipt> {
            self.inner.stage(intent, batch).await
        }
        async fn accept(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
            self.inner.accept(release).await
        }
        async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<AuditReceipt> {
            if intent.event.kind == "ca.clock.observed"
                && self
                    .remaining
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
            {
                self.barrier.wait().await;
            }
            self.inner.commit(intent, batch).await
        }
        async fn check_release(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
            self.inner.check_release(release).await
        }
        fn is_bound_to(&self, backend: &dyn Backend) -> bool {
            self.inner.is_bound_to(backend)
        }
        async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
            self.inner.search(kind, limit).await
        }
    }

    #[tokio::test]
    async fn concurrent_authorities_preserve_clock_continuity() -> TestResult {
        let backend = pw_backend::MemoryBackend::new();
        let audit = Arc::new(RacingLog {
            inner: BackendLog::new(backend.clone()),
            remaining: AtomicUsize::new(0),
            barrier: tokio::sync::Barrier::new(2),
        });
        let first = CertAuthority::load_or_init(
            "clock-race",
            Encryptor::from_master(b"clock-race")?,
            backend.clone(),
            audit.clone(),
        )
        .await?;
        let second = CertAuthority::load_or_init(
            "clock-race",
            Encryptor::from_master(b"clock-race")?,
            backend.clone(),
            audit.clone(),
        )
        .await?;
        audit.remaining.store(2, Ordering::SeqCst);
        let (a, b) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(first.state.observe_time(), second.state.observe_time())
        })
        .await?;
        let (a, b) = (a?, b?);
        let item = backend.get(CLOCK_KEY).await?;
        let record: ClockRecord = serde_json::from_slice(&item.value)?;
        assert!(record.observed_at >= a.max(b));
        first
            .state
            .verify(&record.release_ref, &item.revision)
            .await?;
        first.state.observe_time().await?;
        second.state.observe_time().await?;
        let future = SystemTime::now() + Duration::from_secs(3600);
        assert!(matches!(
            first.state.observe_time_at(future).await,
            Err(Error::AccessDenied(_))
        ));
        assert!(matches!(
            second.state.observe_time().await,
            Err(Error::AccessDenied(_))
        ));
        let persisted: ClockRecord = serde_json::from_slice(&backend.get(CLOCK_KEY).await?.value)?;
        assert!(persisted.observed_at >= future);
        Ok(())
    }
}
