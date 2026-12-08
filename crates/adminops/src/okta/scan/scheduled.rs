//! Private, audited checkpoints for the deployment-owned workforce reader. A page
//! and its successor cursor commit together. No cursor appears in audit or status.
use super::*;
use pw_okta_client::Error as ProviderError;
use std::collections::HashSet;
use std::time::Duration;

const ACTOR: &str = "service:okta-workforce-sync";
const LEASE: u64 = 9;
const MAX_PAGES: usize = 10_000;
const MAX_USERS: usize = 100_000;

#[derive(Serialize, Deserialize)]
struct Recorded<T> {
    value: T,
    release: pw_audit::ReleaseRef,
}
#[derive(Serialize, Deserialize)]
struct Cursor {
    run: String,
    pages: usize,
    rows: usize,
    next: Option<String>,
    lease_until: u64,
    retry_at: u64,
    failures: u32,
    restart: bool,
}
#[derive(Serialize, Deserialize)]
struct Page {
    run: String,
    index: usize,
    entries: Vec<InventoryEntry>,
    release: pw_audit::ReleaseRef,
}

fn cursor_key(scope: &ScanScope) -> String {
    format!("{}/cursor", base(scope))
}
fn page_key(scope: &ScanScope, run: &str, index: usize) -> String {
    format!("{}/chunks/{run}/page-{index}", base(scope))
}
pub(super) async fn optional(
    backend: &Arc<dyn Backend>,
    key: String,
) -> Result<(Option<Item>, Condition)> {
    match backend.get(&key).await {
        Ok(item) => {
            let fence = Condition::Revision {
                key,
                revision: item.revision.clone(),
            };
            Ok((Some(item), fence))
        }
        Err(Error::NotFound(_)) => Ok((None, Condition::Absent { key })),
        Err(e) => Err(e),
    }
}
async fn cursor(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    scope: &ScanScope,
) -> Result<(Option<Cursor>, Condition)> {
    let (item, fence) = optional(backend, cursor_key(scope)).await?;
    let Some(item) = item else {
        return Ok((None, fence));
    };
    let Recorded { value: c, release }: Recorded<Cursor> = decode(&item)?;
    if audit.check_release(&release).await?.committed_revision != item.revision
        || !valid_run(&c.run)
        || c.pages > MAX_PAGES
        || c.rows > MAX_USERS
    {
        return Err(Error::access_denied("invalid workforce checkpoint"));
    }
    Ok((Some(c), fence))
}
pub(super) async fn progress(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    scope: &ScanScope,
    marker: Option<&ScanRecord>,
) -> Result<Option<(usize, u32, Option<u64>)>> {
    let Some(marker) = marker else {
        return Ok(None);
    };
    if marker.scope.worker_id != ACTOR
        || marker.scope.integration_generation != scope.integration_generation
        || marker.state == ScanState::Completed
    {
        return Ok(None);
    }
    let (c, _) = cursor(backend, audit, scope).await?;
    Ok(c.filter(|c| c.run == marker.run_id)
        .map(|c| (c.pages, c.failures, (c.retry_at != 0).then_some(c.retry_at))))
}

struct Claim<'a> {
    audit: &'a Arc<dyn Log>,
    scope: &'a ScanScope,
    enrollment: Condition,
    marker: Condition,
    fence: Condition,
    c: Cursor,
}
impl Claim<'_> {
    async fn save(
        &mut self,
        why: &'static str,
        entries: Option<Vec<InventoryEntry>>,
    ) -> Result<()> {
        let op = format!(
            "{}:cursor:{}:{}",
            base(self.scope),
            self.c.run,
            crate::random_token()?
        );
        let event = AuditEvent::new(why)
            .with("actor", ACTOR)
            .with("integration", &self.scope.integration_id)
            .with("tenant", &self.scope.tenant)
            .with("pages", self.c.pages.to_string())
            .for_operation(&op, "commit");
        let key = cursor_key(self.scope);
        let mut checks = vec![
            self.enrollment.clone(),
            self.marker.clone(),
            self.fence.clone(),
        ];
        let mut writes = vec![Mutation::Put(Item::new(
            key.clone(),
            encode(&Recorded {
                value: &self.c,
                release: event.release_ref(),
            })?,
        ))];
        if let Some(entries) = entries {
            let index = self.c.pages - 1;
            let pk = page_key(self.scope, &self.c.run, index);
            checks.push(Condition::Absent { key: pk.clone() });
            writes.push(Mutation::Put(Item::new(
                pk,
                encode(&Page {
                    run: self.c.run.clone(),
                    index,
                    entries,
                    release: event.release_ref(),
                })?,
            )));
        }
        let receipt = self
            .audit
            .commit(
                AuditIntent::new(event, checks.clone(), None),
                Batch {
                    operation_id: op,
                    checks,
                    writes,
                },
            )
            .await?;
        self.fence = Condition::Revision {
            key,
            revision: receipt.committed_revision,
        };
        Ok(())
    }
    // A slow provider page is not a dead worker. An expired worker that loses the
    // CAS cannot advance a cursor, stage rows, or publish the finished inventory.
    async fn during<T>(&mut self, work: impl Future<Output = T>) -> Result<T> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                value = &mut work => return Ok(value),
                _ = tokio::time::sleep(Duration::from_secs(LEASE/3)) => {
                    self.c.lease_until = unix_now().saturating_add(LEASE);
                    self.save("okta.scan.lease.renewed",None).await?;
                }
            }
        }
    }
    async fn defer(&mut self, cause: Option<&ProviderError>, restart: bool) -> Result<()> {
        self.c.failures = self.c.failures.saturating_add(1);
        let now = unix_now();
        let backoff = (1u64 << self.c.failures.min(6)).min(60);
        let jitter = self
            .c
            .run
            .bytes()
            .fold(0u64, |n, b| n.wrapping_mul(31).wrapping_add(u64::from(b)))
            % backoff;
        let mut next = now.saturating_add(backoff + jitter);
        if let Some(ProviderError::Provider {
            retry_after_secs,
            rate_reset_at,
            ..
        }) = cause
        {
            next = next
                .max(now.saturating_add(retry_after_secs.unwrap_or(0)))
                .max(rate_reset_at.unwrap_or(0));
        }
        self.c.restart = restart;
        self.c.retry_at = next;
        self.c.lease_until = 0;
        self.save("okta.scan.deferred", None).await
    }
}

/// Advance the admitted scope immediately if due, or reclaim its last committed page.
/// An operator run is not driven using machine authority while its marker is live.
pub async fn scheduled(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    client: &OktaClient,
    integration: &Integration,
    interval: Duration,
) -> Result<()> {
    let scope = ScanScope::enrolled(integration, ACTOR);
    let (current, _) = super::super::accepted_snapshot(
        backend,
        audit,
        &scope.cluster,
        &scope.tenant,
        &scope.integration_id,
    )
    .await?
    .ok_or_else(|| Error::access_denied("missing workforce enrollment"))?;
    scope.validate(&current)?;
    if current.source != super::super::IntegrationSource::Managed
        || current.active_revision.is_none()
        || client.enrolled_scope() != (scope.org_origin.as_str(), scope.workforce_app_id.as_str())
        || current
            .prerequisites
            .scan_policy
            .unwrap_or_default()
            .interval_secs
            != interval.as_secs()
    {
        return Err(Error::access_denied(
            "scheduled reader does not match approved enrollment",
        ));
    }
    let now = unix_now();
    let (item, marker_check) = optional(backend, active_key(&scope)).await?;
    let record = item.as_ref().map(decode::<ScanRecord>).transpose()?;
    let (saved, cursor_fence) = cursor(backend, audit, &scope).await?;
    let same = record.as_ref().filter(|r| {
        r.scope.integration_generation == scope.integration_generation
            && r.scope.integration_revision == scope.integration_revision
    });
    if let Some(r) = record.as_ref().filter(|r| {
        r.scope.integration_generation == scope.integration_generation
            && r.state == ScanState::Published
    }) {
        return apply_inventory(
            backend,
            audit,
            Admission::Scheduled(Vec::new()),
            &r.scope,
            &r.run_id,
        )
        .await;
    }
    let recovering = same.filter(|r| r.state == ScanState::Running && r.scope.worker_id == ACTOR);
    let saved = saved.filter(|c| recovering.is_some_and(|r| r.run_id == c.run));
    if saved
        .as_ref()
        .is_some_and(|c| now < c.retry_at || now < c.lease_until)
    {
        return Ok(());
    }
    if same.is_some_and(|r| {
        r.state == ScanState::Running
            && r.scope.worker_id != ACTOR
            && r.started_at.is_some_and(|at| now < at.saturating_add(60))
    }) {
        return Ok(());
    }
    if recovering.is_none()
        && applied::last_success(backend, audit, &scope)
            .await?
            .and_then(|r| r.applied_at)
            .is_some_and(|at| now >= at && now - at < interval.as_secs())
    {
        return Ok(());
    }
    let restart = saved.as_ref().is_some_and(|c| c.restart);
    let mut pending = match recovering.filter(|_| !restart) {
        Some(r) => resume_pending(backend, audit, &scope, &r.run_id).await?,
        None => {
            start_bound(
                backend,
                audit,
                Admission::Scheduled(Vec::new()),
                scope.clone(),
                &crate::random_token()?,
                Some(marker_check),
            )
            .await?
        }
    };
    let mut checkpoint = saved.filter(|_| !restart).unwrap_or_else(|| Cursor {
        run: pending.record.run_id.clone(),
        pages: 0,
        rows: 0,
        next: None,
        lease_until: 0,
        retry_at: 0,
        failures: 0,
        restart: false,
    });
    checkpoint.lease_until = now.saturating_add(LEASE);
    let mut claim = Claim {
        audit,
        scope: &scope,
        enrollment: pending.enrollment.clone(),
        marker: pending.marker.clone(),
        fence: cursor_fence,
        c: checkpoint,
    };
    claim.save("okta.scan.claimed", None).await?;
    while claim.c.pages == 0 || claim.c.next.is_some() {
        // The lease heartbeat may persist the checkpoint during this request.
        // Never take the durable cursor out of it until the next page commits.
        let after = claim.c.next.clone();
        let batch = claim
            .during(client.assigned_status_page(
                &scope.workforce_app_id,
                PAGE_SIZE,
                after.as_deref(),
            ))
            .await?;
        let (rows, next) = match batch {
            Ok(page) => page,
            Err(e) => {
                let invalidated = claim.c.next.is_some()
                    && matches!(
                        e,
                        ProviderError::Provider {
                            status: 400 | 410,
                            ..
                        }
                    );
                return claim.defer(Some(&e), invalidated).await;
            }
        };
        if claim.c.pages >= MAX_PAGES
            || claim.c.rows.saturating_add(rows.len()) > MAX_USERS
            || rows.len() > usize::from(PAGE_SIZE)
            || next.is_some() && (rows.is_empty() || next == claim.c.next)
            || rows.iter().any(|r| {
                r.status == UserStatus::Unknown || !matches!(r.scope.as_str(), "USER" | "GROUP")
            })
        {
            return claim.defer(None, true).await;
        }
        claim.c.rows += rows.len();
        claim.c.pages += 1;
        claim.c.next = next;
        claim.c.lease_until = unix_now().saturating_add(LEASE);
        claim.c.failures = 0;
        claim.c.retry_at = 0;
        claim
            .save(
                "okta.scan.page.staged",
                Some(rows.into_iter().map(entry).collect()),
            )
            .await?;
    }
    let mut observed = Vec::with_capacity(claim.c.rows);
    for index in 0..claim.c.pages {
        let item = backend.get(&page_key(&scope, &claim.c.run, index)).await?;
        let page: Page = decode(&item)?;
        if page.run != claim.c.run
            || page.index != index
            || audit.check_release(&page.release).await?.committed_revision != item.revision
        {
            return Err(Error::access_denied("invalid workforce staging page"));
        }
        for row in page.entries {
            let status = match row.status {
                InventoryStatus::Active => UserStatus::Active,
                InventoryStatus::Closed => UserStatus::Closed,
                InventoryStatus::Unknown => {
                    return Err(Error::access_denied("invalid staged status"))
                }
            };
            observed.push(AssignedAppUser {
                id: row.id,
                scope: row.assignment_scope,
                status,
            });
        }
    }
    let previous = snapshot(backend, audit, &scope).await?.0;
    let mut present = HashSet::with_capacity(observed.len());
    if observed.iter().any(|r| !present.insert(r.id.as_str())) {
        return claim.defer(None, true).await;
    }
    let missing = previous
        .into_iter()
        .flat_map(|i| i.entries)
        .filter(|r| r.status == InventoryStatus::Active && !present.contains(r.id.as_str()))
        .collect::<Vec<_>>();
    drop(present);
    for old in missing {
        match claim
            .during(client.confirms_active_assignment(&scope.workforce_app_id, &old.id))
            .await?
        {
            Ok(false) => observed.push(AssignedAppUser {
                id: old.id,
                scope: old.assignment_scope,
                status: UserStatus::Closed,
            }),
            Ok(true) => return claim.defer(None, true).await,
            Err(e) => return claim.defer(Some(&e), false).await,
        }
    }
    pending.admission = Admission::Scheduled(vec![claim.fence]);
    finish_published(audit, pending, observed).await?;
    apply_inventory(
        backend,
        audit,
        Admission::Scheduled(Vec::new()),
        &scope,
        &claim.c.run,
    )
    .await
}
