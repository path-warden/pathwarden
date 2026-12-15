//! Exclusive host ownership and append-only operation outcomes. No guest credentials are stored.
use crate::protocol::{
    HostAction, HostOutcome, HostRequest, HostValue, OperationIdentity, MAX_FRAME,
};
use pw_errs::{Error, Result};
use pw_identity::{HostBinding, HostLease};
use pw_pathways::{EffectFence, RuntimeIdentity};
use rustix::fs::{flock, openat, renameat, FlockOperation, Mode, OFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio_util::sync::CancellationToken;

const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OPERATIONS: usize = 4096;
const MAX_QUERIES: usize = 128;
const JOURNAL_FILE: &str = "host.journal";
const FENCE_FILE: &str = "host.fence";

#[derive(Clone, Serialize, Deserialize)]
struct OperationRecord {
    identity: OperationIdentity,
    action: HostAction,
    digest: String,
    sequence: u64,
    outcome: HostOutcome,
    #[serde(default)]
    accepting_binding: Option<HostBinding>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Event {
    Trust {
        sha256: String,
    },
    Generation {
        binding: HostBinding,
    },
    Accepted {
        key: String,
        record: Box<OperationRecord>,
    },
    Sequence {
        key: String,
        sequence: u64,
    },
    Outcome {
        key: String,
        outcome: HostOutcome,
    },
    Reconciled {
        operation_id: String,
        runtime: RuntimeIdentity,
        resource_id: String,
        receipt_sha256: String,
    },

}
struct State {
    file: File,
    anchor: Option<String>,
    binding: Option<HostBinding>,
    generations: Vec<HostBinding>,
    operations: HashMap<String, OperationRecord>,
    queries: HashMap<String, OperationRecord>,
    reconciled_runtimes: HashSet<RuntimeIdentity>,
    poisoned: bool,
}

/// Holding this value retains the flock; workers retain an Arc until they have stopped.
pub struct HostJournal {
    root: File,
    state: Mutex<State>,
}

fn io_error(error: impl std::fmt::Display) -> Error {
    Error::unavailable(format!("host ownership journal: {error}"))
}

fn private(file: &File, directory: bool) -> Result<()> {
    let metadata = file.metadata().map_err(io_error)?;
    if metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }
    {
        return Err(Error::access_denied(
            "host journal requires private, owned, non-linked files",
        ));
    }
    Ok(())
}

struct DigestWriter(Sha256);

impl Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn digest(value: &impl Serialize) -> Result<String> {
    let mut writer = DigestWriter(Sha256::new());
    serde_json::to_writer(&mut writer, value).map_err(io_error)?;
    Ok(format!("{:x}", writer.0.finalize()))
}

fn key(identity: &OperationIdentity, action: HostAction) -> Result<String> {
    digest(&(&identity.operation_id, action))
}

fn is_query(action: HostAction) -> bool {
    matches!(action, HostAction::Inventory | HostAction::Status
        | HostAction::WaitReady | HostAction::ConnectInfo)
}

impl State {
    fn pending_recovery(&self, prior_only: bool) -> Option<&OperationRecord> {
        self.operations.values().find(|record| {
            if prior_only && record.accepting_binding.as_ref() == self.binding.as_ref() {
                return false;
            }
            if record.identity.runtime.as_ref()
                .is_some_and(|runtime| self.reconciled_runtimes.contains(runtime)) {
                return false;
            }
            let uncertain = matches!(record.action,
                HostAction::Provision | HostAction::UpdateEgress | HostAction::Start | HostAction::Destroy)
                && matches!(record.outcome, HostOutcome::Accepted | HostOutcome::UnknownAfterDisconnect);
            let live = record.action == HostAction::Provision
                && matches!(record.outcome, HostOutcome::Completed(HostValue::Handle(_)))
                && !self.operations.values().any(|destroy| {
                    destroy.action == HostAction::Destroy
                        && destroy.identity.runtime == record.identity.runtime
                        && matches!(destroy.outcome, HostOutcome::Completed(HostValue::Ok))
                });
            uncertain || live
        })
    }

    fn apply(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Trust { sha256 } => {
                if self.anchor.replace(sha256).is_some() {
                    return Err(Error::access_denied("duplicate host journal trust header"));
                }
            }
            Event::Generation { binding } => {
                self.binding = Some(binding.clone());
                self.generations.push(binding);
            }
            Event::Accepted { key, mut record } => {
                if record.accepting_binding.is_none() {
                    record.accepting_binding = self.binding.clone();
                }
                let query = is_query(record.action);
                let records = if query { &mut self.queries } else { &mut self.operations };
                if (!query && records.len() >= MAX_OPERATIONS)
                    || records.insert(key, *record).is_some()
                {
                    return Err(Error::access_denied(
                        "duplicate or excessive host operations",
                    ));
                }
            }
            Event::Sequence { key, sequence } => {
                let record = self
                    .operations
                    .get_mut(&key)
                    .or_else(|| self.queries.get_mut(&key))
                    .ok_or_else(|| Error::access_denied("unknown host operation sequence"))?;
                if sequence <= record.sequence {
                    return Err(Error::access_denied("host operation sequence replay"));
                }
                record.sequence = sequence;
            }
            Event::Outcome { key, outcome } => {
                let record = self
                    .operations
                    .get_mut(&key)
                    .or_else(|| self.queries.get_mut(&key))
                    .ok_or_else(|| Error::access_denied("unknown host operation outcome"))?;
                if !matches!(record.outcome, HostOutcome::Accepted) {
                    return Err(Error::access_denied(
                        "host operation outcome already terminal",
                    ));
                }
                record.outcome = outcome;
            }
            Event::Reconciled {
                operation_id,
                runtime,
                resource_id,
                receipt_sha256,
            } => {
                if operation_id.is_empty() || resource_id.is_empty() || receipt_sha256.len() != 64 {
                    return Err(Error::access_denied("invalid durable reconciliation event"));
                }
                if !self.operations.values().any(|record| {
                    record.identity.operation_id == operation_id
                        && record.identity.runtime.as_ref() == Some(&runtime)
                }) {
                    return Err(Error::access_denied("reconciliation operation ownership mismatch"));
                }
                self.reconciled_runtimes.insert(runtime);
            }
        }
        Ok(())
    }

    fn record(&mut self, event: Event) -> Result<()> {
        if self.poisoned {
            return Err(Error::unavailable("host journal owner is quarantined"));
        }
        let query = match &event {
            Event::Accepted { record, .. } => is_query(record.action),
            Event::Sequence { key, .. } | Event::Outcome { key, .. } => self.queries.contains_key(key),
            _ => false,
        };
        if query { self.apply(event) } else { self.append(event) }
    }

    fn append(&mut self, event: Event) -> Result<()> {
        if self.poisoned {
            return Err(Error::unavailable(
                "host journal write failed; owner quarantined",
            ));
        }
        let bytes = serde_json::to_vec(&event).map_err(io_error)?;
        if bytes.len() > MAX_FRAME
            || self
                .file
                .metadata()
                .map_err(io_error)?
                .len()
                .saturating_add(bytes.len() as u64 + 4)
                > MAX_JOURNAL_BYTES
        {
            return Err(Error::unavailable(
                "host journal capacity reached; ownership retained",
            ));
        }
        self.poisoned = true;
        self.file
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .map_err(io_error)?;
        self.file.write_all(&bytes).map_err(io_error)?;
        self.file.sync_all().map_err(io_error)?;
        self.apply(event)?;
        self.poisoned = false;
        Ok(())
    }
}

impl HostJournal {
    /// Bind runtime effects to the dedicated `runtime` child of the exclusively
    /// owned state directory. Journal metadata is outside physical inventory.
    pub fn require_runtime_root(&self, path: &Path) -> Result<()> {
        let runtime = pw_pathways::protected::open_directory(path)?;
        let runtime = runtime.metadata().map_err(io_error)?;
        let child = File::from(openat(&self.root, "runtime",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty()).map_err(|_| Error::access_denied("host runtime directory is unavailable"))?);
        private(&child, true)?;
        let owned = child.metadata().map_err(io_error)?;
        if runtime.dev() != owned.dev() || runtime.ino() != owned.ino() {
            return Err(Error::access_denied(
                "runtime root must be the private runtime child of the owned host state directory",
            ));
        }
        Ok(())
    }

    pub fn open(root: &Path, trust_anchor: &[u8]) -> Result<Arc<Self>> {
        let root = pw_pathways::protected::open_directory(root)?;
        private(&root, true)?;
        let file = File::from(
            openat(
                &root,
                JOURNAL_FILE,
                OFlags::RDWR
                    | OFlags::CREATE
                    | OFlags::APPEND
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC
                    | OFlags::NONBLOCK,
                Mode::from_raw_mode(0o600),
            )
            .map_err(io_error)?,
        );
        private(&file, false)?;
        flock(&file, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| Error::access_denied("host journal already has an owner"))?;
        if file.metadata().map_err(io_error)?.len() > MAX_JOURNAL_BYTES {
            return Err(Error::access_denied(
                "host journal exceeds bounded recovery size",
            ));
        }
        let mut reader = file.try_clone().map_err(io_error)?;
        let mut state = State {
            file,
            anchor: None,
            binding: None,
            generations: Vec::new(),
            operations: HashMap::new(),
            queries: HashMap::new(),
            reconciled_runtimes: HashSet::new(),
            poisoned: false,
        };
        loop {
            let mut length = [0u8; 4];
            if reader.read(&mut length[..1]).map_err(io_error)? == 0 {
                break;
            }
            reader.read_exact(&mut length[1..]).map_err(io_error)?;
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 || length > MAX_FRAME {
                return Err(Error::access_denied("invalid host journal frame"));
            }
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes).map_err(io_error)?;
            state.apply(serde_json::from_slice(&bytes).map_err(io_error)?)?;
        }
        // Legacy query frames are validated during replay, but never resume across restart.
        state.queries.clear();
        let anchor = format!("{:x}", Sha256::digest(trust_anchor));
        match &state.anchor {
            Some(stored) if stored != &anchor => {
                return Err(Error::access_denied(
                    "operator trust anchor changed; explicit reenrollment required",
                ))
            }
            None => state.append(Event::Trust { sha256: anchor })?,
            _ => {}
        }
        root.sync_all().map_err(io_error)?;
        Ok(Arc::new(Self {
            root,
            state: Mutex::new(state),
        }))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| Error::internal("host journal lock poisoned"))
    }

    /// Host credentials are separate from the guest-operation journal and remain mode 0600.
    pub fn load_identity(&self) -> Result<Option<Vec<u8>>> {
        let descriptor = match openat(
            &self.root,
            "host.identity",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(descriptor) => descriptor,
            Err(rustix::io::Errno::NOENT) => {
                if self.lock()?.binding.is_some() {
                    return Err(Error::access_denied("persisted host identity is missing"));
                }
                return Ok(None);
            }
            Err(error) => return Err(io_error(error)),
        };
        let file = File::from(descriptor);
        private(&file, false)?;
        let mut bytes = Vec::new();
        file.take(MAX_FRAME as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(Error::access_denied("invalid persisted host identity size"));
        }
        Ok(Some(bytes))
    }

    pub fn requires_recovery(&self) -> Result<bool> {
        Ok(self.lock()?.pending_recovery(false).is_some())
    }
    pub fn persist_identity(&self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(Error::bad_parameter("invalid host identity size"));
        }
        self.replace_private("host.identity", bytes)
    }

    pub fn begin_enrollment(&self) -> Result<String> {
        let operation = uuid::Uuid::new_v4().to_string();
        let descriptor = openat(
            &self.root,
            "host.enrollment",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| {
            Error::access_denied(
                "host enrollment already attempted; resolve its outcome before reenrollment",
            )
        })?;
        let mut file = File::from(descriptor);
        file.write_all(operation.as_bytes()).map_err(io_error)?;
        file.sync_all().map_err(io_error)?;
        self.root.sync_all().map_err(io_error)?;
        Ok(operation)
    }

    fn replace_private(&self, destination: &str, bytes: &[u8]) -> Result<()> {
        let temporary = format!("host-write-{}", uuid::Uuid::new_v4());
        let mut file = File::from(
            openat(
                &self.root,
                temporary.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(io_error)?,
        );
        file.write_all(bytes).map_err(io_error)?;
        file.sync_all().map_err(io_error)?;
        renameat(&self.root, temporary.as_str(), &self.root, destination).map_err(io_error)?;
        self.root.sync_all().map_err(io_error)
    }

    fn write_fence(&self, binding: &HostBinding) -> Result<()> {
        self.replace_private(FENCE_FILE, &binding.generation.to_be_bytes())
    }

    pub fn begin(
        self: &Arc<Self>,
        lease: HostLease,
        source_expires: SystemTime,
    ) -> Result<Arc<HostSession>> {
        self.begin_mode(lease, source_expires, false)
    }

    /// Start a newly authenticated generation before unresolved old effects are reconciled.
    /// The resulting session is recovery-only and cannot serve lifecycle commands.
    pub fn begin_recovery(
        self: &Arc<Self>,
        lease: HostLease,
        source_expires: SystemTime,
    ) -> Result<Arc<HostSession>> {
        self.begin_mode(lease, source_expires, true)
    }

    fn begin_mode(
        self: &Arc<Self>,
        lease: HostLease,
        source_expires: SystemTime,
        recovery_only: bool,
    ) -> Result<Arc<HostSession>> {
        lease.binding.validate(&lease.binding.host_id)?;
        let now = SystemTime::now();
        let remaining = lease
            .expires_at
            .duration_since(now)
            .map_err(|_| Error::unauthenticated("host management lease expired"))?;
        if remaining.is_zero()
            || remaining > Duration::from_secs(15)
            || lease.expires_at > source_expires
        {
            return Err(Error::access_denied(
                "host management lease exceeds authority",
            ));
        }
        let mut state = self.lock()?;
        if let Some(previous) = &state.binding {
            if previous.host_id != lease.binding.host_id
                || lease.binding.generation <= previous.generation
            {
                return Err(Error::access_denied("host generation did not advance"));
            }
            if !recovery_only {
                if let Some(record) = state.pending_recovery(false) {
                    return Err(Error::indeterminate(&record.identity.operation_id));
                }
            }
        }
        state.append(Event::Generation {
            binding: lease.binding.clone(),
        })?;
        self.write_fence(&lease.binding)?;
        drop(state);
        Ok(Arc::new(HostSession {
            journal: self.clone(),
            binding: lease.binding,
            lease: Mutex::new(LeaseState {
                expires_at: lease.expires_at,
                monotonic: Instant::now() + remaining,
                observed: now,
                source_expires,
            }),
            shutdown: CancellationToken::new(),
            recovery_scan: Mutex::new(crate::recovery_scan::RecoveryScan::new(recovery_only)),
        }))
    }

    fn check_owner(&self, binding: &HostBinding) -> Result<()> {
        let state = self.lock()?;
        if state.poisoned {
            return Err(Error::access_denied(
                "host journal write failed; effects fenced",
            ));
        }
        let current = File::from(
            openat(
                &self.root,
                JOURNAL_FILE,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(io_error)?,
        );
        private(&current, false)?;
        let held = state.file.metadata().map_err(io_error)?;
        let current = current.metadata().map_err(io_error)?;
        if held.dev() != current.dev()
            || held.ino() != current.ino()
            || state.binding.as_ref() != Some(binding)
        {
            return Err(Error::access_denied("host journal ownership was replaced"));
        }
        let mut file = File::from(
            openat(
                &self.root,
                FENCE_FILE,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(io_error)?,
        );
        private(&file, false)?;
        let mut bytes = [0; 8];
        if file.metadata().map_err(io_error)?.len() != 8 {
            return Err(Error::access_denied("invalid durable host fence"));
        }
        file.read_exact(&mut bytes).map_err(io_error)?;
        if u64::from_be_bytes(bytes) != binding.generation {
            return Err(Error::access_denied(
                "durable host generation fence rejected effect",
            ));
        }
        Ok(())
    }

    pub(crate) fn accept(&self, request: &HostRequest) -> Result<Option<HostOutcome>> {
        let key = key(&request.operation, request.command.action())?;
        let digest = digest(&(&request.command, &request.operation.runtime))?;
        let mut state = self.lock()?;
        let now = SystemTime::now();
        state.queries.retain(|_, record| record.identity.deadline > now
            || matches!(record.outcome, HostOutcome::Accepted));
        if let Some(record) = state.operations.get(&key).or_else(|| state.queries.get(&key)) {
            if record.digest != digest || record.identity.runtime != request.operation.runtime {
                return Err(Error::access_denied(
                    "host operation id reused for different inputs",
                ));
            }
            if request.sequence <= record.sequence {
                return Err(Error::access_denied("host sequence replay"));
            }
            let outcome = match &record.outcome {
                HostOutcome::Completed(value) => HostOutcome::AlreadyCompleted(value.clone()),
                value => value.clone(),
            };
            state.record(Event::Sequence {
                key,
                sequence: request.sequence,
            })?;
            return Ok(Some(outcome));
        }
        if matches!(request.command.action(),
            HostAction::Provision | HostAction::UpdateEgress | HostAction::Start)
            && request.operation.runtime.as_ref()
                .is_some_and(|runtime| state.reconciled_runtimes.contains(runtime))
        {
            return Err(Error::access_denied("runtime ownership was durably reconciled"));
        }
        if is_query(request.command.action()) {
            if state.queries.len() >= MAX_QUERIES {
                let oldest = state.queries.iter()
                    .filter(|(_, record)| !matches!(record.outcome, HostOutcome::Accepted))
                    .min_by_key(|(_, record)| record.identity.deadline)
                    .map(|(key, _)| key.clone());
                if let Some(key) = oldest {
                    state.queries.remove(&key);
                } else {
                    return Err(Error::unavailable("host query capacity reached"));
                }
            }
        } else if state.operations.len() >= MAX_OPERATIONS {
            return Err(Error::unavailable("host operation journal is full"));
        }
        let accepting_binding = state.binding.clone();
        state.record(Event::Accepted {
            key,
            record: Box::new(OperationRecord {
                identity: request.operation.clone(),
                action: request.command.action(),
                digest,
                sequence: request.sequence,
                outcome: HostOutcome::Accepted,
                accepting_binding,
            }),
        })?;
        Ok(None)
    }

    pub(crate) fn outcome(&self, request: &HostRequest) -> Result<HostOutcome> {
        let key = key(&request.operation, request.command.action())?;
        let mut state = self.lock()?;
        let record = state
            .operations
            .get(&key)
            .or_else(|| state.queries.get(&key))
            .ok_or_else(|| Error::not_found("host operation not accepted"))?;
        if record.identity.runtime != request.operation.runtime
            || request.sequence <= record.sequence
        {
            return Err(Error::access_denied(
                "host outcome ownership or sequence mismatch",
            ));
        }
        let outcome = record.outcome.clone();
        state.record(Event::Sequence {
            key,
            sequence: request.sequence,
        })?;
        Ok(outcome)
    }

    pub(crate) fn finish(
        &self,
        identity: &OperationIdentity,
        action: HostAction,
        outcome: HostOutcome,
    ) -> Result<()> {
        self.lock()?.record(Event::Outcome {
            key: key(identity, action)?,
            outcome,
        })
    }
    pub(crate) fn owned(
        &self,
        runtime: &RuntimeIdentity,
        handle: &pw_pathways::VmHandle,
    ) -> Result<()> {
        let state = self.lock()?;
        if state.reconciled_runtimes.contains(runtime) {
            return Err(Error::access_denied("runtime ownership was durably reconciled"));
        }
        if state.operations.values().any(|record| {
            record.action == HostAction::Provision
                && record.identity.runtime.as_ref() == Some(runtime)
                && matches!(
                    &record.outcome,
                    HostOutcome::Completed(HostValue::Handle(owned)) if owned == handle
                )
        }) {
            Ok(())
        } else {
            Err(Error::access_denied("runtime handle is not owned by host journal"))
        }
    }

    pub(crate) fn reconcile(
        &self,
        request: &pw_pathways::recovery::RecoveryRequest,
        proof: &pw_pathways::recovery::AbsenceProof,
    ) -> Result<()> {
        proof.validate_for(request)?;
        let mut state = self.lock()?;
        let matching = state.operations.values().find(|record| {
            record.action == HostAction::Provision
                && record.identity.operation_id == request.identity.provision_operation_id
                && record.identity.runtime.as_ref() == Some(&request.identity.runtime)
        });
        let Some(record) = matching else {
            return Err(Error::access_denied("recovery operation is not journal-owned"));
        };
        let Some(previous_host) = request.previous_host.as_ref() else {
            return Err(Error::access_denied("recovery requires original host binding"));
        };
        if record.accepting_binding.as_ref() != Some(previous_host) {
            return Err(Error::access_denied("recovery original host binding mismatch"));
        }
        state.append(Event::Reconciled {
            operation_id: request.identity.provision_operation_id.clone(),
            runtime: request.identity.runtime.clone(),
            resource_id: request.resource_id.clone(),
            receipt_sha256: proof.receipt_sha256.clone(),
        })
    }
    pub(crate) fn authorize_recovery(
        &self,
        request: &pw_pathways::recovery::RecoveryRequest,
    ) -> Result<()> {
        request.validate()?;
        let state = self.lock()?;
        let record = state.operations.values().find(|record| {
            record.action == HostAction::Provision
                && record.identity.operation_id == request.identity.provision_operation_id
                && record.identity.runtime.as_ref() == Some(&request.identity.runtime)
        }).ok_or_else(|| Error::access_denied("recovery operation is not journal-owned"))?;
        let Some(previous_host) = request.previous_host.as_ref() else {
            return Err(Error::access_denied("recovery requires original host binding"));
        };
        if record.accepting_binding.as_ref() != Some(previous_host) {
            return Err(Error::access_denied("recovery original host binding mismatch"));
        }
        Ok(())
    }
    pub(crate) fn join_inventory(
        &self,
        page: &mut pw_pathways::recovery::InventoryPage,
    ) -> Result<()> {
        let state = self.lock()?;
        for entry in &mut page.entries {
            if matches!(entry.state, pw_pathways::InventoryState::Quarantined { .. }) {
                continue;
            }
            let Some(identity) = &entry.identity else {
                entry.previous_host = None;
                entry.state = pw_pathways::recovery::InventoryState::Quarantined {
                    reason: "inventory resource is unattributed".to_owned(),
                };
                continue;
            };
            let record = state.operations.values().find(|record| {
                record.action == HostAction::Provision
                    && record.identity.operation_id == identity.provision_operation_id
                    && record.identity.runtime.as_ref() == Some(&identity.runtime)
            });
            let Some(record) = record else {
                entry.previous_host = None;
                entry.state = pw_pathways::recovery::InventoryState::Quarantined {
                    reason: "inventory owner is not journal-attributed".to_owned(),
                };
                continue;
            };
            match &record.accepting_binding {
                Some(binding) => {
                    if entry.previous_host.as_ref().is_some_and(|host| host != binding) {
                        entry.state = pw_pathways::recovery::InventoryState::Quarantined {
                            reason: "inventory original host binding mismatch".to_owned(),
                        };
                    }
                    entry.previous_host = Some(binding.clone());
                }
                None => {
                    entry.previous_host = None;
                    entry.state = pw_pathways::recovery::InventoryState::Quarantined {
                        reason: "inventory original host binding is ambiguous".to_owned(),
                    };
                }
            }
        }
        page.recovery_required |= state.pending_recovery(true).is_some()
            || page.entries.iter().any(|entry| matches!(
                entry.state, pw_pathways::InventoryState::Quarantined { .. }
            ));
        page.validate()
}
}

struct LeaseState {
    expires_at: SystemTime,
    monotonic: Instant,
    observed: SystemTime,
    source_expires: SystemTime,
}

pub struct HostSession {
    journal: Arc<HostJournal>,
    pub binding: HostBinding,
    lease: Mutex<LeaseState>,
    pub shutdown: CancellationToken,
    recovery_scan: Mutex<crate::recovery_scan::RecoveryScan>,
}

impl HostSession {
    pub fn renew(&self, lease: &HostLease, source_expires: SystemTime) -> Result<()> {
        self.check()?;
        if lease.binding != self.binding {
            return Err(Error::access_denied("host lease binding changed"));
        }
        let mut state = self
            .lease
            .lock()
            .map_err(|_| Error::internal("host lease lock poisoned"))?;
        let now = SystemTime::now();
        let remaining = lease
            .expires_at
            .duration_since(now)
            .map_err(|_| Error::unauthenticated("host lease expired"))?;
        if remaining.is_zero()
            || remaining > Duration::from_secs(15)
            || lease.expires_at > source_expires
        {
            return Err(Error::access_denied("host lease exceeds authority"));
        }
        if lease.expires_at < state.expires_at {
            return Err(Error::access_denied("host lease moved backwards"));
        }
        *state = LeaseState {
            expires_at: lease.expires_at,
            monotonic: Instant::now() + remaining,
            observed: now,
            source_expires,
        };
        Ok(())
    }

    pub(crate) fn journal(&self) -> &Arc<HostJournal> {
        &self.journal
    }
    pub(crate) fn recovery_only(&self) -> bool {
        self.recovery_scan.lock().map(|scan| scan.required()).unwrap_or(true)
    }

    pub(crate) fn quarantine_inventory(&self) -> Result<()> {
        self.recovery_scan.lock()
            .map_err(|_| Error::internal("host recovery scan lock poisoned"))?.quarantine();
        Ok(())
    }

    pub(crate) fn observe_inventory(
        &self, cursor: Option<&str>, page: &mut pw_pathways::InventoryPage,
    ) -> Result<()> {
        self.check()?;
        let mut scan = self.recovery_scan.lock()
            .map_err(|_| Error::internal("host recovery scan lock poisoned"))?;
        page.recovery_required = scan.observe(cursor, page);
        Ok(())
    }

    pub(crate) fn operation(
        self: &Arc<Self>,
        request: &HostRequest,
    ) -> Result<Arc<OperationFence>> {
        self.check()?;
        let remaining = request
            .operation
            .deadline
            .duration_since(SystemTime::now())
            .map_err(|_| Error::unavailable("host operation deadline elapsed"))?;
        Ok(Arc::new(OperationFence {
            session: self.clone(),
            deadline: Instant::now() + remaining,
            cancelled: self.shutdown.child_token(),
            positive: matches!(request.command.action(), HostAction::Provision
                | HostAction::UpdateEgress | HostAction::Start),
        }))
    }
}

impl EffectFence for HostSession {
    fn check(&self) -> Result<()> {
        if self.shutdown.is_cancelled() {
            return Err(Error::unavailable("host session disconnected"));
        }
        let mut lease = self
            .lease
            .lock()
            .map_err(|_| Error::internal("host lease lock poisoned"))?;
        // Mutex acquisition order, not pre-lock sampling order, defines observed time.
        let now = SystemTime::now();
        if now < lease.observed
            || now >= lease.expires_at
            || now >= lease.source_expires
            || Instant::now() >= lease.monotonic
        {
            self.shutdown.cancel();
            return Err(Error::unauthenticated(
                "host management authority expired or clock moved backwards",
            ));
        }
        lease.observed = now;
        drop(lease);
        self.journal.check_owner(&self.binding)
    }
}

pub(crate) struct OperationFence {
    session: Arc<HostSession>,
    pub deadline: Instant,
    pub cancelled: CancellationToken,
    positive: bool,
}

impl EffectFence for OperationFence {
    fn check(&self) -> Result<()> {
        if self.positive && self.session.recovery_only() {
            self.cancelled.cancel();
            return Err(Error::unavailable("positive runtime effect fenced by recovery"));
        }
        if self.cancelled.is_cancelled() || Instant::now() >= self.deadline {
            return Err(Error::unavailable(
                "host operation cancelled or deadline elapsed",
            ));
        }
        self.session.check()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use std::os::unix::fs::PermissionsExt;

    fn directory() -> TestResult<tempfile::TempDir> {
        let directory = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        Ok(directory)
    }

    fn lease(generation: u64) -> HostLease {
        HostLease {
            binding: HostBinding {
                host_id: "host-journal-test".into(),
                backend: "mock".into(),
                labels: Default::default(),
                profile_sha256: "a".repeat(64),
                generation,
                lease_id: format!("lease-{generation}"),
            },
            expires_at: SystemTime::now() + Duration::from_secs(15),
        }
    }

    #[test]
    fn exclusive_owner_and_persisted_generation_reject_stale_effects_and_anchor_changes(
    ) -> TestResult {
        let unowned = directory()?;
        let directory = directory()?;
        let journal = HostJournal::open(directory.path(), b"operator-anchor")?;
        rustix::fs::mkdirat(&journal.root, "runtime", Mode::from_raw_mode(0o700))?;
        journal.require_runtime_root(&directory.path().join("runtime"))?;
        assert!(matches!(journal.require_runtime_root(directory.path()), Err(Error::AccessDenied(_))));
        assert!(matches!(
            journal.require_runtime_root(unowned.path()),
            Err(Error::AccessDenied(_))
        ));
        assert!(matches!(
            HostJournal::open(directory.path(), b"operator-anchor"),
            Err(Error::AccessDenied(_))
        ));
        let source = SystemTime::now() + Duration::from_secs(60);
        let previous = journal.begin(lease(1), source)?;
        let current = journal.begin(lease(2), source)?;
        assert!(matches!(previous.check(), Err(Error::AccessDenied(_))));
        current.check()?;
        drop(previous);
        drop(current);
        drop(journal);
        assert!(matches!(
            HostJournal::open(directory.path(), b"altered-anchor"),
            Err(Error::AccessDenied(_))
        ));
        let reopened = HostJournal::open(directory.path(), b"operator-anchor")?;
        assert!(matches!(
            reopened.begin(lease(2), source),
            Err(Error::AccessDenied(_))
        ));
        let replacement = reopened.begin(lease(3), source)?;
        assert_eq!(replacement.binding.generation, 3);
        Ok(())
    }

    #[test]
    fn unfinished_operation_survives_restart_without_invented_completion() -> TestResult {
        let directory = directory()?;
        let journal = HostJournal::open(directory.path(), b"operator-anchor")?;
        let source = SystemTime::now() + Duration::from_secs(60);
        let session = journal.begin(lease(1), source)?;
        let operation = OperationIdentity {
            operation_id: "uncertain-destroy".into(),
            runtime: Some(RuntimeIdentity {
                pathway_id: "pathway-a".into(),
                owner: "alice".into(),
                generation: "runtime-a".into(),
            }),
            deadline: SystemTime::now() + Duration::from_secs(10),
        };
        let request = HostRequest {
            version: crate::protocol::PROTOCOL_VERSION,
            host_id: session.binding.host_id.clone(),
            host_generation: 1,
            lease_id: session.binding.lease_id.clone(),
            sequence: 1,
            deadline: SystemTime::now() + Duration::from_secs(10),
            operation,
            command: crate::protocol::HostCommand::Destroy(pw_pathways::VmHandle(
                "owned-runtime".into(),
            )),
        };
        journal.accept(&request)?;
        drop(session);
        drop(journal);
        let reopened = HostJournal::open(directory.path(), b"operator-anchor")?;
        assert!(
            matches!(reopened.begin(lease(2), source), Err(Error::Indeterminate(operation)) if operation == "uncertain-destroy")
        );
        Ok(())
    }

    fn provision(session: &HostSession, operation_id: &str) -> crate::protocol::HostCommand {
        crate::protocol::HostCommand::Provision {
            spec: Box::new(crate::tests::spec()),
            placement: pw_pathways::Placement {
                host_id: session.binding.host_id.clone(), capacity: 2, checks: Vec::new(),
                host_binding: Some(session.binding.clone()),
            },
            egress: pw_pathways::EgressPolicySnapshot {
                revision: "policy-1".into(), policy: pw_pathways::EgressPolicy::unrestricted(),
                internal_apps: Default::default(),
            },
            release: pw_audit::ReleaseRef { operation_id: operation_id.into(), phase: "provision".into() },
        }
    }
    fn request(session: &HostSession, id: &str, runtime: Option<RuntimeIdentity>,
        command: crate::protocol::HostCommand) -> HostRequest
    {
        let deadline = SystemTime::now() + Duration::from_secs(10);
        HostRequest {
            version: crate::protocol::PROTOCOL_VERSION,
            host_id: session.binding.host_id.clone(),
            host_generation: session.binding.generation,
            lease_id: session.binding.lease_id.clone(),
            sequence: 1,
            deadline,
            operation: OperationIdentity { operation_id: id.into(), runtime, deadline },
            command,
        }
    }

    #[test]
    fn observation_traffic_cannot_exhaust_durable_cleanup_admission() -> TestResult {
        use crate::protocol::HostCommand;
        let directory = directory()?;
        let journal = HostJournal::open(directory.path(), b"operator-anchor")?;
        let source = SystemTime::now() + Duration::from_secs(60);
        let session = journal.begin(lease(1), source)?;
        let runtime = RuntimeIdentity { pathway_id: "p".into(), owner: "alice".into(), generation: "g".into() };
        let provision = request(&session, "create", Some(runtime.clone()),
            provision(&session, "create"));
        journal.accept(&provision)?;
        let handle = pw_pathways::VmHandle("owned".into());
        journal.finish(&provision.operation, HostAction::Provision,
            HostOutcome::Completed(HostValue::Handle(handle.clone())))?;
        for index in 0..MAX_OPERATIONS + 1 {
            let query = request(&session, &format!("inventory-{index}"), None,
                HostCommand::Inventory { cursor: None });
            journal.accept(&query)?;
            journal.finish(&query.operation, HostAction::Inventory,
                HostOutcome::Completed(HostValue::RecoveryUnsupported { recovery_required: false }))?;
        }
        let destroy = request(&session, "delete", Some(runtime), HostCommand::Destroy(handle));
        assert!(journal.accept(&destroy)?.is_none());
        journal.finish(&destroy.operation, HostAction::Destroy, HostOutcome::Completed(HostValue::Ok))?;
        drop(session);
        drop(journal);
        let reopened = HostJournal::open(directory.path(), b"operator-anchor")?;
        reopened.begin(lease(2), source)?;
        Ok(())
    }

    #[test]
    fn absence_reconciles_all_old_effects_without_fencing_new_live_owners() -> TestResult {
        use crate::protocol::HostCommand;
        use pw_pathways::{AbsenceProof, InventoryEntry, InventoryPage, InventoryState,
            RecoveryIdentity, RecoveryRequest};
        let directory = directory()?;
        let journal = HostJournal::open(directory.path(), b"operator-anchor")?;
        let source = SystemTime::now() + Duration::from_secs(60);
        let old = journal.begin(lease(1), source)?;
        let runtime = RuntimeIdentity { pathway_id: "p".into(), owner: "alice".into(), generation: "g".into() };
        let provision = request(&old, "create", Some(runtime.clone()), provision(&old, "create"));
        journal.accept(&provision)?;
        let handle = pw_pathways::VmHandle("owned".into());
        journal.finish(&provision.operation, HostAction::Provision,
            HostOutcome::Completed(HostValue::Handle(handle.clone())))?;
        journal.accept(&request(&old, "uncertain-delete", Some(runtime.clone()), HostCommand::Destroy(handle)))?;
        let current = journal.begin_recovery(lease(2), source)?;
        assert!(current.recovery_only());
        let recovery = RecoveryRequest {
            identity: RecoveryIdentity { runtime: runtime.clone(), provision_operation_id: "create".into() },
            resource_id: "opaque-receipt".into(), previous_host: Some(old.binding.clone()),
        };
        journal.authorize_recovery(&recovery)?;
        journal.reconcile(&recovery, &AbsenceProof { request: recovery.clone(), receipt_sha256: "a".repeat(64) })?;
        let mut page = InventoryPage {
            entries: vec![InventoryEntry { resource_id: recovery.resource_id,
                identity: Some(recovery.identity), previous_host: None, state: InventoryState::Absent }],
            next: None, recovery_required: false,
        };
        journal.join_inventory(&mut page)?;
        current.observe_inventory(None, &mut page)?;
        assert!(!current.recovery_only());
        assert!(!journal.requires_recovery()?);
        assert!(journal.accept(&request(&current, "resurrect", Some(runtime.clone()),
            self::provision(&current, "resurrect"))).is_err());
        let mut next_runtime = runtime;
        next_runtime.generation = "next".into();
        let next = request(&current, "next-create", Some(next_runtime), self::provision(&current, "next-create"));
        journal.accept(&next)?;
        journal.finish(&next.operation, HostAction::Provision,
            HostOutcome::Completed(HostValue::Handle(pw_pathways::VmHandle("next-owned".into()))))?;
        let mut healthy = InventoryPage { entries: Vec::new(), next: None, recovery_required: false };
        journal.join_inventory(&mut healthy)?;
        current.observe_inventory(None, &mut healthy)?;
        assert!(!healthy.recovery_required);
        assert!(!current.recovery_only());
        assert!(journal.requires_recovery()?);
        Ok(())
    }
    #[test]
    fn concurrent_authority_checks_do_not_fence_a_current_generation() -> TestResult {
        let directory = directory()?;
        let journal = HostJournal::open(directory.path(), b"operator-anchor")?;
        let source = SystemTime::now() + Duration::from_secs(60);
        let session = journal.begin(lease(1), source)?;
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| -> Result<()> {
            let mut workers = Vec::new();
            for _ in 0..8 {
                let session = &session;
                let barrier = &barrier;
                workers.push(scope.spawn(move || -> Result<()> {
                    barrier.wait();
                    for _ in 0..16384 {
                        session.check()?;
                    }
                    Ok(())
                }));
            }
            for worker in workers {
                worker.join().map_err(|_| Error::internal("authority checker panicked"))??;
            }
            Ok(())
        })?;
        assert!(!session.shutdown.is_cancelled());
        let replacement = journal.begin(lease(2), source)?;
        assert!(matches!(session.check(), Err(Error::AccessDenied(_))));
        replacement.check()?;
        Ok(())
    }

    #[test]
    fn recovery_fences_inflight_positive_effects_but_not_cleanup() -> TestResult {
        let directory = directory()?;
        let journal = HostJournal::open(directory.path(), b"operator-anchor")?;
        let session = journal.begin(lease(1), SystemTime::now() + Duration::from_secs(60))?;
        let runtime = RuntimeIdentity { pathway_id: "p".into(), owner: "alice".into(), generation: "g".into() };
        let positive = session.operation(&request(&session, "create", Some(runtime.clone()),
            provision(&session, "create")))?;
        let cleanup = session.operation(&request(&session, "delete", Some(runtime),
            crate::protocol::HostCommand::Destroy(pw_pathways::VmHandle("owned".into()))))?;
        positive.check()?;
        session.quarantine_inventory()?;
        assert!(positive.check().is_err());
        cleanup.check()?;
        let mut page = pw_pathways::InventoryPage { entries: Vec::new(), next: None, recovery_required: false };
        session.observe_inventory(None, &mut page)?;
        assert!(!session.recovery_only());
        assert!(positive.check().is_err(), "promotion cannot resurrect a canceled operation");
        cleanup.check()?;
        Ok(())
    }
}

