//! Independently supervised application credential slots.

use crate::supervisor::{CredentialPublisher, RenewalFailure};
use std::fs::{self, OpenOptions};
use uuid::Uuid;

const ATTEMPT_FILE: &str = "operation-attempt.json";
const ATTEMPT_LOCK_FILE: &str = "operation-attempt.lock";

const IMPERSONATED_CERT_FILE: &str = "impersonated-cert.pem";
const IMPERSONATED_KEY_FILE: &str = "impersonated-key.pem";
const IMPERSONATED_BUNDLE_FILE: &str = "impersonated-credentials.bundle";
const APPLICATION_BUNDLE_FILE: &str = "tls-credentials.bundle";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApplicationAttempt {
    pub(crate) attempt_id: String,
    pub(crate) source_binding: String,
    pub(crate) target_binding: String,
    pub(crate) impersonate_operation_id: String,
    pub(crate) app_operation_id: String,
    pub(crate) session_id: String,
    pub(crate) completed: bool,
    pub(crate) impersonation_published: bool,
    previous_attempt_id: Option<String>,
}

/// The OS lock is held for the complete issuance/publication lifetime.
pub(crate) struct AttemptLease {
    attempt: ApplicationAttempt,
    _lock: std::fs::File,
}

impl std::ops::Deref for AttemptLease {
    type Target = ApplicationAttempt;
    fn deref(&self) -> &Self::Target {
        &self.attempt
    }
}

impl AttemptLease {
    fn complete(self, target: &ApplicationTarget) -> std::result::Result<(), RenewalFailure> {
        let path = target.output_dir.join(ATTEMPT_FILE);
        let mut attempt = read_state::<ApplicationAttempt>(&path)?
            .ok_or_else(|| RenewalFailure::new(FailureClass::PermanentConfiguration))?;
        if attempt != self.attempt || attempt.target_binding != target.name {
            return Err(crate::supervisor::identity_failure(
                pw_lifecycle::IdentityFailure::OperationIndeterminate,
            ));
        }
        attempt.completed = true;
        persist_attempt(&path, &attempt)
    }
}
fn read_state<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
) -> std::result::Result<Option<T>, RenewalFailure> {
    use std::io::Read;
    const LIMIT: u64 = 256 * 1024;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RenewalFailure::new(FailureClass::PermanentConfiguration)),
    };
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RenewalFailure::new(FailureClass::PermanentConfiguration))?;
    if bytes.len() as u64 > LIMIT {
        return Err(RenewalFailure::new(FailureClass::ProtocolViolation));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))
}

pub(crate) fn application_source_binding(
    target: &ApplicationTarget,
    bot: &Credentials,
) -> std::result::Result<String, RenewalFailure> {
    let roles = serde_json::to_vec(&target.roles)
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
    Ok(pw_authclient::operation_key(
        "connector.application.source",
        &[bot.cert_pem.as_bytes(), target.name.as_bytes(), &roles],
    ))
}

fn lock_attempt(target: &ApplicationTarget) -> std::result::Result<std::fs::File, RenewalFailure> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(target.output_dir.join(ATTEMPT_LOCK_FILE))
        .map_err(|_| RenewalFailure::new(FailureClass::PermanentConfiguration))?;
    file.try_lock().map_err(|_| {
        crate::supervisor::identity_failure(pw_lifecycle::IdentityFailure::OperationIndeterminate)
    })?;
    Ok(file)
}

pub(crate) fn prepare_attempt(
    target: &ApplicationTarget,
    source_binding: &str,
) -> std::result::Result<AttemptLease, RenewalFailure> {
    fs::create_dir_all(&target.output_dir)
        .map_err(|_| RenewalFailure::new(FailureClass::PermanentConfiguration))?;
    let path = target.output_dir.join(ATTEMPT_FILE);
    let lock = lock_attempt(target)?;
    let attempt = match read_state::<ApplicationAttempt>(&path)? {
        Some(attempt) => {
            if attempt.target_binding != target.name
                || (!attempt.completed && attempt.source_binding != source_binding)
            {
                return Err(crate::supervisor::identity_failure(
                    pw_lifecycle::IdentityFailure::OperationIndeterminate,
                ));
            }
            if !attempt.completed {
                attempt
            } else {
                let bundle =
                    read_state::<BundleProof>(&target.output_dir.join(APPLICATION_BUNDLE_FILE))?
                        .ok_or_else(|| {
                            crate::supervisor::identity_failure(
                                pw_lifecycle::IdentityFailure::OperationIndeterminate,
                            )
                        })?;
                bundle.check_binding(&attempt, &attempt.app_operation_id)?;
                for name in [
                    IMPERSONATED_BUNDLE_FILE,
                    IMPERSONATED_CERT_FILE,
                    IMPERSONATED_KEY_FILE,
                ] {
                    match fs::remove_file(target.output_dir.join(name)) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(_) => {
                            return Err(RenewalFailure::new(FailureClass::PermanentConfiguration))
                        }
                    }
                }
                new_attempt(target, source_binding, Some(attempt.attempt_id))?
            }
        }
        None => {
            for name in [
                IMPERSONATED_BUNDLE_FILE,
                IMPERSONATED_CERT_FILE,
                IMPERSONATED_KEY_FILE,
                APPLICATION_BUNDLE_FILE,
                "tls-cert.pem",
                "tls-key.pem",
            ] {
                if target
                    .output_dir
                    .join(name)
                    .try_exists()
                    .map_err(|_| RenewalFailure::new(FailureClass::PermanentConfiguration))?
                {
                    return Err(crate::supervisor::identity_failure(
                        pw_lifecycle::IdentityFailure::OperationIndeterminate,
                    ));
                }
            }
            new_attempt(target, source_binding, None)?
        }
    };
    Ok(AttemptLease {
        attempt,
        _lock: lock,
    })
}

fn new_attempt(
    target: &ApplicationTarget,
    source_binding: &str,
    previous_attempt_id: Option<String>,
) -> std::result::Result<ApplicationAttempt, RenewalFailure> {
    let attempt_id = Uuid::new_v4().to_string();
    let attempt = ApplicationAttempt {
        attempt_id: attempt_id.clone(),
        impersonate_operation_id: pw_authclient::operation_key(
            "connector.application.impersonate",
            &[attempt_id.as_bytes(), target.name.as_bytes()],
        ),
        app_operation_id: pw_authclient::operation_key(
            "connector.application.issue",
            &[attempt_id.as_bytes(), target.name.as_bytes()],
        ),
        session_id: pw_authclient::operation_key(
            "connector.application.session",
            &[attempt_id.as_bytes()],
        ),
        source_binding: source_binding.to_owned(),
        target_binding: target.name.clone(),
        completed: false,
        impersonation_published: false,
        previous_attempt_id,
    };
    persist_attempt(&target.output_dir.join(ATTEMPT_FILE), &attempt)?;
    Ok(attempt)
}

pub(crate) fn load_impersonated(
    lease: &AttemptLease,
    target: &ApplicationTarget,
) -> std::result::Result<Option<(String, String)>, RenewalFailure> {
    match read_state::<BundleProof>(&target.output_dir.join(IMPERSONATED_BUNDLE_FILE))? {
        Some(bundle) => {
            bundle.check_binding(&lease.attempt, &lease.impersonate_operation_id)?;
            Ok(Some((bundle.cert_pem, bundle.key_pem)))
        }
        None if lease.impersonation_published => Err(crate::supervisor::identity_failure(
            pw_lifecycle::IdentityFailure::OperationIndeterminate,
        )),
        None => {
            for name in [IMPERSONATED_CERT_FILE, IMPERSONATED_KEY_FILE] {
                if target
                    .output_dir
                    .join(name)
                    .try_exists()
                    .map_err(|_| RenewalFailure::new(FailureClass::PermanentConfiguration))?
                {
                    return Err(crate::supervisor::identity_failure(
                        pw_lifecycle::IdentityFailure::OperationIndeterminate,
                    ));
                }
            }
            Ok(None)
        }
    }
}
pub(crate) fn save_impersonated(
    lease: &mut AttemptLease,
    target: &ApplicationTarget,
    cert: &str,
    key: &str,
) -> std::result::Result<(), RenewalFailure> {
    let bundle = BundleProof {
        cert_pem: cert,
        key_pem: key,
        attempt_id: lease.attempt_id.as_str(),
        source_binding: lease.source_binding.as_str(),
        target_binding: target.name.as_str(),
        operation_id: lease.impersonate_operation_id.as_str(),
    };
    bundle.check_binding(&lease.attempt, &lease.impersonate_operation_id)?;
    let bytes = serde_json::to_vec(&bundle)
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
    crate::write_private_file(&target.output_dir.join(IMPERSONATED_BUNDLE_FILE), &bytes)
        .map_err(|_| RenewalFailure::new(FailureClass::PermanentConfiguration))?;
    lease.attempt.impersonation_published = true;
    persist_attempt(&target.output_dir.join(ATTEMPT_FILE), &lease.attempt)
}

fn persist_attempt(
    path: &std::path::Path,
    attempt: &ApplicationAttempt,
) -> std::result::Result<(), RenewalFailure> {
    let bytes = serde_json::to_vec(attempt)
        .map_err(|_| RenewalFailure::new(FailureClass::ProtocolViolation))?;
    crate::write_private_file(path, &bytes)
        .map_err(|_| RenewalFailure::new(FailureClass::PermanentConfiguration))
}
use crate::Credentials;
use arc_swap::ArcSwapOption;
use pw_errs::{Error, Result};
use pw_lifecycle::{
    ConnectionState, CredentialState, FailureClass, LifecycleStatus, ReadinessReason, RetryPolicy,
};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const REFRESH_BEFORE_EXPIRY: Duration = Duration::from_secs(30);

/// One configured application credential target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplicationTarget {
    pub name: String,
    pub roles: Vec<String>,
    pub output_dir: PathBuf,
}

/// Complete application certificate and matching private key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplicationCredentials {
    pub cert_pem: String,
    pub key_pem: String,
}
/// Result of a real issuance. Its lease remains held until publication completes.
pub struct ApplicationIssue {
    pub(crate) credentials: ApplicationCredentials,
    pub(crate) lease: AttemptLease,
}

impl ApplicationIssue {
    fn credentials(&self) -> &ApplicationCredentials {
        &self.credentials
    }
    fn publish(&self, target: &ApplicationTarget) -> Result<()> {
        let bundle = BundleProof {
            cert_pem: self.credentials.cert_pem.as_str(),
            key_pem: self.credentials.key_pem.as_str(),
            attempt_id: self.lease.attempt_id.as_str(),
            source_binding: self.lease.source_binding.as_str(),
            target_binding: target.name.as_str(),
            operation_id: self.lease.app_operation_id.as_str(),
        };
        bundle
            .check_binding(&self.lease.attempt, &self.lease.app_operation_id)
            .map_err(|_| Error::access_denied("application publication binding changed"))?;
        let bytes = serde_json::to_vec(&bundle)
            .map_err(|error| Error::internal(format!("encode application bundle: {error}")))?;
        // Persist the complete, bound pair first. A restart can finish PEM publication
        // from this proof without another Auth request; completion is recorded last.
        crate::write_private_file(&target.output_dir.join(APPLICATION_BUNDLE_FILE), &bytes)?;
        crate::write_private_file(
            &target.output_dir.join("tls-cert.pem"),
            self.credentials.cert_pem.as_bytes(),
        )?;
        crate::write_private_file(
            &target.output_dir.join("tls-key.pem"),
            self.credentials.key_pem.as_bytes(),
        )
    }
    fn finish(
        self,
        target: &ApplicationTarget,
    ) -> std::result::Result<ApplicationCredentials, RenewalFailure> {
        self.lease.complete(target)?;
        Ok(self.credentials)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleProof<S = String> {
    cert_pem: S,
    key_pem: S,
    attempt_id: S,
    source_binding: S,
    target_binding: S,
    operation_id: S,
}

impl<S: AsRef<str>> BundleProof<S> {
    fn check_binding(
        &self,
        attempt: &ApplicationAttempt,
        operation_id: &str,
    ) -> std::result::Result<(), RenewalFailure> {
        if self.attempt_id.as_ref() != attempt.attempt_id
            || self.source_binding.as_ref() != attempt.source_binding
            || self.target_binding.as_ref() != attempt.target_binding
            || self.operation_id.as_ref() != operation_id
            || self.cert_pem.as_ref().is_empty()
            || self.key_pem.as_ref().is_empty()
        {
            return Err(crate::supervisor::identity_failure(
                pw_lifecycle::IdentityFailure::OperationIndeterminate,
            ));
        }
        Ok(())
    }
}

impl ApplicationCredentials {
    pub fn not_after(&self) -> Result<SystemTime> {
        let der = pw_ca::pem_to_der(&self.cert_pem)?;
        Ok(pw_identity::parse_cert_der(&der)?.not_after)
    }
}

#[derive(Clone)]
pub struct ApplicationSlot {
    target: ApplicationTarget,
    current: Arc<ArcSwapOption<ApplicationCredentials>>,
    status: watch::Sender<LifecycleStatus>,
}

impl ApplicationSlot {
    pub fn new(target: ApplicationTarget) -> Self {
        let initial = LifecycleStatus::new(
            ConnectionState::Starting,
            CredentialState::Missing,
            ReadinessReason::Starting,
        );
        let (status, _receiver) = watch::channel(initial);
        let current = Arc::new(ArcSwapOption::empty());
        Self {
            target,
            current,
            status,
        }
    }
    pub fn target(&self) -> &ApplicationTarget {
        &self.target
    }

    pub fn load(&self) -> Option<Arc<ApplicationCredentials>> {
        self.current.load_full()
    }

    pub fn subscribe(&self) -> watch::Receiver<LifecycleStatus> {
        self.status.subscribe()
    }
    fn publish_status(&self, status: LifecycleStatus) {
        self.status.send_replace(status);
    }

    pub(crate) fn install(&self, credentials: ApplicationCredentials) {
        self.current.store(Some(Arc::new(credentials)));
    }
}

/// Terminal result from the application-slot coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplicationSupervisorExit {
    Shutdown,
    Terminal {
        application: String,
        failure: FailureClass,
    },
}

pub async fn run_application_slots<I, Fut>(
    slots: Vec<ApplicationSlot>,
    bot_credentials: CredentialPublisher,
    resilient: bool,
    shutdown: CancellationToken,
    issue: I,
) -> Result<ApplicationSupervisorExit>
where
    I: Fn(ApplicationTarget, Arc<Credentials>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = std::result::Result<ApplicationIssue, RenewalFailure>> + Send + 'static,
{
    run_application_slots_with_clock(
        slots,
        bot_credentials,
        resilient,
        shutdown,
        issue,
        SystemTime::now,
    )
    .await
}

async fn run_application_slots_with_clock<I, Fut, C>(
    slots: Vec<ApplicationSlot>,
    bot_credentials: CredentialPublisher,
    resilient: bool,
    shutdown: CancellationToken,
    issue: I,
    now: C,
) -> Result<ApplicationSupervisorExit>
where
    I: Fn(ApplicationTarget, Arc<Credentials>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = std::result::Result<ApplicationIssue, RenewalFailure>> + Send + 'static,
    C: Fn() -> SystemTime + Send + Sync + 'static,
{
    let child_shutdown = shutdown.child_token();
    let issue = Arc::new(issue);
    let now = Arc::new(now);
    let mut tasks = JoinSet::new();
    let mut names = std::collections::HashMap::new();
    for slot in slots {
        let bot_credentials = bot_credentials.clone();
        let slot_shutdown = child_shutdown.clone();
        let issue = issue.clone();
        let now = now.clone();
        let name = slot.target().name.clone();
        let task = tasks.spawn(async move {
            let outcome = run_application_slot(
                slot,
                bot_credentials,
                resilient,
                slot_shutdown.clone(),
                issue,
                now,
            )
            .await;
            if matches!(outcome, ApplicationSupervisorExit::Shutdown)
                && !slot_shutdown.is_cancelled()
            {
                Err(Error::internal(
                    "application credential worker returned before cancellation",
                ))
            } else {
                Ok(outcome)
            }
        });
        names.insert(task.id(), name);
    }

    let outcome = loop {
        tokio::select! {
            biased;
            completed = tasks.join_next_with_id(), if !tasks.is_empty() => {
                let Some(completed) = completed else { continue };
                match application_worker_outcome(completed, &mut names) {
                    Ok(ApplicationSupervisorExit::Shutdown) => break Ok(ApplicationSupervisorExit::Shutdown),
                    Ok(terminal @ ApplicationSupervisorExit::Terminal { .. }) => {
                        if !resilient {
                            break Ok(terminal);
                        }
                    }
                    Err(error) => break Err(error),
                }
            }
            _ = shutdown.cancelled() => break Ok(ApplicationSupervisorExit::Shutdown),
        }
    };
    child_shutdown.cancel();
    let cleanup = drain_application_workers(&mut tasks, &mut names, resilient).await;
    match (outcome, cleanup) {
        (Err(error), cleanup) => {
            if let Err(cleanup) = cleanup {
                tracing::error!(%cleanup, "additional application worker cleanup failure");
            }
            Err(error)
        }
        (Ok(_), Err(error)) => Err(error),
        (Ok(outcome), Ok(())) => Ok(outcome),
    }
}

fn application_worker_outcome(
    completed: std::result::Result<
        (tokio::task::Id, Result<ApplicationSupervisorExit>),
        tokio::task::JoinError,
    >,
    names: &mut std::collections::HashMap<tokio::task::Id, String>,
) -> Result<ApplicationSupervisorExit> {
    let (id, result) = match completed {
        Ok((id, result)) => (id, result),
        Err(error) => (
            error.id(),
            Err(Error::internal(if error.is_panic() {
                "application credential worker panicked"
            } else {
                "application credential worker was aborted unexpectedly"
            })),
        ),
    };
    let name = names
        .remove(&id)
        .ok_or_else(|| Error::internal("untracked application credential owner"))?;
    result
        .map_err(|error| Error::internal(format!("application {name} maintenance failed: {error}")))
}

async fn drain_application_workers(
    tasks: &mut JoinSet<Result<ApplicationSupervisorExit>>,
    names: &mut std::collections::HashMap<tokio::task::Id, String>,
    resilient: bool,
) -> Result<()> {
    let drain = async {
        let mut failure = None;
        while let Some(completed) = tasks.join_next_with_id().await {
            let result = match application_worker_outcome(completed, names) {
                Ok(ApplicationSupervisorExit::Shutdown) => Ok(()),
                Ok(_) if resilient => Ok(()),
                Ok(terminal) => Err(Error::internal(format!(
                    "application failed during cleanup: {terminal:?}"
                ))),
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                tracing::error!(%error, "application worker cleanup failed");
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    };
    match tokio::time::timeout(Duration::from_secs(30), drain).await {
        Ok(result) => result,
        Err(_) => {
            let mut pending = names.values().map(String::as_str).collect::<Vec<_>>();
            pending.sort_unstable();
            let error = Error::internal(format!(
                "application credential shutdown deadline exceeded: {}",
                pending.join(", ")
            ));
            tasks.abort_all();
            while let Some(result) = tasks.join_next().await {
                if let Err(error) = result {
                    if !error.is_cancelled() {
                        tracing::error!(
                            "application credential worker panicked during forced shutdown"
                        );
                    }
                }
            }
            Err(error)
        }
    }
}
fn recover_restored(
    slot: &ApplicationSlot,
    bot: &Credentials,
    now: SystemTime,
) -> std::result::Result<bool, RenewalFailure> {
    if !slot
        .target
        .output_dir
        .try_exists()
        .map_err(|_| RenewalFailure::new(FailureClass::PermanentConfiguration))?
    {
        return Ok(false);
    }
    let lock = lock_attempt(&slot.target)?;
    let attempt = read_state::<ApplicationAttempt>(&slot.target.output_dir.join(ATTEMPT_FILE))?;
    let bundle = read_state::<BundleProof>(&slot.target.output_dir.join(APPLICATION_BUNDLE_FILE))?;
    let Some(attempt) = attempt else {
        if bundle.is_some() {
            return Err(crate::supervisor::identity_failure(
                pw_lifecycle::IdentityFailure::OperationIndeterminate,
            ));
        }
        return Ok(false);
    };
    if attempt.target_binding != slot.target.name
        || attempt.source_binding != application_source_binding(&slot.target, bot)?
    {
        return Err(crate::supervisor::identity_failure(
            pw_lifecycle::IdentityFailure::OperationIndeterminate,
        ));
    }
    let Some(bundle) = bundle else {
        if attempt.completed {
            return Err(crate::supervisor::identity_failure(
                pw_lifecycle::IdentityFailure::OperationIndeterminate,
            ));
        }
        return Ok(false);
    };
    // A pending refresh may coexist with the preceding completed pair. It must
    // resume its own operation rather than adopt or mark complete the older pair.
    if !attempt.completed && attempt.previous_attempt_id.as_deref() == Some(&bundle.attempt_id) {
        return Ok(false);
    }
    bundle.check_binding(&attempt, &attempt.app_operation_id)?;
    let issue = ApplicationIssue {
        credentials: ApplicationCredentials {
            cert_pem: bundle.cert_pem,
            key_pem: bundle.key_pem,
        },
        lease: AttemptLease {
            attempt,
            _lock: lock,
        },
    };
    if validate_application_credentials(&slot.target, &issue.credentials, bot, now).is_err() {
        let expired = issue
            .credentials
            .not_after()
            .is_ok_and(|expiry| expiry <= now);
        if !(expired
            && validate_application_credentials_with_expiry(
                &slot.target,
                &issue.credentials,
                bot,
                now,
                true,
            )
            .is_ok())
        {
            return Err(RenewalFailure::new(FailureClass::ProtocolViolation));
        }
        if !issue.lease.completed {
            issue.lease.complete(&slot.target)?;
        }
        return Ok(false);
    }
    issue
        .publish(&slot.target)
        .map_err(|_| RenewalFailure::new(FailureClass::PermanentConfiguration))?;
    slot.install(issue.finish(&slot.target)?);
    Ok(true)
}

async fn run_application_slot<I, Fut, C>(
    slot: ApplicationSlot,
    bot_credentials: CredentialPublisher,
    resilient: bool,
    shutdown: CancellationToken,
    issue: Arc<I>,
    now: Arc<C>,
) -> ApplicationSupervisorExit
where
    I: Fn(ApplicationTarget, Arc<Credentials>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = std::result::Result<ApplicationIssue, RenewalFailure>> + Send + 'static,
    C: Fn() -> SystemTime + Send + Sync + 'static,
{
    let mut retry = RetryPolicy::application_credentials().schedule();
    let mut restore_pending = true;
    let mut failures = 0_u64;

    loop {
        let now_at_start = now();
        if let Some(current) = slot.load() {
            let renewal_wait = current
                .not_after()
                .ok()
                .and_then(|expiry| expiry.checked_sub(REFRESH_BEFORE_EXPIRY))
                .and_then(|deadline| deadline.duration_since(now_at_start).ok())
                .unwrap_or_default();
            if let Err(exit) = await_application_work(
                &slot,
                &shutdown,
                now.as_ref(),
                failures,
                tokio::time::sleep(renewal_wait),
            )
            .await
            {
                return exit;
            }
        }
        let generation = match await_application_work(
            &slot,
            &shutdown,
            now.as_ref(),
            failures,
            bot_credentials.pin_generation(),
        )
        .await
        {
            Ok(guard) => guard,
            Err(exit) => return exit,
        };
        let bot = bot_credentials.load();
        let bot_expiry = match bot.not_after() {
            Ok(expiry) if expiry > now() => expiry,
            Ok(_) => {
                expire_application(&slot, failures);
                return ApplicationSupervisorExit::Terminal {
                    application: slot.target.name.clone(),
                    failure: FailureClass::PermanentIdentity(
                        pw_lifecycle::IdentityFailure::Expired,
                    ),
                };
            }
            Err(_) => {
                publish_terminal_status(&slot, failures, now());
                return ApplicationSupervisorExit::Terminal {
                    application: slot.target.name.clone(),
                    failure: FailureClass::ProtocolViolation,
                };
            }
        };
        if restore_pending && slot.load().is_none() {
            restore_pending = false;
            match recover_restored(&slot, &bot, now()) {
                Ok(true) => {
                    slot.publish_status(app_status(
                        ConnectionState::Connected,
                        CredentialState::Valid,
                        ReadinessReason::Ready,
                        failures,
                        None,
                        slot.load().as_deref(),
                        now(),
                    ));
                    continue;
                }
                Ok(false) => {}
                Err(error) => {
                    publish_terminal_status(&slot, failures.saturating_add(1), now());
                    return ApplicationSupervisorExit::Terminal {
                        application: slot.target.name.clone(),
                        failure: error.class(),
                    };
                }
            }
        }
        slot.publish_status(app_status(
            ConnectionState::Authenticating,
            slot.load()
                .map_or(CredentialState::Missing, |_| CredentialState::Renewing),
            ReadinessReason::Retrying,
            failures,
            None,
            slot.load().as_deref(),
            now_at_start,
        ));

        let issuance = async {
            let remaining = bot_expiry.duration_since(now()).unwrap_or_default();
            if remaining.is_zero() {
                return Err(RenewalFailure::new(FailureClass::PermanentIdentity(
                    pw_lifecycle::IdentityFailure::Expired,
                )));
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep(remaining) => {
                    Err(RenewalFailure::new(FailureClass::PermanentIdentity(
                        pw_lifecycle::IdentityFailure::Expired,
                    )))
                }
                result = async { issue(slot.target.clone(), bot).await } => result,
            }
        };
        let attempt = match await_application_work(
            &slot,
            &shutdown,
            now.as_ref(),
            failures,
            issuance,
        )
        .await
        {
            Ok(attempt) => attempt,
            Err(exit) => return exit,
        };
        match attempt {
            Ok(candidate) => {
                let bot = bot_credentials.load();
                let credentials = candidate.credentials();
                let source = application_source_binding(&slot.target, &bot);
                if !source
                    .as_ref()
                    .is_ok_and(|source| source == &candidate.lease.source_binding)
                    || candidate.lease.target_binding != slot.target.name
                    || validate_application_credentials(&slot.target, credentials, &bot, now())
                        .is_err()
                {
                    publish_terminal_status(&slot, failures.saturating_add(1), now());
                    return ApplicationSupervisorExit::Terminal {
                        application: slot.target.name.clone(),
                        failure: FailureClass::ProtocolViolation,
                    };
                }
                if let Err(error) = candidate.publish(&slot.target) {
                    tracing::error!("application credential publication failed: {error}");
                    publish_terminal_status(&slot, failures.saturating_add(1), now());
                    return ApplicationSupervisorExit::Terminal {
                        application: slot.target.name.clone(),
                        failure: FailureClass::PermanentConfiguration,
                    };
                }
                let candidate = match candidate.finish(&slot.target) {
                    Ok(credentials) => credentials,
                    Err(error) => {
                        tracing::error!(
                            "application operation completion failed: {:?}",
                            error.class()
                        );
                        publish_terminal_status(&slot, failures.saturating_add(1), now());
                        return ApplicationSupervisorExit::Terminal {
                            application: slot.target.name.clone(),
                            failure: error.class(),
                        };
                    }
                };
                slot.install(candidate);
                restore_pending = false;
                retry.reset();
                slot.publish_status(app_status(
                    ConnectionState::Connected,
                    CredentialState::Valid,
                    ReadinessReason::Ready,
                    failures,
                    None,
                    slot.load().as_deref(),
                    now(),
                ));
            }
            Err(error) if !resilient || !error.class().is_retryable() => {
                if error.class()
                    == FailureClass::PermanentIdentity(pw_lifecycle::IdentityFailure::Expired)
                {
                    expire_application(&slot, failures);
                } else {
                    publish_terminal_status(&slot, failures.saturating_add(1), now());
                }
                return ApplicationSupervisorExit::Terminal {
                    application: slot.target.name.clone(),
                    failure: error.class(),
                };
            }
            Err(error) => {
                drop(generation);
                failures = failures.saturating_add(1);
                let delay = retry
                    .next_delay(error.class(), 0)
                    .unwrap_or(RetryPolicy::application_credentials().maximum());
                slot.publish_status(app_status(
                    ConnectionState::Retrying,
                    slot.load()
                        .map_or(CredentialState::Missing, |_| CredentialState::Expiring),
                    ReadinessReason::Retrying,
                    failures,
                    Some(delay),
                    slot.load().as_deref(),
                    now(),
                ));
                if let Err(exit) = await_application_work(
                    &slot,
                    &shutdown,
                    now.as_ref(),
                    failures,
                    tokio::time::sleep(delay),
                )
                .await
                {
                    return exit;
                }
            }
        }
    }
}

/// Expiry removes only the old serving snapshot; it does not cancel replacement work or
/// shorten its independent retry delay.
async fn await_application_work<F, C>(
    slot: &ApplicationSlot,
    shutdown: &CancellationToken,
    now: &C,
    failures: u64,
    work: F,
) -> std::result::Result<F::Output, ApplicationSupervisorExit>
where
    F: Future,
    C: Fn() -> SystemTime,
{
    if shutdown.is_cancelled() {
        return Err(ApplicationSupervisorExit::Shutdown);
    }
    let expiry = match slot.load().map(|current| current.not_after()).transpose() {
        Ok(expiry) => expiry,
        Err(_) => {
            publish_terminal_status(slot, failures, now());
            return Err(ApplicationSupervisorExit::Terminal {
                application: slot.target.name.clone(),
                failure: FailureClass::ProtocolViolation,
            });
        }
    };
    let mut monitor_expiry = expiry.is_some();
    let deadline = tokio::time::Instant::now()
        + expiry
            .and_then(|expiry| expiry.duration_since(now()).ok())
            .unwrap_or_default();
    let expired = tokio::time::sleep_until(deadline);
    tokio::pin!(expired, work);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Err(ApplicationSupervisorExit::Shutdown),
            _ = &mut expired, if monitor_expiry => {
                expire_application(slot, failures);
                monitor_expiry = false;
            }
            result = &mut work => {
                if monitor_expiry && expiry.is_some_and(|expiry| now() >= expiry) {
                    expire_application(slot, failures);
                }
                return Ok(result);
            }
        }
    }
}

fn expire_application(slot: &ApplicationSlot, failures: u64) {
    slot.current.store(None);
    slot.publish_status(
        LifecycleStatus::new(
            ConnectionState::Retrying,
            CredentialState::Expired,
            ReadinessReason::StaleCredential,
        )
        .with_recovery(failures, None)
        .with_certificate_time_to_expiry(Some(0)),
    );
}

fn publish_terminal_status(slot: &ApplicationSlot, failures: u64, now: SystemTime) {
    let current = slot.load();
    let credential = current
        .as_ref()
        .map_or(CredentialState::Rejected, |_| CredentialState::Expiring);
    slot.publish_status(app_status(
        ConnectionState::Stopped,
        credential,
        ReadinessReason::TerminalFailure,
        failures,
        None,
        current.as_deref(),
        now,
    ));
}

fn app_status(
    connection: ConnectionState,
    credential: CredentialState,
    readiness: ReadinessReason,
    failures: u64,
    next_retry: Option<Duration>,
    current: Option<&ApplicationCredentials>,
    now: SystemTime,
) -> LifecycleStatus {
    let expiry = current
        .and_then(|credentials| credentials.not_after().ok())
        .map(|expiry| signed_seconds_between(now, expiry));
    LifecycleStatus::new(connection, credential, readiness)
        .with_recovery(failures, next_retry)
        .with_certificate_time_to_expiry(expiry)
}

fn signed_seconds_between(now: SystemTime, later: SystemTime) -> i64 {
    match later.duration_since(now) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(error) => -i64::try_from(error.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

pub(crate) fn validate_issued_material(
    credentials: &ApplicationCredentials,
    bot: &Credentials,
    now: SystemTime,
) -> Result<pw_identity::CertIdentity> {
    validate_issued_material_with_expiry(credentials, bot, now, false)
}

fn validate_issued_material_with_expiry(
    credentials: &ApplicationCredentials,
    bot: &Credentials,
    now: SystemTime,
    allow_expired_application: bool,
) -> Result<pw_identity::CertIdentity> {
    let source = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&bot.cert_pem)?)?;
    let view = bot.trust_view(&source.cluster, now)?;
    view.check(now)?;
    pw_tls::client_config(
        view.public_keys(),
        Some((&credentials.cert_pem, &credentials.key_pem)),
        &[],
    )?;
    let der = pw_ca::pem_to_der(&credentials.cert_pem)?;
    let verification_now = if allow_expired_application {
        let parsed = pw_identity::parse_cert_der(&der)?;
        if parsed.is_expired(now) {
            parsed
                .not_after
                .checked_sub(Duration::from_secs(1))
                .ok_or_else(|| Error::bad_parameter("invalid application certificate expiry"))?
        } else {
            now
        }
    } else {
        now
    };
    let identity = pw_identity::verify_certificate_der_at(&der, view.public_keys(), verification_now)?;
    if source.is_expired(now) || (!allow_expired_application && identity.is_expired(now)) {
        return Err(Error::access_denied(
            "issuance source or credential is expired",
        ));
    }
    if identity.identity.username != source.identity.username {
        return Err(Error::access_denied(
            "issued credential belongs to a different source",
        ));
    }
    Ok(identity)
}

fn validate_application_credentials(
    target: &ApplicationTarget,
    credentials: &ApplicationCredentials,
    bot: &Credentials,
    now: SystemTime,
) -> Result<()> {
    validate_application_credentials_with_expiry(target, credentials, bot, now, false)
}

fn validate_application_credentials_with_expiry(
    target: &ApplicationTarget,
    credentials: &ApplicationCredentials,
    bot: &Credentials,
    now: SystemTime,
    allow_expired_application: bool,
) -> Result<()> {
    let identity =
        validate_issued_material_with_expiry(credentials, bot, now, allow_expired_application)?;
    if identity.renewable
        || identity.bot_name.is_some()
        || identity.route_to_database.is_some()
        || identity.route_to_cluster.is_some()
        || identity
            .route_to_app
            .as_ref()
            .map(|route| route.name.as_str())
            != Some(&target.name)
    {
        return Err(Error::access_denied(
            "application credential scope does not match its slot",
        ));
    }
    let roles: std::collections::BTreeSet<_> = identity.identity.roles.iter().collect();
    let requested: std::collections::BTreeSet<_> = target.roles.iter().collect();
    if roles != requested {
        return Err(Error::access_denied(
            "application credential roles do not match its slot",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer, TlsCertReq};
    use pw_identity::RouteToApp;
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::UNIX_EPOCH;
    use tokio::sync::mpsc;

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn required<T>(value: Option<T>, context: &str) -> TestResult<T> {
        value.ok_or_else(|| context.to_owned().into())
    }

    fn temp_dir(tag: &str) -> TestResult<PathBuf> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())?;
        let dir = std::env::temp_dir().join(format!("pw-app-slots-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn cleanup(dir: &Path) -> TestResult {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    async fn test_ca() -> TestResult<CertAuthority> {
        let backend = MemoryBackend::new();
        Ok(CertAuthority::load_or_init(
            "test",
            Encryptor::from_master(b"application-slot-test-key")?,
            backend.clone(),
            Arc::new(BackendLog::new(backend)),
        )
        .await?)
    }

    async fn bot_credentials(ca: &CertAuthority) -> TestResult<Credentials> {
        let pair = ca
            .issue_tls(TlsCertReq {
                operation_id: "applications-bot".into(),
                actor: "system".into(),
                expires: None,
                username: "bot".into(),
                checks: Vec::new(),
                roles: vec!["bot".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(3_600),
                renewable: true,
                bot_name: Some("bot".into()),
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: Some("instance-1".into()),
                generation: Some(1),
                mfa_verified: false,
                host_binding: None,
                route_to_database: None,
            })
            .await?;
        let recovery = ca
            .issue_recovery_tls(pw_ca::RecoveryTlsReq {
                operation_id: "applications-recovery".into(),
                actor: "system".into(),
                name: "connector".into(),
                dns_names: Vec::new(),
                ttl: Duration::from_secs(3600),
                checks: Vec::new(),
            })
            .await?;
        let trust = pw_authclient::TrustEnrollment::new(
            ca.trust_view(CaType::Tls).await?,
            ca.recovery_anchor().await?,
            recovery.cert_pem,
            recovery.key_pem,
        )?;
        Ok(Credentials {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            trust,
            token_hash: "token-hash".into(),
        })
    }

    static APP_ISSUE_INTENT: AtomicU64 = AtomicU64::new(0);

    async fn app_credentials(
        ca: &CertAuthority,
        name: &str,
        ttl: Duration,
    ) -> TestResult<ApplicationCredentials> {
        let intent = APP_ISSUE_INTENT.fetch_add(1, Ordering::Relaxed);
        let pair = ca
            .issue_tls(TlsCertReq {
                operation_id: format!("applications-app-{name}-{intent}"),
                actor: "system".into(),
                expires: None,
                username: "bot".into(),
                checks: Vec::new(),
                roles: vec!["app".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl,
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: Some(RouteToApp {
                    name: name.into(),
                    session_id: format!("{name}-session"),
                    target_port: 443,
                    cluster: "test".into(),
                }),
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                host_binding: None,
                route_to_database: None,
            })
            .await?;
        Ok(ApplicationCredentials {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
        })
    }

    fn application_issue(
        target: &ApplicationTarget,
        bot: &Credentials,
        credentials: ApplicationCredentials,
    ) -> std::result::Result<ApplicationIssue, RenewalFailure> {
        let source = application_source_binding(target, bot)?;
        let lease = prepare_attempt(target, &source)?;
        Ok(ApplicationIssue { credentials, lease })
    }

    fn target(root: &Path, name: &str) -> ApplicationTarget {
        ApplicationTarget {
            name: name.into(),
            roles: vec!["app".into()],
            output_dir: root.join(name),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn applications_progress_independently_and_retain_last_valid_snapshot() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let healthy_credentials =
            app_credentials(&ca, "healthy", Duration::from_secs(3_600)).await?;
        let flaky_credentials = app_credentials(&ca, "flaky", Duration::from_secs(3_600)).await?;
        let now = healthy_credentials.not_after()? - Duration::from_secs(3_590);
        let root = temp_dir("independent")?;
        let healthy = ApplicationSlot::new(target(&root, "healthy"));
        let flaky = ApplicationSlot::new(target(&root, "flaky"));
        let healthy_reader = healthy.clone();
        let flaky_reader = flaky.clone();
        let mut flaky_status = flaky.subscribe();
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let flaky_attempts = Arc::new(AtomicUsize::new(0));
        let attempts = flaky_attempts.clone();
        let (attempt_sender, mut attempt_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            run_application_slots_with_clock(
                vec![healthy, flaky],
                bot,
                true,
                shutdown,
                move |target, bot| {
                    let _sent = attempt_sender.send(target.name.clone());
                    let result = match target.name.as_str() {
                        "healthy" => application_issue(&target, &bot, healthy_credentials.clone()),
                        "flaky" if attempts.fetch_add(1, Ordering::SeqCst) == 0 => {
                            Err(RenewalFailure::new(FailureClass::Transient))
                        }
                        "flaky" => application_issue(&target, &bot, flaky_credentials.clone()),
                        _ => Err(RenewalFailure::new(FailureClass::ProtocolViolation)),
                    };
                    std::future::ready(result)
                },
                move || now,
            )
            .await
        });

        let first = required(attempt_receiver.recv().await, "first application attempt")?;
        let second = required(attempt_receiver.recv().await, "second application attempt")?;
        assert_eq!(
            BTreeSet::from([first, second]),
            BTreeSet::from([String::from("flaky"), String::from("healthy")])
        );
        tokio::task::yield_now().await;
        assert!(healthy_reader.load().is_some());
        assert!(flaky_reader.load().is_none());
        while flaky_status.borrow().next_retry_in_millis() != Some(2_000) {
            flaky_status.changed().await?;
        }

        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(
            required(attempt_receiver.recv().await, "flaky application retry")?,
            "flaky"
        );
        while flaky_reader.load().is_none() {
            flaky_status.changed().await?;
        }
        assert!(healthy_reader.load().is_some());
        cancel.cancel();
        assert_eq!(task.await??, ApplicationSupervisorExit::Shutdown);
        cleanup(&root)?;
        Ok(())
    }
    #[tokio::test(start_paused = true)]
    async fn refresh_starts_thirty_seconds_before_expiry() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let current = app_credentials(&ca, "web", Duration::from_secs(3_600)).await?;
        let now = current.not_after()? - Duration::from_secs(40);
        let root = temp_dir("early")?;
        let slot = ApplicationSlot::new(target(&root, "web"));
        let slot_reader = slot.clone();
        slot.install(current);
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let (attempt_sender, mut attempt_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            run_application_slots_with_clock(
                vec![slot],
                bot,
                true,
                shutdown,
                move |_, _| {
                    let _sent = attempt_sender.send(());
                    std::future::pending::<std::result::Result<ApplicationIssue, RenewalFailure>>()
                },
                move || now,
            )
            .await
        });

        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(matches!(
            attempt_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(slot_reader.load().is_some());
        tokio::time::advance(Duration::from_secs(1)).await;
        required(attempt_receiver.recv().await, "early application refresh")?;
        cancel.cancel();
        assert_eq!(task.await??, ApplicationSupervisorExit::Shutdown);
        cleanup(&root)?;
        Ok(())
    }
    #[tokio::test(start_paused = true)]
    async fn expiry_clears_snapshot_while_refresh_issue_is_stalled() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let current = app_credentials(&ca, "web", Duration::from_secs(5)).await?;
        let base = current.not_after()? - Duration::from_secs(5);
        let clock = Arc::new(AtomicU64::new(0));
        let root = temp_dir("expiry-issue")?;
        let slot = ApplicationSlot::new(target(&root, "web"));
        slot.install(current);
        let reader = slot.clone();
        let mut status = slot.subscribe();
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let (attempt_sender, mut attempt_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn({
            let clock = clock.clone();
            async move {
                run_application_slots_with_clock(
                    vec![slot],
                    bot,
                    true,
                    shutdown,
                    move |_, _| {
                        let _ = attempt_sender.send(());
                        std::future::pending::<
                            std::result::Result<ApplicationIssue, RenewalFailure>,
                        >()
                    },
                    move || base + Duration::from_secs(clock.load(Ordering::SeqCst)),
                )
                .await
            }
        });
        required(attempt_receiver.recv().await, "stalled refresh")?;
        clock.store(5, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(5)).await;
        status
            .wait_for(|value| value.credential_state() == CredentialState::Expired)
            .await?;
        assert!(reader.load().is_none());
        assert!(matches!(
            attempt_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        cancel.cancel();
        assert_eq!(task.await??, ApplicationSupervisorExit::Shutdown);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_clears_snapshot_during_independent_retry_wait() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let current = app_credentials(&ca, "web", Duration::from_secs(5)).await?;
        let base = current.not_after()? - Duration::from_secs(5);
        let clock = Arc::new(AtomicU64::new(0));
        let root = temp_dir("expiry-retry")?;
        let slot = ApplicationSlot::new(target(&root, "web"));
        slot.install(current);
        let reader = slot.clone();
        let mut status = slot.subscribe();
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let (attempt_sender, mut attempt_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn({
            let clock = clock.clone();
            async move {
                run_application_slots_with_clock(
                    vec![slot],
                    bot,
                    true,
                    shutdown,
                    move |_, _| {
                        let _ = attempt_sender.send(());
                        std::future::ready(Err(RenewalFailure::new(FailureClass::Transient)))
                    },
                    move || base + Duration::from_secs(clock.load(Ordering::SeqCst)),
                )
                .await
            }
        });
        required(attempt_receiver.recv().await, "initial retry")?;
        clock.store(2, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(2)).await;
        required(attempt_receiver.recv().await, "second retry")?;
        clock.store(5, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(3)).await;
        status
            .wait_for(|value| value.credential_state() == CredentialState::Expired)
            .await?;
        assert!(reader.load().is_none());
        assert!(matches!(
            attempt_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        clock.store(6, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(1)).await;
        required(
            attempt_receiver.recv().await,
            "retry retains its original deadline",
        )?;
        cancel.cancel();
        assert_eq!(task.await??, ApplicationSupervisorExit::Shutdown);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn resilient_retry_caps_at_five_minutes_without_extending_expiry() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let current = app_credentials(&ca, "web", Duration::from_secs(60)).await?;
        let now = current.not_after()? - Duration::from_secs(20);
        let started = tokio::time::Instant::now();
        let root = temp_dir("retry-cap")?;
        let slot = ApplicationSlot::new(target(&root, "web"));
        slot.install(current.clone());
        let reader = slot.clone();
        let mut status = slot.subscribe();
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let (attempt_sender, mut attempt_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            run_application_slots_with_clock(
                vec![slot],
                bot,
                true,
                shutdown,
                move |_, _| {
                    let _sent = attempt_sender.send(());
                    std::future::ready(Err(RenewalFailure::new(FailureClass::Transient)))
                },
                move || now + started.elapsed(),
            )
            .await
        });

        required(attempt_receiver.recv().await, "initial failed refresh")?;
        for delay in [2_u64, 4, 8, 16, 32, 64, 128, 256, 300] {
            while status.borrow().next_retry_in_millis() != Some(delay * 1_000) {
                status.changed().await?;
            }
            assert_eq!(
                reader.load().is_some(),
                started.elapsed() < Duration::from_secs(20)
            );
            tokio::time::advance(Duration::from_secs(delay)).await;
            required(attempt_receiver.recv().await, "application retry")?;
        }
        while status.borrow().next_retry_in_millis() != Some(300_000) {
            status.changed().await?;
        }
        cancel.cancel();
        assert_eq!(task.await??, ApplicationSupervisorExit::Shutdown);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn non_resilient_failure_is_terminal() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let root = temp_dir("non-resilient")?;
        let slot = ApplicationSlot::new(target(&root, "web"));
        let outcome = run_application_slots_with_clock(
            vec![slot],
            bot,
            false,
            CancellationToken::new(),
            |_, _| std::future::ready(Err(RenewalFailure::new(FailureClass::Transient))),
            SystemTime::now,
        )
        .await?;
        assert_eq!(
            outcome,
            ApplicationSupervisorExit::Terminal {
                application: "web".into(),
                failure: FailureClass::Transient,
            }
        );
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn resilient_terminal_slot_does_not_stop_valid_application() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let healthy_credentials =
            app_credentials(&ca, "healthy", Duration::from_secs(3_600)).await?;
        let now = healthy_credentials.not_after()? - Duration::from_secs(3_590);
        let root = temp_dir("terminal-isolation")?;
        let healthy = ApplicationSlot::new(target(&root, "healthy"));
        let broken = ApplicationSlot::new(target(&root, "broken"));
        let mut healthy_status = healthy.subscribe();
        let mut broken_status = broken.subscribe();
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let task = tokio::spawn(async move {
            run_application_slots_with_clock(
                vec![healthy, broken],
                bot,
                true,
                shutdown,
                move |target, bot| {
                    let result = if target.name == "healthy" {
                        application_issue(&target, &bot, healthy_credentials.clone())
                    } else {
                        Err(RenewalFailure::new(FailureClass::PermanentIdentity(
                            pw_lifecycle::IdentityFailure::Revoked,
                        )))
                    };
                    std::future::ready(result)
                },
                move || now,
            )
            .await
        });

        tokio::time::timeout(
            Duration::from_secs(5),
            healthy_status.wait_for(|status| status.readiness_reason() == ReadinessReason::Ready),
        )
        .await
        .map_err(|_| "healthy application did not become ready")??;
        tokio::time::timeout(Duration::from_secs(5), async {
            while broken_status.borrow().readiness_reason() != ReadinessReason::TerminalFailure {
                broken_status.changed().await?;
            }
            Ok::<_, tokio::sync::watch::error::RecvError>(())
        })
        .await
        .map_err(|_| "broken application did not become terminal")??;
        assert!(!task.is_finished());
        cancel.cancel();
        assert_eq!(task.await??, ApplicationSupervisorExit::Shutdown);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn invalid_and_expired_credentials_are_never_published() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let valid = app_credentials(&ca, "web", Duration::from_secs(3_600)).await?;
        let mut invalid = valid.clone();
        invalid.key_pem = "not a private key".into();
        let now = valid.not_after()? - Duration::from_secs(3_590);
        let root = temp_dir("invalid")?;
        let invalid_slot = ApplicationSlot::new(target(&root, "web"));
        let invalid_reader = invalid_slot.clone();
        let outcome = run_application_slots_with_clock(
            vec![invalid_slot],
            bot.clone(),
            false,
            CancellationToken::new(),
            move |target, bot| {
                std::future::ready(application_issue(&target, &bot, invalid.clone()))
            },
            move || now,
        )
        .await?;
        assert!(invalid_reader.load().is_none());
        assert!(matches!(
            outcome,
            ApplicationSupervisorExit::Terminal {
                failure: FailureClass::ProtocolViolation,
                ..
            }
        ));

        let expired_slot = ApplicationSlot::new(target(&root, "web-expired"));
        let expired_reader = expired_slot.clone();
        let expired = app_credentials(&ca, "web-expired", Duration::from_secs(600)).await?;
        let expired_now = expired.not_after()? + Duration::from_secs(1);
        let outcome = run_application_slots_with_clock(
            vec![expired_slot],
            bot,
            false,
            CancellationToken::new(),
            move |target, bot| {
                std::future::ready(application_issue(&target, &bot, expired.clone()))
            },
            move || expired_now,
        )
        .await?;
        assert!(expired_reader.load().is_none());
        assert!(matches!(
            outcome,
            ApplicationSupervisorExit::Terminal {
                failure: FailureClass::ProtocolViolation,
                ..
            }
        ));
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_interrupts_pending_application_issuance() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let root = temp_dir("cancel")?;
        let slot = ApplicationSlot::new(target(&root, "web"));
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let (attempt_sender, mut attempt_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            run_application_slots(vec![slot], bot, true, shutdown, move |_, _| {
                let _sent = attempt_sender.send(());
                std::future::pending::<std::result::Result<ApplicationIssue, RenewalFailure>>()
            })
            .await
        });
        required(
            attempt_receiver.recv().await,
            "pending application issuance",
        )?;
        cancel.cancel();
        assert_eq!(task.await??, ApplicationSupervisorExit::Shutdown);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test]
    async fn attempt_identity_is_stable_until_completion_and_secret_free() -> TestResult {
        let ca = test_ca().await?;
        let bot = bot_credentials(&ca).await?;
        let root = temp_dir("attempt-identity")?;
        let target = target(&root, "web");
        let source = application_source_binding(&target, &bot)
            .map_err(|error| format!("{:?}", error.class()))?;
        let first =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        let first_id = first.attempt_id.clone();
        let first_operation = first.app_operation_id.clone();
        drop(first);
        let retry =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        assert_eq!(first_id, retry.attempt_id);
        assert_eq!(first_operation, retry.app_operation_id);
        let metadata = std::fs::read_to_string(root.join("web/operation-attempt.json"))?;
        assert!(!metadata.contains("source-a"));
        assert!(!metadata.contains("secret"));
        let credentials = app_credentials(&ca, "web", Duration::from_secs(3_600)).await?;
        let issue = ApplicationIssue {
            credentials,
            lease: retry,
        };
        issue.publish(&target)?;
        let _ = issue
            .finish(&target)
            .map_err(|error| format!("{:?}", error.class()))?;
        let successor =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        assert_ne!(first_id, successor.attempt_id);
        drop(successor);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test]
    async fn pending_source_binding_change_is_indeterminate() -> TestResult {
        let ca = test_ca().await?;
        let bot = bot_credentials(&ca).await?;
        let root = temp_dir("attempt-binding")?;
        let target = target(&root, "web");
        let source = application_source_binding(&target, &bot)
            .map_err(|error| format!("{:?}", error.class()))?;
        let _ =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        let result = prepare_attempt(&target, "changed-source");
        assert!(result.is_err());
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test]
    async fn pending_application_bundle_restores_without_reissuance() -> TestResult {
        let ca = test_ca().await?;
        let bot = bot_credentials(&ca).await?;
        let root = temp_dir("restore-pending")?;
        let target = target(&root, "web");
        let credentials = app_credentials(&ca, "web", Duration::from_secs(3_600)).await?;
        let now = credentials.not_after()? - Duration::from_secs(3_590);
        let issue = application_issue(&target, &bot, credentials.clone())
            .map_err(|error| format!("{:?}", error.class()))?;
        let attempt_id = issue.lease.attempt_id.clone();
        issue.publish(&target)?;
        drop(issue);

        let slot = ApplicationSlot::new(target.clone());
        assert!(recover_restored(&slot, &bot, now).map_err(|error| format!("{:?}", error.class()))?);
        assert_eq!(slot.load().as_deref(), Some(&credentials));
        let restored = read_state::<ApplicationAttempt>(&target.output_dir.join(ATTEMPT_FILE))
            .map_err(|error| format!("{:?}", error.class()))?
            .ok_or("restored attempt missing")?;
        assert_eq!(restored.attempt_id, attempt_id);
        assert!(restored.completed);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test]
    async fn staged_impersonation_restart_preserves_pair_and_attempt() -> TestResult {
        let ca = test_ca().await?;
        let bot = bot_credentials(&ca).await?;
        let root = temp_dir("restore-impersonated")?;
        let target = target(&root, "web");
        let source = application_source_binding(&target, &bot)
            .map_err(|error| format!("{:?}", error.class()))?;
        let mut lease =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        let credentials = app_credentials(&ca, "web", Duration::from_secs(3_600)).await?;
        save_impersonated(
            &mut lease,
            &target,
            &credentials.cert_pem,
            &credentials.key_pem,
        )
        .map_err(|error| format!("{:?}", error.class()))?;
        let attempt_id = lease.attempt_id.clone();
        drop(lease);
        let lease =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        let pair = load_impersonated(&lease, &target)
            .map_err(|error| format!("{:?}", error.class()))?
            .ok_or("staged impersonation missing")?;
        assert_eq!(pair, (credentials.cert_pem, credentials.key_pem));
        assert_eq!(lease.attempt_id, attempt_id);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test]
    async fn completed_bundle_loss_cannot_start_a_new_attempt() -> TestResult {
        let ca = test_ca().await?;
        let bot = bot_credentials(&ca).await?;
        let root = temp_dir("completed-bundle-loss")?;
        let target = target(&root, "web");
        let credentials = app_credentials(&ca, "web", Duration::from_secs(3_600)).await?;
        let now = credentials.not_after()? - Duration::from_secs(3_590);
        let issue = application_issue(&target, &bot, credentials)
            .map_err(|error| format!("{:?}", error.class()))?;
        let attempt_id = issue.lease.attempt_id.clone();
        issue.publish(&target)?;
        let _ = issue
            .finish(&target)
            .map_err(|error| format!("{:?}", error.class()))?;
        std::fs::remove_file(target.output_dir.join(APPLICATION_BUNDLE_FILE))?;
        let slot = ApplicationSlot::new(target.clone());
        assert_eq!(
            recover_restored(&slot, &bot, now)
                .err()
                .map(|error| error.class()),
            Some(FailureClass::PermanentIdentity(
                pw_lifecycle::IdentityFailure::OperationIndeterminate
            ))
        );
        assert!(slot.load().is_none());
        let source = application_source_binding(&target, &bot)
            .map_err(|error| format!("{:?}", error.class()))?;
        assert!(prepare_attempt(&target, &source).is_err());
        let attempt = read_state::<ApplicationAttempt>(&target.output_dir.join(ATTEMPT_FILE))
            .map_err(|error| format!("{:?}", error.class()))?
            .ok_or("attempt missing")?;
        assert_eq!(attempt.attempt_id, attempt_id);
        assert!(attempt.completed);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test]
    async fn lost_published_impersonation_remains_indeterminate_after_restart() -> TestResult {
        let ca = test_ca().await?;
        let bot = bot_credentials(&ca).await?;
        let root = temp_dir("impersonation-loss")?;
        let target = target(&root, "web");
        let source = application_source_binding(&target, &bot)
            .map_err(|error| format!("{:?}", error.class()))?;
        let mut lease =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        let credentials = app_credentials(&ca, "web", Duration::from_secs(3_600)).await?;
        save_impersonated(
            &mut lease,
            &target,
            &credentials.cert_pem,
            &credentials.key_pem,
        )
        .map_err(|error| format!("{:?}", error.class()))?;
        let attempt = lease.attempt.clone();
        drop(lease);
        std::fs::remove_file(target.output_dir.join(IMPERSONATED_BUNDLE_FILE))?;
        let lease =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        assert_eq!(lease.attempt, attempt);
        assert_eq!(
            load_impersonated(&lease, &target)
                .err()
                .map(|error| error.class()),
            Some(FailureClass::PermanentIdentity(
                pw_lifecycle::IdentityFailure::OperationIndeterminate
            ))
        );
        drop(lease);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test]
    async fn prior_bundle_cannot_complete_a_new_pending_attempt() -> TestResult {
        let ca = test_ca().await?;
        let bot = bot_credentials(&ca).await?;
        let root = temp_dir("previous-bundle")?;
        let target = target(&root, "web");
        let credentials = app_credentials(&ca, "web", Duration::from_secs(3_600)).await?;
        let now = credentials.not_after()? - Duration::from_secs(3_590);
        let issue = application_issue(&target, &bot, credentials)
            .map_err(|error| format!("{:?}", error.class()))?;
        let old_id = issue.lease.attempt_id.clone();
        issue.publish(&target)?;
        let _ = issue
            .finish(&target)
            .map_err(|error| format!("{:?}", error.class()))?;
        let source = application_source_binding(&target, &bot)
            .map_err(|error| format!("{:?}", error.class()))?;
        let pending =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        assert_ne!(pending.attempt_id, old_id);
        assert_eq!(
            pending.previous_attempt_id.as_deref(),
            Some(old_id.as_str())
        );
        let pending_attempt = pending.attempt.clone();
        drop(pending);
        let slot = ApplicationSlot::new(target.clone());
        assert!(
            !recover_restored(&slot, &bot, now).map_err(|error| format!("{:?}", error.class()))?
        );
        assert!(slot.load().is_none());
        let retry =
            prepare_attempt(&target, &source).map_err(|error| format!("{:?}", error.class()))?;
        assert_eq!(retry.attempt, pending_attempt);
        assert!(!retry.completed);
        drop(retry);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn worker_recovers_published_bundle_without_issuance_callback() -> TestResult {
        let ca = test_ca().await?;
        let bot = CredentialPublisher::new(bot_credentials(&ca).await?);
        let root = temp_dir("worker-restore")?;
        let target = target(&root, "web");
        let credentials = app_credentials(&ca, "web", Duration::from_secs(3_600)).await?;
        let now = credentials.not_after()? - Duration::from_secs(3_590);
        let issue_bot = bot.load();
        let issue = application_issue(&target, &issue_bot, credentials.clone())
            .map_err(|error| format!("{:?}", error.class()))?;
        issue.publish(&target)?;
        drop(issue);
        let slot = ApplicationSlot::new(target);
        let reader = slot.clone();
        let mut statuses = slot.subscribe();
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = calls.clone();
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let task = tokio::spawn(async move {
            run_application_slots_with_clock(
                vec![slot],
                bot,
                true,
                shutdown,
                move |_, _| {
                    callback_calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err(RenewalFailure::new(FailureClass::ProtocolViolation)))
                },
                move || now,
            )
            .await
        });
        tokio::time::timeout(
            Duration::from_secs(1),
            statuses.wait_for(|status| status.readiness_reason() == ReadinessReason::Ready),
        )
        .await??;
        assert_eq!(reader.load().as_deref(), Some(&credentials));
        cancel.cancel();
        assert_eq!(task.await??, ApplicationSupervisorExit::Shutdown);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        cleanup(&root)?;
        Ok(())
    }

    #[tokio::test]
    async fn restored_proofs_reject_tampering_and_retire_expired_results() -> TestResult {
        let ca = test_ca().await?;
        let bot = bot_credentials(&ca).await?;
        for (name, mutation) in [
            ("wrong-source", "source"),
            ("wrong-target", "target"),
            ("corrupt", "corrupt"),
        ] {
            let root = temp_dir(name)?;
            let target = target(&root, name);
            let credentials = app_credentials(&ca, name, Duration::from_secs(3_600)).await?;
            let now = credentials.not_after()? - Duration::from_secs(3_590);
            let issue = application_issue(&target, &bot, credentials)
                .map_err(|error| format!("{:?}", error.class()))?;
            issue.publish(&target)?;
            drop(issue);
            let bundle_path = target.output_dir.join(APPLICATION_BUNDLE_FILE);
            if mutation == "corrupt" {
                std::fs::write(&bundle_path, b"not-json")?;
            } else {
                let mut proof: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&bundle_path)?)?;
                proof[if mutation == "source" {
                    "source_binding"
                } else {
                    "target_binding"
                }] = serde_json::Value::String("wrong".into());
                std::fs::write(&bundle_path, serde_json::to_vec(&proof)?)?;
            }
            let slot = ApplicationSlot::new(target);
            assert!(recover_restored(&slot, &bot, now).is_err());
            assert!(slot.load().is_none());
            cleanup(&root)?;
        }

        let root = temp_dir("expired-proof")?;
        let target = target(&root, "expired");
        let credentials = app_credentials(&ca, "expired", Duration::from_secs(1)).await?;
        let issue = application_issue(&target, &bot, credentials.clone())
            .map_err(|error| format!("{:?}", error.class()))?;
        let expired_operation = issue.lease.app_operation_id.clone();
        issue.publish(&target)?;
        drop(issue);
        let slot = ApplicationSlot::new(target);
        assert!(!recover_restored(
            &slot,
            &bot,
            credentials.not_after()? + Duration::from_secs(1)
        )
        .map_err(|error| format!("{:?}", error.class()))?);
        assert!(slot.load().is_none());
        let source = application_source_binding(slot.target(), &bot)
            .map_err(|error| format!("{:?}", error.class()))?;
        let replacement_attempt = prepare_attempt(slot.target(), &source)
            .map_err(|error| format!("{:?}", error.class()))?;
        assert_ne!(replacement_attempt.app_operation_id, expired_operation);
        drop(replacement_attempt);
        cleanup(&root)?;
        Ok(())
    }
    #[test]
    fn second_owner_cannot_replace_pending_attempt() -> TestResult {
        let root = temp_dir("attempt-lock")?;
        let target = target(&root, "web");
        std::fs::create_dir_all(&target.output_dir)?;
        let owner = lock_attempt(&target).map_err(|error| format!("{:?}", error.class()))?;
        let second = lock_attempt(&target);
        assert!(second.is_err());
        drop(owner);
        cleanup(&root)?;
        Ok(())
    }
}
