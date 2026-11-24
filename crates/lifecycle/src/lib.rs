//! Shared lifecycle failure and retry contracts.
//!
//! Protocol adapters classify failures here; process supervisors decide whether and when to retry.
//! Retry timing accepts caller-provided entropy so production can use independent randomness while
//! tests remain deterministic.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::num::NonZeroU8;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Permanent identity failures that must never trigger an implicit bootstrap rejoin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityFailure {
    GenerationMismatch,
    Revoked,
    Locked,
    Expired,
    InvalidIdentity,
    InvalidToken,
    DeniedJoin,
    AuthorizationDenied,
    OperationIndeterminate,
}

impl IdentityFailure {
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::GenerationMismatch => "generation_mismatch",
            Self::Revoked => "revoked",
            Self::Locked => "locked",
            Self::Expired => "expired",
            Self::InvalidIdentity => "invalid_identity",
            Self::InvalidToken => "invalid_token",
            Self::DeniedJoin => "denied_join",
            Self::AuthorizationDenied => "authorization_denied",
            Self::OperationIndeterminate => "operation_indeterminate",
        }
    }
}

/// Closed failure classification shared by network and protocol adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureClass {
    Transient,
    RateLimited { retry_after: Option<Duration> },
    PermanentConfiguration,
    PermanentIdentity(IdentityFailure),
    ProtocolViolation,
}

impl FailureClass {
    /// Preserve terminal identity/protocol failures at transport adapter boundaries.
    pub fn from_error(error: pw_errs::Error) -> Self {
        use pw_errs::Error;
        match error {
            Error::Unavailable(_) | Error::HistoryUnavailable(_) => Self::Transient,
            Error::Unauthenticated(_) => Self::PermanentIdentity(IdentityFailure::InvalidIdentity),
            Error::AccessDenied(_) | Error::MfaRequired(_) => {
                Self::PermanentIdentity(IdentityFailure::AuthorizationDenied)
            }
            Error::Indeterminate(_) => {
                Self::PermanentIdentity(IdentityFailure::OperationIndeterminate)
            }
            Error::BadParameter(_) => Self::PermanentConfiguration,
            Error::NotFound(_) | Error::AlreadyExists(_) | Error::Internal(_) => {
                Self::ProtocolViolation
            }
        }
    }

    /// Only transient and rate-limited failures are retryable.
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::Transient | Self::RateLimited { .. })
    }
}

/// Delay randomization applied independently by each supervisor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Jitter {
    None,
    Full,
}

/// Invalid exponential retry bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RetryPolicyError {
    #[error("retry initial delay must be greater than zero")]
    ZeroInitialDelay,
    #[error("retry maximum delay must not be less than the initial delay")]
    MaximumBelowInitial,
}

/// Validated exponential retry policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryPolicy {
    initial: Duration,
    maximum: Duration,
    max_retries: Option<NonZeroU8>,
    jitter: Jitter,
}

impl RetryPolicy {
    pub fn new(
        initial: Duration,
        maximum: Duration,
        max_retries: Option<NonZeroU8>,
        jitter: Jitter,
    ) -> Result<Self, RetryPolicyError> {
        if initial.is_zero() {
            return Err(RetryPolicyError::ZeroInitialDelay);
        }
        if maximum < initial {
            return Err(RetryPolicyError::MaximumBelowInitial);
        }
        Ok(Self {
            initial,
            maximum,
            max_retries,
            jitter,
        })
    }

    /// Connector bot renewal: seven retries at 1, 2, 4, 8, 16, 32, and 60 seconds.
    pub const fn connector_bot() -> Self {
        Self {
            initial: Duration::from_secs(1),
            maximum: Duration::from_secs(60),
            max_retries: NonZeroU8::new(7),
            jitter: Jitter::None,
        }
    }

    /// Per-application credential retry: two seconds doubling to five minutes.
    pub const fn application_credentials() -> Self {
        Self {
            initial: Duration::from_secs(2),
            maximum: Duration::from_secs(300),
            max_retries: None,
            jitter: Jitter::None,
        }
    }

    /// Relay reconnect: one second doubling to sixty seconds with full jitter.
    pub const fn relay() -> Self {
        Self {
            initial: Duration::from_secs(1),
            maximum: Duration::from_secs(60),
            max_retries: None,
            jitter: Jitter::Full,
        }
    }

    pub const fn initial(self) -> Duration {
        self.initial
    }

    pub const fn maximum(self) -> Duration {
        self.maximum
    }

    pub const fn max_retries(self) -> Option<NonZeroU8> {
        self.max_retries
    }

    pub const fn jitter(self) -> Jitter {
        self.jitter
    }

    pub const fn schedule(self) -> RetrySchedule {
        RetrySchedule {
            policy: self,
            retries_issued: 0,
        }
    }

    fn ceiling(self, retry_index: u32) -> Duration {
        let mut delay = self.initial;
        let mut remaining = retry_index;
        while remaining > 0 && delay < self.maximum {
            delay = delay.saturating_mul(2).min(self.maximum);
            remaining -= 1;
        }
        delay
    }

    fn apply_jitter(self, ceiling: Duration, entropy: u64) -> Duration {
        match self.jitter {
            Jitter::None => ceiling,
            Jitter::Full if entropy == u64::MAX => ceiling,
            Jitter::Full => ceiling.mul_f64(entropy as f64 / u64::MAX as f64),
        }
    }
}

/// Mutable retry progress owned by one operation or endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetrySchedule {
    policy: RetryPolicy,
    retries_issued: u32,
}

impl RetrySchedule {
    pub const fn retries_issued(self) -> u32 {
        self.retries_issued
    }

    pub fn reset(&mut self) {
        self.retries_issued = 0;
    }

    /// Return the next retry delay, or `None` for terminal failures or an exhausted policy.
    ///
    /// `entropy` spans the full `u64` range. It is ignored when jitter is disabled.
    pub fn next_delay(&mut self, failure: FailureClass, entropy: u64) -> Option<Duration> {
        if !failure.is_retryable() {
            return None;
        }
        if self
            .policy
            .max_retries
            .is_some_and(|limit| self.retries_issued >= u32::from(limit.get()))
        {
            return None;
        }

        let exponential = self.policy.ceiling(self.retries_issued);
        self.retries_issued = self.retries_issued.saturating_add(1);
        let ceiling = match failure {
            FailureClass::RateLimited {
                retry_after: Some(retry_after),
            } => retry_after.min(self.policy.maximum),
            FailureClass::Transient | FailureClass::RateLimited { retry_after: None } => {
                exponential
            }
            FailureClass::PermanentConfiguration
            | FailureClass::PermanentIdentity(_)
            | FailureClass::ProtocolViolation => return None,
        };
        Some(self.policy.apply_jitter(ceiling, entropy))
    }
}

/// Bounded connection states exposed by client health and metrics adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Starting,
    Connecting,
    Authenticating,
    Connected,
    Retrying,
    Stopped,
}

impl ConnectionState {
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Connecting => "connecting",
            Self::Authenticating => "authenticating",
            Self::Connected => "connected",
            Self::Retrying => "retrying",
            Self::Stopped => "stopped",
        }
    }
}

/// Bounded credential states. Credential bytes and identity names are intentionally absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialState {
    Missing,
    Valid,
    Renewing,
    Expiring,
    Expired,
    Rejected,
}

impl CredentialState {
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Valid => "valid",
            Self::Renewing => "renewing",
            Self::Expiring => "expiring",
            Self::Expired => "expired",
            Self::Rejected => "rejected",
        }
    }
}

/// Bounded reason that a live process is or is not ready.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessReason {
    Ready,
    Starting,
    MissingCredential,
    StaleCredential,
    NoAuthenticatedTunnel,
    RequiredListenerUnavailable,
    HeartbeatPending,
    Retrying,
    TerminalFailure,
    ShuttingDown,
}

impl ReadinessReason {
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Starting => "starting",
            Self::MissingCredential => "missing_credential",
            Self::StaleCredential => "stale_credential",
            Self::NoAuthenticatedTunnel => "no_authenticated_tunnel",
            Self::RequiredListenerUnavailable => "required_listener_unavailable",
            Self::HeartbeatPending => "heartbeat_pending",
            Self::Retrying => "retrying",
            Self::TerminalFailure => "terminal_failure",
            Self::ShuttingDown => "shutting_down",
        }
    }
}

/// Secret-free lifecycle view published to health and diagnostic consumers.
///
/// Private fields prevent callers from adding arbitrary identity names, endpoint values, tokens,
/// credentials, private material, or error text. All textual metric dimensions come from closed
/// enums through [`LifecycleStatus::metric_labels`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct LifecycleStatus {
    connection_state: ConnectionState,
    credential_state: CredentialState,
    readiness_reason: ReadinessReason,
    consecutive_failures: u64,
    next_retry_in_millis: Option<u64>,
    last_successful_authentication_unix_seconds: Option<u64>,
    certificate_time_to_expiry_seconds: Option<i64>,
}

impl LifecycleStatus {
    pub const fn new(
        connection_state: ConnectionState,
        credential_state: CredentialState,
        readiness_reason: ReadinessReason,
    ) -> Self {
        Self {
            connection_state,
            credential_state,
            readiness_reason,
            consecutive_failures: 0,
            next_retry_in_millis: None,
            last_successful_authentication_unix_seconds: None,
            certificate_time_to_expiry_seconds: None,
        }
    }

    pub fn with_recovery(
        mut self,
        consecutive_failures: u64,
        next_retry: Option<Duration>,
    ) -> Self {
        self.consecutive_failures = consecutive_failures;
        self.next_retry_in_millis = next_retry.map(duration_millis);
        self
    }

    pub const fn with_last_successful_authentication(mut self, unix_seconds: Option<u64>) -> Self {
        self.last_successful_authentication_unix_seconds = unix_seconds;
        self
    }

    pub const fn with_certificate_time_to_expiry(mut self, seconds: Option<i64>) -> Self {
        self.certificate_time_to_expiry_seconds = seconds;
        self
    }

    pub const fn connection_state(self) -> ConnectionState {
        self.connection_state
    }

    pub const fn credential_state(self) -> CredentialState {
        self.credential_state
    }

    pub const fn readiness_reason(self) -> ReadinessReason {
        self.readiness_reason
    }

    pub const fn is_ready(self) -> bool {
        self.readiness_reason.is_ready()
    }

    pub const fn consecutive_failures(self) -> u64 {
        self.consecutive_failures
    }

    pub const fn next_retry_in_millis(self) -> Option<u64> {
        self.next_retry_in_millis
    }

    pub const fn last_successful_authentication_unix_seconds(self) -> Option<u64> {
        self.last_successful_authentication_unix_seconds
    }

    pub const fn certificate_time_to_expiry_seconds(self) -> Option<i64> {
        self.certificate_time_to_expiry_seconds
    }

    pub const fn metric_labels(self) -> LifecycleMetricLabels {
        LifecycleMetricLabels {
            connection_state: self.connection_state.as_label(),
            credential_state: self.credential_state.as_label(),
            readiness_reason: self.readiness_reason.as_label(),
        }
    }
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The complete set of lifecycle metric labels. Every value has bounded cardinality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleMetricLabels {
    pub connection_state: &'static str,
    pub credential_state: &'static str,
    pub readiness_reason: &'static str,
}

/// Wait for a retry deadline. Returns `false` if cancellation wins.
pub async fn wait_for_retry(shutdown: &CancellationToken, delay: Duration) -> bool {
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => false,
        _ = tokio::time::sleep(delay) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lifecycle_status_has_an_exact_secret_free_projection() -> Result<(), serde_json::Error> {
        let status = LifecycleStatus::new(
            ConnectionState::Retrying,
            CredentialState::Expiring,
            ReadinessReason::NoAuthenticatedTunnel,
        )
        .with_recovery(3, Some(Duration::from_millis(1_250)))
        .with_last_successful_authentication(Some(1_700_000_000))
        .with_certificate_time_to_expiry(Some(-5));

        assert_eq!(
            serde_json::to_value(status)?,
            serde_json::json!({
                "connection_state": "retrying",
                "credential_state": "expiring",
                "readiness_reason": "no_authenticated_tunnel",
                "consecutive_failures": 3,
                "next_retry_in_millis": 1250,
                "last_successful_authentication_unix_seconds": 1_700_000_000,
                "certificate_time_to_expiry_seconds": -5
            })
        );
        Ok(())
    }

    #[test]
    fn lifecycle_status_cannot_project_secret_or_unbounded_text_fields() {
        let status = LifecycleStatus::new(
            ConnectionState::Connected,
            CredentialState::Valid,
            ReadinessReason::Ready,
        );
        let encoded = serde_json::to_string(&status);
        assert!(matches!(
            encoded,
            Ok(value)
                if !value.contains("token")
                    && !value.contains("secret")
                    && !value.contains("credential_pem")
                    && !value.contains("private")
                    && !value.contains("error")
                    && !value.contains("endpoint")
                    && !value.contains("identity")
        ));
    }

    #[test]
    fn metric_labels_are_closed_enum_values() {
        let labels = LifecycleStatus::new(
            ConnectionState::Authenticating,
            CredentialState::Renewing,
            ReadinessReason::HeartbeatPending,
        )
        .metric_labels();
        assert_eq!(labels.connection_state, "authenticating");
        assert_eq!(labels.credential_state, "renewing");
        assert_eq!(labels.readiness_reason, "heartbeat_pending");
    }

    #[test]
    fn connector_bot_schedule_is_exact_and_bounded() {
        let mut schedule = RetryPolicy::connector_bot().schedule();
        let mut actual = Vec::new();
        while let Some(delay) = schedule.next_delay(FailureClass::Transient, 0) {
            actual.push(delay.as_secs());
        }
        assert_eq!(actual, vec![1, 2, 4, 8, 16, 32, 60]);
        assert_eq!(schedule.retries_issued(), 7);
    }

    #[test]
    fn application_schedule_doubles_to_five_minute_cap() {
        let mut schedule = RetryPolicy::application_credentials().schedule();
        let actual: Vec<u64> = (0..10)
            .filter_map(|_| schedule.next_delay(FailureClass::Transient, 0))
            .map(|delay| delay.as_secs())
            .collect();
        assert_eq!(actual, vec![2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
    }

    #[test]
    fn full_jitter_stays_within_the_current_ceiling() {
        let policy = RetryPolicy::relay();
        let mut minimum = policy.schedule();
        let mut maximum = policy.schedule();
        let mut midpoint = policy.schedule();

        assert_eq!(
            minimum.next_delay(FailureClass::Transient, 0),
            Some(Duration::ZERO)
        );
        assert_eq!(
            maximum.next_delay(FailureClass::Transient, u64::MAX),
            Some(Duration::from_secs(1))
        );
        let middle = midpoint
            .next_delay(FailureClass::Transient, u64::MAX / 2)
            .map(|delay| delay.as_millis());
        assert!(middle.is_some_and(|millis| (499..=500).contains(&millis)));
    }

    #[test]
    fn rate_limit_is_bounded_by_policy_maximum() {
        let mut schedule = RetryPolicy::connector_bot().schedule();
        let delay = schedule.next_delay(
            FailureClass::RateLimited {
                retry_after: Some(Duration::from_secs(600)),
            },
            0,
        );
        assert_eq!(delay, Some(Duration::from_secs(60)));
    }

    #[test]
    fn permanent_failures_never_advance_or_retry() {
        let permanent = [
            FailureClass::PermanentConfiguration,
            FailureClass::PermanentIdentity(IdentityFailure::GenerationMismatch),
            FailureClass::PermanentIdentity(IdentityFailure::Revoked),
            FailureClass::PermanentIdentity(IdentityFailure::Locked),
            FailureClass::PermanentIdentity(IdentityFailure::Expired),
            FailureClass::PermanentIdentity(IdentityFailure::InvalidIdentity),
            FailureClass::PermanentIdentity(IdentityFailure::InvalidToken),
            FailureClass::PermanentIdentity(IdentityFailure::DeniedJoin),
            FailureClass::PermanentIdentity(IdentityFailure::AuthorizationDenied),
            FailureClass::PermanentIdentity(IdentityFailure::OperationIndeterminate),
            FailureClass::ProtocolViolation,
        ];
        let mut schedule = RetryPolicy::connector_bot().schedule();
        for failure in permanent {
            assert_eq!(schedule.next_delay(failure, 0), None);
        }
        assert_eq!(schedule.retries_issued(), 0);
    }

    #[test]
    fn reset_restores_the_initial_delay() {
        let mut schedule = RetryPolicy::connector_bot().schedule();
        assert_eq!(
            schedule.next_delay(FailureClass::Transient, 0),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            schedule.next_delay(FailureClass::Transient, 0),
            Some(Duration::from_secs(2))
        );
        schedule.reset();
        assert_eq!(
            schedule.next_delay(FailureClass::Transient, 0),
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn custom_policy_rejects_invalid_bounds() {
        assert_eq!(
            RetryPolicy::new(Duration::ZERO, Duration::from_secs(1), None, Jitter::None),
            Err(RetryPolicyError::ZeroInitialDelay)
        );
        assert_eq!(
            RetryPolicy::new(
                Duration::from_secs(2),
                Duration::from_secs(1),
                None,
                Jitter::None,
            ),
            Err(RetryPolicyError::MaximumBelowInitial)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_wins_when_retry_deadline_is_already_ready() {
        use std::future::{poll_fn, Future};
        use std::task::Poll;
        let shutdown = CancellationToken::new();
        let mut waiting = Box::pin(wait_for_retry(&shutdown, Duration::from_secs(1)));
        assert!(poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx).is_pending())).await);
        tokio::time::advance(Duration::from_secs(1)).await;
        shutdown.cancel();
        assert!(!waiting.await);
    }

    #[tokio::test(start_paused = true)]
    async fn retry_wait_completes_at_deadline() {
        let shutdown = CancellationToken::new();
        let handle =
            tokio::spawn(async move { wait_for_retry(&shutdown, Duration::from_secs(7)).await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(!handle.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(handle.await, Ok(true)));
    }
}
