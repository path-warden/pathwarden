//! Composed-readiness probe (design.md §3.2 decision).
//!
//! A backend's `wait_ready` covers process/boot liveness; the orchestrator additionally waits for the
//! in-VM access agent to register its reverse tunnel before reporting `Ready`, so a client never
//! receives a Pathway it cannot reach. That second wait is abstracted here so it can be satisfied by
//! the real [`pw_tunnel::RelayPool`] in production and by an immediate stub in tests.

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_tunnel::RelayPool;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Awaits the condition that a Pathway's tunnel is registered and reachable.
#[async_trait]
pub trait ReadinessProbe: Send + Sync {
    /// Whether this probe verifies the guest's actual reverse tunnel rather than boot-only readiness.
    fn is_tunnel(&self) -> bool {
        false
    }

    /// Fresh, exact runtime ownership; probes without a monitored pool cannot attest it.
    fn registered(&self, _tunnel_key: &str, _scope: &str) -> bool {
        false
    }

    /// Resolve once a tunnel is registered under `tunnel_key`, or error by `deadline`.
    async fn await_ready(&self, tunnel_key: &str, deadline: Instant) -> Result<()>;
}

/// Production probe: polls the proxy's [`RelayPool`] until the Pathway tunnel appears.
pub struct PoolReadiness {
    pool: Arc<RelayPool>,
    poll_interval: Duration,
}

impl PoolReadiness {
    pub fn new(pool: Arc<RelayPool>) -> Self {
        PoolReadiness {
            pool,
            poll_interval: Duration::from_millis(100),
        }
    }
}

#[async_trait]
impl ReadinessProbe for PoolReadiness {
    fn is_tunnel(&self) -> bool {
        true
    }

    fn registered(&self, tunnel_key: &str, scope: &str) -> bool {
        self.pool.contains_registration(tunnel_key, scope)
    }

    async fn await_ready(&self, tunnel_key: &str, deadline: Instant) -> Result<()> {
        loop {
            if self.pool.contains(tunnel_key) {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::unavailable(format!(
                    "pathway tunnel '{tunnel_key}' did not register before deadline"
                )));
            }
            let wait = self.poll_interval.min(deadline - now);
            tokio::time::sleep(wait).await;
        }
    }
}

/// Test/stub probe that resolves immediately (no real in-VM agent).
pub struct ImmediateReadiness;

#[async_trait]
impl ReadinessProbe for ImmediateReadiness {
    async fn await_ready(&self, _tunnel_key: &str, _deadline: Instant) -> Result<()> {
        Ok(())
    }
}

/// Test/stub probe that never becomes ready (forces the readiness timeout path).
pub struct NeverReady;

#[async_trait]
impl ReadinessProbe for NeverReady {
    async fn await_ready(&self, _tunnel_key: &str, deadline: Instant) -> Result<()> {
        let now = Instant::now();
        if now < deadline {
            tokio::time::sleep(deadline - now).await;
        }
        Err(Error::unavailable("tunnel never registered"))
    }
}
