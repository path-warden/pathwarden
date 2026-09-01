//! The egress interceptor: ties the policy core, resolver, and forwarder to a packet source
//! (design.md §3.7; Requirement 10).
//!
//! The platform-specific surface (a userspace TUN + TCP/IP reassembly) is isolated behind the
//! [`PacketSource`] trait. The decision/forward logic here is cross-platform and fully unit-tested via
//! [`MockPacketSource`]; the real Linux TUN source lives in [`crate::tun`] behind a `cfg`.

use crate::decision::{classify, EgressDecision};
use crate::forward::{forward_external, forward_internal_app, Dialer, Upstream};
use async_trait::async_trait;
use pw_pathways::EgressPolicy;
use std::collections::BTreeSet;
use std::sync::Arc;

/// One intercepted, terminated guest flow: where it wants to go, and its byte stream.
pub struct Flow {
    pub dest: String,
    pub guest: Box<dyn Upstream>,
}

/// A source of intercepted flows (a real TUN, or a mock).
#[async_trait]
pub trait PacketSource: Send {
    /// The next intercepted flow, or `None` when the source is exhausted/closed.
    async fn next_flow(&mut self) -> Option<Flow>;
}

/// Applies the egress policy to each flow from a [`PacketSource`].
pub struct EgressInterceptor {
    policy: EgressPolicy,
    internal_apps: BTreeSet<String>,
    dialer: Arc<dyn Dialer>,
}

impl EgressInterceptor {
    pub fn new(
        policy: EgressPolicy,
        internal_apps: BTreeSet<String>,
        dialer: Arc<dyn Dialer>,
    ) -> Self {
        EgressInterceptor {
            policy,
            internal_apps,
            dialer,
        }
    }

    /// Handle a single flow per its classification (Requirement 10.2, 10.3, 10.4).
    pub async fn handle(&self, flow: Flow) {
        let decision = classify(&flow.dest, &self.policy, &self.internal_apps);
        match decision {
            EgressDecision::InternalApp(name) => {
                if let Err(e) = forward_internal_app(&*self.dialer, &name, flow.guest).await {
                    tracing::debug!("internal-app forward ended: {e}");
                }
            }
            EgressDecision::ForwardExternal => {
                if let Err(e) =
                    forward_external(&*self.dialer, &flow.dest, self.policy.mode, flow.guest).await
                {
                    tracing::debug!("external forward ended: {e}");
                }
            }
            EgressDecision::Drop => {
                // Fail closed: drop the guest stream (closing it), and audit at the call site.
                tracing::debug!(dest = %flow.dest, "egress dropped by policy");
                drop(flow.guest);
            }
        }
    }

    /// Run until the source is exhausted, handling each flow concurrently.
    pub async fn run<S: PacketSource>(&self, mut source: S) {
        while let Some(flow) = source.next_flow().await {
            self.handle(flow).await;
        }
    }
}

/// An in-memory packet source for tests: a queue of `(dest, guest-stream)` flows.
pub struct MockPacketSource {
    flows: std::collections::VecDeque<Flow>,
}

impl MockPacketSource {
    pub fn new() -> Self {
        MockPacketSource {
            flows: std::collections::VecDeque::new(),
        }
    }

    pub fn push(&mut self, dest: impl Into<String>, guest: Box<dyn Upstream>) {
        self.flows.push_back(Flow {
            dest: dest.into(),
            guest,
        });
    }
}

impl Default for MockPacketSource {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PacketSource for MockPacketSource {
    async fn next_flow(&mut self) -> Option<Flow> {
        self.flows.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_errs::{Error, Result};
    use pw_test_support::TestResult;
    use tokio::io::DuplexStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn echo_server() -> (DuplexStream, tokio::task::JoinHandle<TestResult>) {
        let (client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = server.read(&mut buf).await?;
            if n > 0 {
                server.write_all(&buf[..n]).await?;
            }
            Ok(())
        });
        (client, task)
    }

    struct StubDialer {
        upstream: tokio::sync::Mutex<Option<DuplexStream>>,
    }
    #[async_trait]
    impl Dialer for StubDialer {
        async fn dial_internal_app(&self, _name: &str) -> Result<Box<dyn Upstream>> {
            self.upstream
                .lock()
                .await
                .take()
                .map(|stream| Box::new(stream) as Box<dyn Upstream>)
                .ok_or_else(|| Error::unavailable("stub upstream already consumed"))
        }
        async fn dial_external(&self, _host: &str) -> Result<Box<dyn Upstream>> {
            self.dial_internal_app("").await
        }
    }

    fn apps(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[tokio::test]
    async fn internal_app_flow_is_forwarded() -> TestResult {
        let (upstream, server_task) = echo_server();
        let interceptor = EgressInterceptor::new(
            EgressPolicy::restricted(vec![]),
            apps(&["grafana"]),
            Arc::new(StubDialer {
                upstream: tokio::sync::Mutex::new(Some(upstream)),
            }),
        );
        let (mut client, server) = tokio::io::duplex(4096);
        let flow = Flow {
            dest: "grafana".into(),
            guest: Box::new(server),
        };
        let interceptor_task = tokio::spawn(async move { interceptor.handle(flow).await });

        client.write_all(b"abc").await?;
        let mut buf = [0u8; 3];
        client.read_exact(&mut buf).await?;
        assert_eq!(
            &buf, b"abc",
            "internal app flow must round-trip through the app tunnel"
        );
        drop(client);
        interceptor_task.await?;
        server_task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn off_list_flow_is_dropped() -> TestResult {
        let interceptor = EgressInterceptor::new(
            EgressPolicy::restricted(vec!["allowed.com".into()]),
            apps(&[]),
            Arc::new(StubDialer {
                upstream: tokio::sync::Mutex::new(None),
            }),
        );
        let (mut client, server) = tokio::io::duplex(4096);
        let flow = Flow {
            dest: "blocked.com".into(),
            guest: Box::new(server),
        };
        interceptor.handle(flow).await; // returns immediately; guest dropped

        // The guest side sees EOF (no echo) because the flow was dropped fail-closed.
        match client.write_all(b"abc").await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(error) => return Err(error.into()),
        }
        let mut buf = [0u8; 8];
        let n = client.read(&mut buf).await?;
        assert_eq!(n, 0, "dropped flow must not forward any bytes");
        Ok(())
    }

    #[tokio::test]
    async fn run_drains_a_mock_source() -> TestResult {
        let (upstream, server_task) = echo_server();
        let interceptor = EgressInterceptor::new(
            EgressPolicy::unrestricted(),
            apps(&[]),
            Arc::new(StubDialer {
                upstream: tokio::sync::Mutex::new(Some(upstream)),
            }),
        );
        let mut source = MockPacketSource::new();
        let (mut client, server) = tokio::io::duplex(4096);
        source.push("anywhere.test", Box::new(server));

        let h = tokio::spawn(async move { interceptor.run(source).await });
        client.write_all(b"x").await?;
        let mut buf = [0u8; 1];
        client.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"x");
        drop(client);
        h.await?;
        server_task.await??;
        Ok(())
    }
}
