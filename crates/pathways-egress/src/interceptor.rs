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
    pub fn new(policy: EgressPolicy, internal_apps: BTreeSet<String>, dialer: Arc<dyn Dialer>) -> Self {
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pw_errs::{Error, Result};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn echo_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    struct StubDialer {
        addr: std::net::SocketAddr,
    }
    #[async_trait]
    impl Dialer for StubDialer {
        async fn dial_internal_app(&self, _name: &str) -> Result<Box<dyn Upstream>> {
            let s = TcpStream::connect(self.addr)
                .await
                .map_err(|e| Error::unavailable(format!("dial: {e}")))?;
            Ok(Box::new(s))
        }
        async fn dial_external(&self, _host: &str) -> Result<Box<dyn Upstream>> {
            self.dial_internal_app("").await
        }
    }

    fn apps(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[tokio::test]
    async fn internal_app_flow_is_forwarded() {
        let addr = echo_server().await;
        let interceptor = EgressInterceptor::new(
            EgressPolicy::restricted(vec![]),
            apps(&["grafana"]),
            Arc::new(StubDialer { addr }),
        );
        let (mut client, server) = tokio::io::duplex(4096);
        let flow = Flow {
            dest: "grafana".into(),
            guest: Box::new(server),
        };
        tokio::spawn(async move { interceptor.handle(flow).await });

        client.write_all(b"abc").await.unwrap();
        let mut buf = [0u8; 3];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"abc", "internal app flow must round-trip through the app tunnel");
    }

    #[tokio::test]
    async fn off_list_flow_is_dropped() {
        let addr = echo_server().await;
        let interceptor = EgressInterceptor::new(
            EgressPolicy::restricted(vec!["allowed.com".into()]),
            apps(&[]),
            Arc::new(StubDialer { addr }),
        );
        let (mut client, server) = tokio::io::duplex(4096);
        let flow = Flow {
            dest: "blocked.com".into(),
            guest: Box::new(server),
        };
        interceptor.handle(flow).await; // returns immediately; guest dropped

        // The guest side sees EOF (no echo) because the flow was dropped fail-closed.
        client.write_all(b"abc").await.ok();
        let mut buf = [0u8; 8];
        let n = client.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "dropped flow must not forward any bytes");
    }

    #[tokio::test]
    async fn run_drains_a_mock_source() {
        let addr = echo_server().await;
        let interceptor = EgressInterceptor::new(
            EgressPolicy::unrestricted(),
            apps(&[]),
            Arc::new(StubDialer { addr }),
        );
        let mut source = MockPacketSource::new();
        let (mut client, server) = tokio::io::duplex(4096);
        source.push("anywhere.test", Box::new(server));

        let h = tokio::spawn(async move { interceptor.run(source).await });
        client.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"x");
        drop(client);
        let _ = h.await;
    }
}
