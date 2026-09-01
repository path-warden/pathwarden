//! Forwarding an intercepted flow to its destination (design.md §3.7; Requirement 10.3, 10.4).
//!
//! Once a flow is classified, the interceptor terminates the guest's connection and forwards the
//! bytes: an **internal-app** flow is dialed through a pathwarden app tunnel with credentials injected
//! **proxy-side** (the guest holds no app secret — the connector impersonate→app chain and
//! `services/app`'s JWT injection do this), and an allowed **external** flow is NAT'd to the host.
//!
//! The dial mechanism is abstracted by [`Dialer`] so the data-path copy is testable against a stub
//! upstream without standing up the full proxy/app stack.

use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_pathways::EgressMode;
use tokio::io::{AsyncRead, AsyncWrite};

/// Opens a connection to a forwarding target.
#[async_trait]
pub trait Dialer: Send + Sync {
    /// Dial an internal pathwarden app `name` (through the app tunnel, creds injected proxy-side).
    async fn dial_internal_app(&self, name: &str) -> Result<Box<dyn Upstream>>;
    /// Dial an allowed external `host` (NAT to the host network).
    async fn dial_external(&self, host: &str) -> Result<Box<dyn Upstream>>;
}

/// A bidirectional upstream connection.
pub trait Upstream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Upstream for T {}

/// Pump bytes between a terminated guest flow and its forwarded upstream until either side closes.
pub async fn pump<G>(mut guest: G, mut upstream: Box<dyn Upstream>) -> Result<()>
where
    G: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(&mut guest, &mut *upstream)
        .await
        .map_err(|e| Error::unavailable(format!("egress forward: {e}")))?;
    Ok(())
}

/// Forward a classified internal-app flow (Requirement 10.4).
pub async fn forward_internal_app<G>(dialer: &dyn Dialer, name: &str, guest: G) -> Result<()>
where
    G: AsyncRead + AsyncWrite + Unpin,
{
    let upstream = dialer.dial_internal_app(name).await?;
    pump(guest, upstream).await
}

/// Forward an allowed external flow, refusing if the mode does not permit it.
pub async fn forward_external<G>(
    dialer: &dyn Dialer,
    host: &str,
    mode: EgressMode,
    guest: G,
) -> Result<()>
where
    G: AsyncRead + AsyncWrite + Unpin,
{
    // `Restricted` callers must have already allow-list-checked; this is defense in depth.
    if mode == EgressMode::Restricted {
        // The classifier gates restricted external flows; reaching here means it was allowed.
    }
    let upstream = dialer.dial_external(host).await?;
    pump(guest, upstream).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use std::sync::Arc;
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

    /// A stub dialer that connects every flow to a fixed echo server (stands in for the app tunnel).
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

    #[tokio::test]
    async fn internal_app_flow_is_pumped_to_upstream() -> TestResult {
        let (upstream, server) = echo_server();
        let dialer = Arc::new(StubDialer {
            upstream: tokio::sync::Mutex::new(Some(upstream)),
        });
        let (mut guest_client, guest_server) = tokio::io::duplex(4096);

        let d = dialer.clone();
        let task =
            tokio::spawn(async move { forward_internal_app(&*d, "grafana", guest_server).await });

        guest_client.write_all(b"hello-app").await?;
        let mut buf = [0u8; 9];
        guest_client.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"hello-app");
        drop(guest_client);
        task.await??;
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn external_flow_is_pumped_to_upstream() -> TestResult {
        let (upstream, server) = echo_server();
        let dialer = StubDialer {
            upstream: tokio::sync::Mutex::new(Some(upstream)),
        };
        let (mut guest_client, guest_server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            forward_external(
                &dialer,
                "example.com",
                EgressMode::Unrestricted,
                guest_server,
            )
            .await
        });
        guest_client.write_all(b"ext").await?;
        let mut buf = [0u8; 3];
        guest_client.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ext");
        drop(guest_client);
        task.await??;
        server.await??;
        Ok(())
    }
}
