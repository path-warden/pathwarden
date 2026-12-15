//! Authorized transport adapters. UDP is never represented as an undelimited byte stream.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use async_trait::async_trait;
use pw_errs::{Error, Result};
use tokio::io::{AsyncRead, AsyncWrite};

pub const UDP_IDLE: Duration = Duration::from_secs(30);
pub const CONNECT_DEADLINE: Duration = Duration::from_secs(10);
pub const TCP_BUFFER: usize = 64 * 1024;
pub const MAX_FLOWS: usize = 1024;
pub const RUNTIME_BUDGET: usize = 256 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DialTarget {
    /// The numeric original destination is the connect target, never a second DNS lookup.
    External { address: SocketAddr, name: Option<Arc<str>> },
    /// Only a trusted app/proxy adapter may interpret this name or inject assertions.
    InternalApp { name: Arc<str>, original: SocketAddr },
}

pub trait Upstream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Upstream for T {}

#[async_trait]
pub trait Datagram: Send + Sync {
    /// Receive exactly one datagram. Zero is a valid empty datagram, not EOF.
    /// Callers supply MTU+1 storage and reject oversize data; never forward truncation.
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize>;
    async fn send(&self, payload: &[u8]) -> io::Result<()>;
}

#[async_trait]
pub trait Dialer: Send + Sync {
    async fn dial_tcp(&self, target: &DialTarget) -> Result<Box<dyn Upstream>>;
    async fn dial_udp(&self, target: &DialTarget) -> Result<Box<dyn Datagram>>;
}

/// Host OS sockets are independent of the private bridge. Internal app traffic has no
/// direct-socket fallback; production composes this adapter beneath its guarded app proxy.
#[cfg(target_os = "linux")]
pub struct SocketDialer;

#[cfg(target_os = "linux")]
#[async_trait]
impl Dialer for SocketDialer {
    async fn dial_tcp(&self, target: &DialTarget) -> Result<Box<dyn Upstream>> {
        let DialTarget::External { address, .. } = target else {
            return Err(Error::access_denied("internal application requires its proxy adapter"));
        };
        let socket = if address.is_ipv4() { tokio::net::TcpSocket::new_v4() }
            else { tokio::net::TcpSocket::new_v6() }.map_err(Error::unavailable)?;
        // Explicit SO_*BUF disables unbounded-by-profile TCP autotuning. Linux doubles
        // these requests; flow accounting reserves kernel and userspace capacity together.
        socket.set_recv_buffer_size(16 * 1024).map_err(Error::unavailable)?;
        socket.set_send_buffer_size(16 * 1024).map_err(Error::unavailable)?;
        let stream = tokio::time::timeout(CONNECT_DEADLINE, socket.connect(*address)).await
            .map_err(|_| Error::unavailable("egress TCP connection timed out"))?.map_err(Error::unavailable)?;
        stream.set_nodelay(true).map_err(Error::unavailable)?;
        Ok(Box::new(stream))
    }

    async fn dial_udp(&self, target: &DialTarget) -> Result<Box<dyn Datagram>> {
        let DialTarget::External { address, .. } = target else {
            return Err(Error::access_denied("internal application requires a datagram proxy adapter"));
        };
        let local = SocketAddr::new(if address.is_ipv4() {
            std::net::Ipv4Addr::UNSPECIFIED.into()
        } else {
            std::net::Ipv6Addr::UNSPECIFIED.into()
        }, 0);
        let socket = tokio::net::UdpSocket::bind(local).await.map_err(Error::unavailable)?;
        rustix::net::sockopt::set_socket_recv_buffer_size(&socket, 16 * 1024).map_err(Error::unavailable)?;
        rustix::net::sockopt::set_socket_send_buffer_size(&socket, 16 * 1024).map_err(Error::unavailable)?;
        socket.connect(*address).await.map_err(Error::unavailable)?;
        Ok(Box::new(socket))
    }
}

#[async_trait]
impl Datagram for tokio::net::UdpSocket {
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> { self.recv(buffer).await }
    async fn send(&self, payload: &[u8]) -> io::Result<()> {
        if self.send(payload).await? != payload.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "partial UDP datagram"));
        }
        Ok(())
    }
}

pub(crate) async fn pump_datagrams(guest: &dyn Datagram, upstream: &dyn Datagram, destination: SocketAddr) -> Result<()> {
    let mut from_guest = [0u8; 1501];
    let mut from_upstream = [0u8; 1501];
    let payload_cap = if destination.is_ipv4() { 1472 } else { 1452 };
    let mut idle = tokio::time::Instant::now() + UDP_IDLE;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(idle) => return Ok(()),
            received = guest.recv(&mut from_guest) => {
                let count = received.map_err(Error::unavailable)?;
                if count > payload_cap { return Err(Error::access_denied("oversized guest UDP datagram")); }
                tokio::time::timeout_at(idle, upstream.send(&from_guest[..count])).await
                    .map_err(|_| Error::unavailable("UDP send exceeded association deadline"))?
                    .map_err(Error::unavailable)?;
                idle = tokio::time::Instant::now() + UDP_IDLE;
            }
            received = upstream.recv(&mut from_upstream) => {
                let count = received.map_err(Error::unavailable)?;
                if count > payload_cap { return Err(Error::access_denied("oversized upstream UDP datagram")); }
                tokio::time::timeout_at(idle, guest.send(&from_upstream[..count])).await
                    .map_err(|_| Error::unavailable("UDP reply exceeded association deadline"))?
                    .map_err(Error::unavailable)?;
                idle = tokio::time::Instant::now() + UDP_IDLE;
            }
        }
    }
}
