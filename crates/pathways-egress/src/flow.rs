//! Runtime-local transport ownership. Addresses are never inferred from guest application bytes.

use std::net::SocketAddr;

/// Protocol is part of ownership: equal TCP/UDP endpoints are different flows.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum Transport {
    Tcp,
    Udp,
}

/// The original endpoints observed before any authorized outbound socket exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct FlowKey {
    pub transport: Transport,
    pub guest: SocketAddr,
    pub destination: SocketAddr,
}
