//! Policy-first, runtime-owned TCP and UDP egress over an isolated Ethernet link.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod decision;
pub mod dns;
pub mod flow;
pub mod forward;
pub mod interceptor;
pub mod packet;
pub mod runtime;
#[cfg(target_os = "linux")]
mod device;
#[cfg(target_os = "linux")]
pub mod network;
#[cfg(target_os = "linux")]
pub mod tun;
#[cfg(target_os = "linux")]
pub mod engine;
#[cfg(target_os = "linux")]
mod stack;

pub use decision::{CanonicalHost, DestinationPolicy, EgressDecision};
pub use dns::{DnsResolver, NameResolver, SystemResolver};
pub use flow::{FlowKey, Transport};
pub use forward::{Datagram, DialTarget, Dialer, Upstream};
pub use interceptor::{AuthorityGrant, Destination, EgressAuthority, EgressInterceptor, Flow, PacketSource};
pub use runtime::RuntimeAuthority;
