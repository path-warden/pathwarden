//! `pw-pathways-egress` — transparent, policy-controlled egress for a Pathway guest
//! (specs/pathways §3.7; Requirement 10).
//!
//! The security-relevant decision logic ([`classify`], [`DnsResolver`]) and the forwarding data path
//! ([`EgressInterceptor`]) are portable and fully unit-tested. The platform-specific userspace TUN
//! capture lives behind the [`PacketSource`] seam in [`mod@tun`] (Linux-only); tests drive the same
//! logic via [`MockPacketSource`].
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod decision;
pub mod dns;
pub mod forward;
pub mod interceptor;
pub mod tun;

pub use decision::{classify, EgressDecision};
pub use dns::{DnsResolver, Resolution};
pub use forward::{forward_external, forward_internal_app, Dialer, Upstream};
pub use interceptor::{EgressInterceptor, Flow, MockPacketSource, PacketSource};
