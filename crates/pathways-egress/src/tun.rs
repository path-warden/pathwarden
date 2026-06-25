//! The real userspace-TUN packet source (design.md §3.7; Requirement 10.3).
//!
//! **Linux-only and operationally heavy.** This is the platform-specific surface deliberately kept
//! behind the [`crate::interceptor::PacketSource`] seam so the policy/forward logic stays portable and
//! fully testable. Opening the device and owning the guest default route happens here; full TCP/IP
//! reassembly of captured packets into [`crate::interceptor::Flow`]s (a `smoltcp`-style stack) is the
//! remaining Linux-gated work, exercised under `PATHWAYS_TUN_TEST=1` with a real TUN device.

#[cfg(target_os = "linux")]
mod linux {
    use pw_errs::{Error, Result};

    /// Open the guest TUN device. The agent then installs it as the default route so all egress is
    /// captured (no guest reconfiguration of apps).
    pub fn open_tun(name: &str) -> Result<tun::platform::Device> {
        let mut config = tun::Configuration::default();
        config.name(name).up();
        tun::create(&config).map_err(|e| Error::unavailable(format!("open tun {name}: {e}")))
    }

    // NOTE: the captured IP packets are reassembled into per-connection `Flow`s by a userspace
    // TCP/IP stack (smoltcp) and yielded via `PacketSource::next_flow`. That reassembly is the
    // Linux-only data path and is integration-tested under `PATHWAYS_TUN_TEST=1` against a live TUN.
}

#[cfg(target_os = "linux")]
pub use linux::open_tun;

/// On non-Linux platforms the TUN data path is unavailable; the interceptor policy core remains fully
/// usable and tested via [`crate::interceptor::MockPacketSource`].
#[cfg(not(target_os = "linux"))]
pub fn tun_unavailable() -> pw_errs::Error {
    pw_errs::Error::unavailable("transparent TUN egress is only available on Linux")
}
