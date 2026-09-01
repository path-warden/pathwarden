//! The host networking seam for Firecracker: a tap device per VM (design.md §3.7; Requirement 8).
//!
//! Linux-only at runtime (the `ip` commands fail elsewhere); compiles everywhere. Setup and teardown
//! are idempotent so a partially-created device is cleaned up on failure and `destroy` never leaks.

use pw_errs::{Error, Result};
use tokio::process::Command;

/// Create (idempotently) a tap device named `tap`, bring it up, and assign `host_cidr` to the host
/// side so the guest can reach the proxy and route egress.
pub async fn create_tap(tap: &str, host_cidr: &str) -> Result<()> {
    // Remove any stale device first so creation is idempotent.
    delete_tap(tap).await?;
    run("ip", &["tuntap", "add", tap, "mode", "tap"]).await?;
    run("ip", &["addr", "add", host_cidr, "dev", tap]).await?;
    run("ip", &["link", "set", tap, "up"]).await?;
    Ok(())
}

/// Release a tap device. Idempotent: a missing device is success.
pub async fn delete_tap(tap: &str) -> Result<()> {
    let output = Command::new("ip")
        .args(["link", "del", tap])
        .output()
        .await
        .map_err(|e| Error::unavailable(format!("ip link del {tap}: {e}")))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("Cannot find device") || stderr.contains("does not exist") {
        return Ok(());
    }
    Err(Error::unavailable(format!(
        "ip link del {tap} exited with {}: {}",
        output.status,
        stderr.trim()
    )))
}

async fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(cmd)
        .args(args)
        .status()
        .await
        .map_err(|e| Error::unavailable(format!("{cmd} {}: {e}", args.join(" "))))?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::unavailable(format!(
            "{cmd} {} exited with {status}",
            args.join(" ")
        )))
    }
}
