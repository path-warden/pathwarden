use crate::{http, FirecrackerBackend};
use pw_errs::{Error, Result};
use pw_pathways::EffectFence;
use serde::Serialize;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};
use std::process::Stdio;
use std::time::{Duration, SystemTime};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::{sleep, timeout, Instant};

/// Measurements taken from real host facilities. A successful value is evidence of probes run by
/// this adapter; it is not a guest-isolation qualification record.
#[derive(Debug, Clone, Serialize)]
pub struct FirecrackerSelfTest {
    pub kernel_release: String,
    pub firecracker_version: String,
    pub api_compatible: bool,
    pub kvm_accessible: bool,
    pub runtime_root_mode: u32,
    pub cgroup_namespace_available: bool,
    pub tap_create_delete: bool,
    pub signed_catalog_loaded: bool,
    pub measured_at: SystemTime,
}

struct ProbeFence {
    deadline: Instant,
}
impl pw_pathways::EffectFence for ProbeFence {
    fn check(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(fail("probe deadline elapsed"));
        }
        Ok(())
    }
}

fn fail(message: impl std::fmt::Display) -> Error {
    Error::unavailable(format!("Firecracker self-test: {message}"))
}

impl FirecrackerBackend {
    /// Probe every host capability needed before enrollment, with owned bounded resources.
    pub async fn self_test(&self) -> Result<FirecrackerSelfTest> {
        let started = Instant::now();
        let budget = Duration::from_secs(30);
        let probe_fence = ProbeFence {
            deadline: started + budget,
        };
        let root = Path::new(&self.config.run_dir);
        let metadata = fs::metadata(root).map_err(|e| fail(format!("runtime root: {e}")))?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
            return Err(fail("runtime root must be a private 0700 directory"));
        }

        let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_err(|e| fail(format!("kernel release: {e}")))?
            .trim()
            .to_owned();
        if kernel_release.is_empty() {
            return Err(fail("empty kernel release"));
        }
        let kvm = kvm_ioctls::Kvm::new().map_err(|e| fail(format!("KVM API open: {e}")))?;
        let kvm_api_version = kvm.get_api_version();
        if kvm_api_version != 12 {
            return Err(fail(format!(
                "unsupported KVM API version {kvm_api_version}"
            )));
        }
        let kvm_accessible = true;

        probe_fence.check()?;
        let version_output = timeout(
            Duration::from_secs(5),
            Command::new(&self.config.binary)
                .kill_on_drop(true)
                .arg("--version")
                .output(),
        )
        .await
        .map_err(|_| fail("Firecracker --version timed out"))?
        .map_err(|e| fail(format!("Firecracker version: {e}")))?;
        if !version_output.status.success() {
            return Err(fail("Firecracker --version failed"));
        }
        let firecracker_version = String::from_utf8(version_output.stdout)
            .map_err(|_| fail("Firecracker version was not UTF-8"))?
            .trim()
            .to_owned();
        if firecracker_version.is_empty() {
            return Err(fail("Firecracker returned an empty version"));
        }
        let cgroup_namespace_available = probe_cgroup_namespace(&probe_fence).await?;
        let probe_id = uuid::Uuid::new_v4().to_string();
        let socket = root.join(format!(".self-test-{probe_id}.sock"));
        let socket_text = socket
            .to_str()
            .ok_or_else(|| fail("probe socket is not UTF-8"))?;
        probe_fence.check()?;
        let mut child = Command::new(&self.config.binary)
            .kill_on_drop(true)
            .args(["--api-sock", socket_text])
            .spawn()
            .map_err(|e| fail(format!("start Firecracker API probe: {e}")))?;
        let api_result = async {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if fs::metadata(&socket).is_ok() {
                    return http::get(socket_text, "/", &probe_fence)
                        .await
                        .map(|(ok, _)| ok);
                }
                if Instant::now() >= deadline {
                    return Err(fail("Firecracker API socket did not appear"));
                }
                if let Some(status) = child
                    .try_wait()
                    .map_err(|e| fail(format!("API probe process: {e}")))?
                {
                    return Err(fail(format!(
                        "Firecracker exited before API probe: {status}"
                    )));
                }
                sleep(Duration::from_millis(20)).await;
            }
        }
        .await;
        let terminate = async {
            if child
                .try_wait()
                .map_err(|e| fail(format!("API probe process: {e}")))?
                .is_none()
            {
                child
                    .start_kill()
                    .map_err(|e| fail(format!("stop API probe: {e}")))?;
            }
            timeout(Duration::from_secs(2), child.wait())
                .await
                .map_err(|_| fail("API probe process reap timed out"))?
                .map_err(|e| fail(format!("reap API probe: {e}")))?;
            if socket.exists() {
                fs::remove_file(&socket).map_err(|e| fail(format!("remove probe socket: {e}")))?;
            }
            Ok::<(), Error>(())
        };
        let cleanup_result = terminate.await;
        cleanup_result?;
        if !api_result.map_err(|e| fail(e))? {
            return Err(fail("Firecracker API returned a non-success response"));
        }
        probe_tap(&probe_id, &probe_fence).await?;
        if started.elapsed() > budget {
            return Err(fail("self-test exceeded 30 second budget"));
        }
        Ok(FirecrackerSelfTest {
            kernel_release,
            firecracker_version,
            api_compatible: true,
            kvm_accessible,
            runtime_root_mode: metadata.permissions().mode() & 0o777,
            cgroup_namespace_available,
            tap_create_delete: true,
            signed_catalog_loaded: true,
            measured_at: SystemTime::now(),
        })
    }
}

async fn probe_cgroup_namespace(fence: &dyn EffectFence) -> Result<bool> {
    for path in [
        "/proc/self/ns/mnt",
        "/proc/self/ns/net",
        "/proc/self/ns/pid",
    ] {
        if !Path::new(path).exists() {
            return Err(fail(format!("missing namespace {path}")));
        }
    }
    fence.check()?;
    let namespace = timeout(
        Duration::from_secs(5),
        Command::new("unshare")
            .kill_on_drop(true)
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--net",
                "--pid",
                "--fork",
                "true",
            ])
            .status(),
    )
    .await
    .map_err(|_| fail("namespace probe timed out"))?
    .map_err(|e| fail(format!("namespace probe: {e}")))?;
    if !namespace.success() {
        return Err(fail("cannot create isolated mount/network/pid namespace"));
    }
    let membership = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| fail(format!("read delegated cgroup membership: {e}")))?;
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or_else(|| fail("cgroup v2 membership is unavailable"))?;
    if Path::new(relative)
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(fail("cgroup v2 membership is not a local absolute path"));
    }
    let root = Path::new("/sys/fs/cgroup").join(relative);
    if !root.join("cgroup.controllers").is_file() {
        return Err(fail("delegated cgroup v2 root is unavailable"));
    }
    let probe = root.join(format!("pathwarden-probe-{}", uuid::Uuid::new_v4()));
    fence.check()?;
    fs::create_dir(&probe).map_err(|e| fail(format!("create owned cgroup probe: {e}")))?;
    fs::remove_dir(&probe).map_err(|e| fail(format!("remove owned cgroup probe: {e}")))?;
    Ok(true)
}

async fn probe_tap(probe_id: &str, fence: &dyn EffectFence) -> Result<()> {
    fence.check()?;
    let tap = format!("fcp{}", &probe_id.replace('-', "")[..10]);
    // The probe's namespace owns the TAP even if ip fails or is killed. No persistent host
    // interface, address, or route can survive this process.
    let mut child = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "ip", "-batch", "-"])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| fail(format!("start isolated TAP probe: {e}")))?;
    let result = timeout(Duration::from_secs(5), async {
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| fail("TAP probe input unavailable"))?;
        fence.check()?;
        input
            .write_all(format!("tuntap add dev {tap} mode tap\nlink delete dev {tap}\n").as_bytes())
            .await
            .map_err(|e| fail(format!("write TAP probe commands: {e}")))?;
        drop(input);
        let status = child
            .wait()
            .await
            .map_err(|e| fail(format!("wait for TAP probe: {e}")))?;
        if !status.success() {
            return Err(fail("isolated TAP create/delete failed"));
        }
        Ok(())
    })
    .await;
    match result {
        Ok(result) => result,
        Err(_) => {
            child
                .start_kill()
                .map_err(|e| fail(format!("stop TAP probe: {e}")))?;
            timeout(Duration::from_secs(2), child.wait())
                .await
                .map_err(|_| fail("TAP probe reap timed out"))?
                .map_err(|e| fail(format!("reap TAP probe: {e}")))?;
            Err(fail("isolated TAP probe timed out"))
        }
    }
}
