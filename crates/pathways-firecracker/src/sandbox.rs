//! A fail-closed exec gate precedes every namespace fork and Firecracker effect.
//! The caller persists the returned receipt before releasing that gate. Cleanup uses
//! retained descriptors, never a positive operation fence or a newly resolved PID.
use pw_errs::{Error, Result};
use pw_pathways::{protected, EffectFence};
use rustix::fs::{openat, AtFlags, Mode, OFlags};
use rustix::net::{self, AddressFamily, SocketFlags, SocketType, SendFlags, RecvFlags,
    SendAncillaryBuffer, SendAncillaryMessage, RecvAncillaryBuffer, RecvAncillaryMessage, ReturnFlags};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{fd::{AsFd, OwnedFd}, unix::process::CommandExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::process::{Child, Command};
use tokio::io::unix::AsyncFd;

pub const API_SOCKET_PATH: &str = "/runtime/api.sock";
pub const KERNEL_PATH: &str = "/kernel";
pub const ROOTFS_PATH: &str = "/rootfs";
pub const HELPER_ARGUMENT: &str = "--firecracker-sandbox-helper";
const DIRECTORY: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
const CGROUP2_MAGIC: u64 = 0x6367_7270;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Limits {
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub pids: u64,
}

pub struct SandboxConfig {
    pub helper_executable: PathBuf,
    pub firecracker: PathBuf,
    pub bubblewrap: PathBuf,
    pub private_dir: PathBuf,
    pub api_socket: PathBuf,
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub cgroup_root: PathBuf,
    pub layer_id: String,
    pub namespaces: (OwnedFd, OwnedFd),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceIdentity {
    pub device: u64,
    pub inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CgroupIdentity {
    pub path: PathBuf,
    pub device: u64,
    pub inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupReceipt {
    pub pid: u32,
    pub process_start: String,
    pub cgroup_path: PathBuf,
    pub cgroup_device: u64,
    pub cgroup_inode: u64,
    pub namespaces: [NamespaceIdentity; 2],
}

pub struct SandboxOwner {
    child: Child,
    cgroup: Cgroup,
    pub receipt: CleanupReceipt,
}

pub struct StartupGate {
    control: OwnedFd,
    namespaces: (OwnedFd, OwnedFd),
}
impl StartupGate {
    pub fn release(self, fence: &dyn EffectFence) -> Result<()> {
        let expires = SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(Error::unavailable)?.as_millis() + 5_000;
        let mut packet = [0u8; 12];
        packet[..4].copy_from_slice(b"PWS1");
        packet[4..].copy_from_slice(&u64::try_from(expires).map_err(Error::unavailable)?.to_be_bytes());
        let descriptors = [self.namespaces.0.as_fd(), self.namespaces.1.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        if !ancillary.push(SendAncillaryMessage::ScmRights(&descriptors)) {
            return Err(Error::unavailable("sandbox descriptor handoff exceeds capacity"));
        }
        fence.check()?;
        let sent = net::sendmsg(&self.control, &[IoSlice::new(&packet)], &mut ancillary,
            SendFlags::NOSIGNAL).map_err(Error::unavailable)?;
        if sent != packet.len() { return Err(Error::unavailable("partial sandbox permission")); }
        Ok(())
    }
}

pub struct LiveSandbox {
    pub owner: SandboxOwner,
    pub startup_gate: StartupGate,
}

/// Hidden pre-runtime mode. Attachment is acknowledged before the parent transfers
/// namespace capabilities; queued descriptors therefore have an accountable cgroup owner.
pub fn run_helper() -> Result<()> {
    pw_pathways_egress::network::attach_child()?;
    let arguments = helper_arguments()?;
    let control = std::io::stdin();
    let flags = rustix::fs::fcntl_getfl(control.as_fd()).map_err(Error::unavailable)?;
    rustix::fs::fcntl_setfl(control.as_fd(), flags.difference(OFlags::NONBLOCK))
        .map_err(Error::unavailable)?;
    if rustix::io::write(control.as_fd(), b"A").map_err(Error::unavailable)? != 1 {
        return Err(Error::unavailable("sandbox attachment acknowledgment failed"));
    }
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let mut packet = [0u8; 13];
    let received = net::recvmsg(control.as_fd(), &mut [IoSliceMut::new(&mut packet)],
        &mut ancillary, RecvFlags::CMSG_CLOEXEC).map_err(Error::unavailable)?;
    if received.bytes != 12 || &packet[..4] != b"PWS1"
        || received.flags.intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC) {
        return Err(Error::access_denied("invalid sandbox permission"));
    }
    let expires = u64::from_be_bytes(packet[4..12].try_into().map_err(Error::bad_parameter)?);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(Error::unavailable)?.as_millis();
    if u128::from(expires) <= now || u128::from(expires) - now > 5_000 {
        return Err(Error::access_denied("sandbox permission expired"));
    }
    let mut descriptors = [None, None];
    let mut count = 0;
    for message in ancillary.drain() {
        let RecvAncillaryMessage::ScmRights(rights) = message else {
            return Err(Error::access_denied("unexpected sandbox ancillary message"));
        };
        for descriptor in rights {
            let slot = descriptors.get_mut(count)
                .ok_or_else(|| Error::access_denied("too many sandbox descriptors"))?;
            *slot = Some(descriptor);
            count += 1;
        }
    }
    let [Some(user), Some(network)] = descriptors else {
        return Err(Error::access_denied("missing sandbox namespace descriptors"));
    };
    let helper = std::env::current_exe().map_err(Error::unavailable)?;
    let error = std::process::Command::new("/usr/bin/nsenter")
        .args(["--no-fork", "--user=/proc/self/fd/1", "--net=/proc/self/fd/2",
            "--preserve-credentials", "--"])
        .arg(helper).arg("--firecracker-sandbox-exec").args(arguments)
        .env_clear().stdin(Stdio::null()).stdout(Stdio::from(user))
        .stderr(Stdio::from(network)).exec();
    Err(Error::unavailable(format!("sandbox namespace entry failed: {error}")))
}

/// Namespace entry uses stdio capabilities; close all three before executing bwrap.
pub fn run_exec_helper() -> Result<()> {
    let arguments = helper_arguments()?;
    let error = std::process::Command::new(&arguments[0]).args(&arguments[1..])
        .env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).exec();
    Err(Error::unavailable(format!("sandbox exec failed: {error}")))
}

fn helper_arguments() -> Result<Vec<std::ffi::OsString>> {
    let arguments: Vec<_> = std::env::args_os().skip(2).collect();
    if arguments.is_empty() || arguments.len() > 96
        || arguments.iter().map(|arg| arg.len()).sum::<usize>() > 32 * 1024
        || !Path::new(&arguments[0]).is_absolute()
    {
        return Err(Error::bad_parameter("invalid sandbox helper arguments"));
    }
    Ok(arguments)
}

pub fn cgroup_path(root: &Path, layer_id: &str) -> Result<PathBuf> {
    if !root.is_absolute() || layer_id.is_empty() || layer_id.len() > 128
        || !layer_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::bad_parameter("invalid dedicated cgroup path"));
    }
    Ok(root.join(layer_id))
}

fn identity(fd: &impl std::os::fd::AsFd) -> Result<NamespaceIdentity> {
    let stat = rustix::fs::fstat(fd).map_err(Error::unavailable)?;
    Ok(NamespaceIdentity { device: stat.st_dev, inode: stat.st_ino })
}

pub(crate) struct Cgroup {
    root: File,
    directory: File,
    name: String,
    path: PathBuf,
    identity: NamespaceIdentity,
    removed: bool,
}

impl Cgroup {
    pub(crate) fn descriptor(&self) -> &File { &self.directory }

    pub(crate) fn receipt(&self) -> CgroupIdentity {
        CgroupIdentity { path: self.path.clone(), device: self.identity.device, inode: self.identity.inode }
    }

    pub(crate) async fn stop(&mut self, deadline: Instant) -> Result<()> {
        if self.removed { return Ok(()); }
        self.write("cgroup.kill", "1")?;
        while !self.empty()? {
            if Instant::now() >= deadline { return Err(Error::unavailable("runtime cgroup remains populated")); }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.remove_empty()
    }

    fn create(root: &Path, name: &str) -> Result<Self> {
        let path = cgroup_path(root, name)?;
        let root = protected::open_directory(root)?;
        if rustix::fs::fstatfs(&root).map_err(Error::unavailable)?.f_type as u64 != CGROUP2_MAGIC {
            return Err(Error::access_denied("runtime cgroup root is not cgroup-v2"));
        }
        rustix::fs::mkdirat(&root, name, Mode::RUSR | Mode::WUSR | Mode::XUSR)
            .map_err(|error| Error::unavailable(format!("exclusive runtime cgroup: {error}")))?;
        let directory = File::from(openat(&root, name, DIRECTORY, Mode::empty()).map_err(Error::unavailable)?);
        if rustix::fs::fstatfs(&directory).map_err(Error::unavailable)?.f_type as u64 != CGROUP2_MAGIC {
            return Err(Error::access_denied("runtime cgroup mount was replaced"));
        }
        let identity = identity(&directory)?;
        Ok(Self { root, directory, name: name.to_owned(), path, identity, removed: false })
    }

    fn write(&self, name: &str, value: &str) -> Result<()> {
        let mut file = File::from(openat(&self.directory, name,
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).map_err(Error::unavailable)?);
        file.write_all(value.as_bytes()).map_err(Error::unavailable)
    }

    fn configure(&self, limits: Limits) -> Result<()> {
        if !(1..=32).contains(&limits.vcpus)
            || !(64 * 1024 * 1024..=256 * 1024 * 1024 * 1024).contains(&limits.memory_bytes)
            || !(16..=256).contains(&limits.pids)
        {
            return Err(Error::bad_parameter("sandbox limits exceed supported bounds"));
        }
        // Missing controller files are an explicit delegation failure, never an unbounded fallback.
        self.write("memory.max", &limits.memory_bytes.to_string())?;
        self.write("memory.swap.max", "0")?;
        self.write("memory.oom.group", "1")?;
        self.write("pids.max", &limits.pids.to_string())?;
        self.write("cpu.max", &format!("{} 100000", u64::from(limits.vcpus) * 100000))
    }

    fn empty(&self) -> Result<bool> { group_empty(&self.directory) }

    fn remove_empty(&mut self) -> Result<()> {
        if self.removed { return Ok(()); }
        if !self.empty()? { return Err(Error::unavailable("runtime cgroup remains populated")); }
        let current = openat(&self.root, self.name.as_str(), DIRECTORY, Mode::empty()).map_err(Error::unavailable)?;
        if identity(&current)? != self.identity {
            return Err(Error::access_denied("runtime cgroup path no longer owns its recorded inode"));
        }
        rustix::fs::unlinkat(&self.root, self.name.as_str(), AtFlags::REMOVEDIR).map_err(Error::unavailable)?;
        self.removed = true;
        Ok(())
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        if !self.removed {
            // Emergency denial only: the durable receipt remains until joined absence is proven.
            if let Err(error) = self.write("cgroup.kill", "1") {
                tracing::warn!(%error, path = %self.path.display(), "runtime cgroup denial remains unproven");
            }
        }
    }
}
/// Reopen only the recorded cgroup. A replacement inode is never killed.
pub(crate) async fn recover_cgroup(receipt: &CgroupIdentity, deadline: Instant) -> Result<()> {
    let parent = receipt.path.parent().ok_or_else(|| Error::access_denied("runtime cgroup parent missing"))?;
    let name = receipt.path.file_name().and_then(|value| value.to_str())
        .ok_or_else(|| Error::access_denied("invalid retained cgroup path"))?;
    if cgroup_path(parent, name)? != receipt.path {
        return Err(Error::access_denied("noncanonical retained cgroup path"));
    }
    let root = protected::open_directory(parent)?;
    if rustix::fs::fstatfs(&root).map_err(Error::unavailable)?.f_type as u64 != CGROUP2_MAGIC {
        return Err(Error::access_denied("retained cgroup root is not cgroup-v2"));
    }
    let directory = match openat(&root, name, DIRECTORY, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(Error::unavailable(error)),
    };
    let expected = NamespaceIdentity { device: receipt.device, inode: receipt.inode };
    if rustix::fs::fstatfs(&directory).map_err(Error::unavailable)?.f_type as u64 != CGROUP2_MAGIC
        || identity(&directory)? != expected {
        return Err(Error::access_denied("retained cgroup was substituted"));
    }
    let mut cgroup = Cgroup { root, directory, name: name.to_owned(),
        path: receipt.path.clone(), identity: expected, removed: false };
    cgroup.stop(deadline).await
}

fn group_empty(directory: &File) -> Result<bool> {
    let mut file = File::from(openat(directory, "cgroup.events",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).map_err(Error::unavailable)?);
    let mut bytes = [0u8; 512];
    let count = file.read(&mut bytes).map_err(Error::unavailable)?;
    if count == bytes.len() { return Err(Error::unavailable("oversized cgroup state")); }
    let text = std::str::from_utf8(&bytes[..count]).map_err(Error::unavailable)?;
    match text.lines().find_map(|line| line.strip_prefix("populated ")) {
        Some("0") => Ok(true),
        Some("1") => Ok(false),
        _ => Err(Error::unavailable("cgroup population cannot be established")),
    }
}

/// The durable boot intent precedes mkdir, and no child may start before the
/// cgroup inode is recorded. An interrupted unrecorded group is removable only
/// when already empty; never kill an unrecorded inode.
pub(crate) fn recover_empty_intent(path: &Path) -> Result<()> {
    let parent = path.parent().ok_or_else(|| Error::access_denied("cgroup intent parent missing"))?;
    let name = path.file_name().and_then(|value| value.to_str())
        .ok_or_else(|| Error::access_denied("invalid cgroup intent name"))?;
    if cgroup_path(parent, name)? != path {
        return Err(Error::access_denied("noncanonical cgroup intent"));
    }
    let root = protected::open_directory(parent)?;
    if rustix::fs::fstatfs(&root).map_err(Error::unavailable)?.f_type as u64 != CGROUP2_MAGIC {
        return Err(Error::access_denied("cgroup intent root is not cgroup-v2"));
    }
    let directory = match openat(&root, name, DIRECTORY, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(Error::unavailable(error)),
    };
    let identity = identity(&directory)?;
    // Deliberately no Cgroup Drop guard here: uncertainty must not kill this inode.
    if !group_empty(&directory)? {
        return Err(Error::unavailable("unrecorded cgroup is not positively empty"));
    }
    let current = File::from(openat(&root, name, DIRECTORY, Mode::empty()).map_err(Error::unavailable)?);
    if self::identity(&current)? != identity {
        return Err(Error::access_denied("cgroup intent was substituted"));
    }
    rustix::fs::unlinkat(&root, name, AtFlags::REMOVEDIR).map_err(Error::unavailable)
}

pub(crate) fn create_cgroup(root: &Path, name: &str, limits: Limits) -> Result<Cgroup> {
    let mut cgroup = Cgroup::create(root, name)?;
    if let Err(error) = cgroup.configure(limits) {
        cgroup.remove_empty()?;
        return Err(error);
    }
    Ok(cgroup)
}

pub(crate) async fn launch(
    config: SandboxConfig,
    fence: &dyn EffectFence,
    deadline: Instant,
    mut cgroup: Cgroup,
) -> Result<LiveSandbox> {
    fence.check()?;
    if Instant::now() >= deadline { return Err(Error::unavailable("sandbox launch deadline elapsed")); }
    if config.api_socket != config.private_dir.join("api.sock") {
        return Err(Error::access_denied("sandbox API socket is outside its private mount"));
    }
    for path in [&config.helper_executable, &config.firecracker, &config.bubblewrap, &config.kernel, &config.rootfs] {
        if !path.is_absolute() { return Err(Error::bad_parameter("sandbox input path must be absolute")); }
        protected::open_file(path)?;
    }
    protected::open_file(Path::new("/usr/bin/nsenter"))?;
    protected::open_directory(&config.private_dir)?;
    let identities = [identity(&config.namespaces.0)?, identity(&config.namespaces.1)?];
    let (read, write) = net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK, None).map_err(Error::unavailable)?;
    let control = AsyncFd::new(write).map_err(Error::unavailable)?;
    if cgroup.path != cgroup_path(&config.cgroup_root, &config.layer_id)? {
        return Err(Error::access_denied("sandbox does not own its prepared cgroup"));
    }
    let mut command = Command::new(&config.helper_executable);
    command.arg(HELPER_ARGUMENT).arg(&config.bubblewrap)
        .args(["--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL",
            "--unshare-all", "--unshare-user", "--share-net", "--disable-userns", "--ro-bind"])
        .arg(&config.firecracker).arg("/firecracker")
        .arg("--ro-bind").arg(&config.kernel).arg(KERNEL_PATH)
        .arg("--bind").arg(&config.rootfs).arg(ROOTFS_PATH)
        .arg("--bind").arg(&config.private_dir).arg("/runtime")
        .args(["--dev", "/dev", "--dev-bind", "/dev/kvm", "/dev/kvm",
            "--dev-bind", "/dev/net/tun", "/dev/net/tun", "--proc", "/proc",
            "--chdir", "/", "--", "/firecracker", "--api-sock", API_SOCKET_PATH])
        .env_clear().stdin(Stdio::from(read)).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
    pw_pathways_egress::network::contain_child(&mut command, cgroup.descriptor())?;
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => { cgroup.stop(deadline).await?; return Err(Error::unavailable(error)); }
    };
    let attached = async {
        tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), async {
            loop {
                let mut ready = control.readable().await.map_err(Error::unavailable)?;
                let mut packet = [0u8; 2];
                match ready.try_io(|fd| rustix::io::read(fd.get_ref(), &mut packet)
                    .map_err(std::io::Error::from)) {
                    Err(_) => continue,
                    Ok(Ok(1)) if packet[0] == b'A' => return Ok(()),
                    Ok(Ok(_)) => return Err(Error::access_denied("sandbox did not acknowledge cgroup attachment")),
                    Ok(Err(error)) => return Err(Error::unavailable(error)),
                }
            }
        }).await.map_err(|_| Error::unavailable("sandbox attachment acknowledgment expired"))??;
        let pid = child.id().ok_or_else(|| Error::unavailable("sandbox helper has no process id"))?;
        let process_start = crate::layers::process_identity(pid)?
            .ok_or_else(|| Error::unavailable("sandbox helper exited before attachment"))?;
        fence.check()?;
        if Instant::now() >= deadline { return Err(Error::unavailable("sandbox attachment deadline elapsed")); }
        Ok(CleanupReceipt { pid, process_start, cgroup_path: cgroup.path.clone(),
            cgroup_device: cgroup.identity.device, cgroup_inode: cgroup.identity.inode, namespaces: identities })
    }.await;
    let receipt = match attached {
        Ok(receipt) => receipt,
        Err(error) => {
            // EOF cannot release this helper. Kill/join it even if cgroup attachment failed.
            drop(control);
            let killed = child.start_kill().map_err(Error::unavailable);
            let joined = tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), child.wait()).await
                .map_err(|_| Error::unavailable("failed sandbox helper reap deadline"))?.map_err(Error::unavailable);
            killed?;
            joined?;
            cgroup.stop(deadline).await?;
            return Err(error);
        }
    };
    Ok(LiveSandbox {
        owner: SandboxOwner { child, cgroup, receipt },
        startup_gate: StartupGate { control: control.into_inner(), namespaces: config.namespaces },
    })
}

impl SandboxOwner {
    /// Observe/reap the owned direct child without interpreting it as descendant absence.
    pub async fn wait_exit(&mut self) -> Result<()> {
        self.child.wait().await.map(|_| ()).map_err(Error::unavailable)
    }

    /// Deny-only cleanup remains valid after root authority or an operation lease is lost.
    /// Failure leaves this owner and the durable receipt available for reconciliation.
    pub async fn stop(&mut self, deadline: Instant) -> Result<()> {
        if self.cgroup.removed { return Ok(()); }
        let killed = self.cgroup.write("cgroup.kill", "1");
        let child_killed = self.child.start_kill().map_err(Error::unavailable);
        let joined = tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), self.child.wait()).await
            .map_err(|_| Error::unavailable("sandbox reap deadline elapsed"))?.map_err(Error::unavailable);
        killed?;
        child_killed?;
        joined?;
        while !self.cgroup.empty()? {
            if Instant::now() >= deadline { return Err(Error::unavailable("sandbox descendants remain populated")); }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.cgroup.remove_empty()?;
        Ok(())
    }
}
