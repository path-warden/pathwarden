//! A private two-port bridge with no kernel uplink. The namespace init and all setup
//! subprocesses die together; TAP queues cross the boundary as owned descriptors.

use std::{fs::File, io::{IoSlice, IoSliceMut}, mem::MaybeUninit,
    os::{fd::{AsFd, AsRawFd, OwnedFd}, unix::process::CommandExt},
    path::Path, process::Stdio, time::{Duration, SystemTime, UNIX_EPOCH}};
use pw_errs::{Error, Result};
use pw_pathways::EffectFence;
use rustix::net::{self, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use tokio::{io::{AsyncWriteExt, unix::AsyncFd}, process::{Child, Command}, time::{Instant, timeout_at}};
use crate::tun::Tap;

const HELLO: &[u8; 4] = b"PWN1";
const MAX_SETUP: Duration = Duration::from_secs(30);
const REAP: Duration = Duration::from_secs(2);


pub struct NetworkNamespace {
    child: Child,
    control: Option<AsyncFd<OwnedFd>>,
    namespaces: Option<(OwnedFd, OwnedFd)>,
    pid: u32,
    probe: bool,
}

impl NetworkNamespace {
    /// The unshare supervisor is already in the new user/network namespace before it
    /// forks namespace init. It owns no guest queue in production.
    pub fn pid(&self) -> Result<u32> {
        if self.control.is_none() || self.child.id().is_none() {
            return Err(Error::unavailable("network namespace owner has stopped"));
        }
        Ok(self.pid)
    }

    pub fn is_probe(&self) -> bool { self.probe }

    /// Pin namespace identity across process exit/PID reuse. Launchers must use these
    /// descriptors, not a later lookup through a numeric supervisor PID.
    pub fn namespace_descriptors(&self) -> Result<(OwnedFd, OwnedFd)> {
        if self.control.is_none() {
            return Err(Error::unavailable("network namespace is stopping"));
        }
        let (user, network) = self.namespaces.as_ref()
            .ok_or_else(|| Error::unavailable("network namespaces have not been received"))?;
        Ok((user.try_clone().map_err(Error::unavailable)?, network.try_clone().map_err(Error::unavailable)?))
    }

    pub async fn stop(&mut self, deadline: Instant) -> Result<()> {
        self.control.take();
        self.namespaces.take();
        let result = match timeout_at(deadline, self.child.wait()).await {
            Ok(result) => result.map_err(Error::unavailable),
            Err(_) => {
                self.child.start_kill().map_err(Error::unavailable)?;
                timeout_at(Instant::now() + REAP, self.child.wait()).await
                    .map_err(|_| Error::unavailable("namespace supervisor did not reap"))?
                    .map_err(Error::unavailable)
            }
        };
        result.map(|_| ())
    }

    /// EOF or an unsolicited helper message is a terminal ownership loss.
    pub async fn lost(&self) {
        let Some(control) = &self.control else { return; };
        let mut byte = [0; 1];
        let _ = receive_bytes(control, &mut byte).await;
    }
}

impl Drop for NetworkNamespace {
    fn drop(&mut self) {
        self.control.take();
        let _ = self.child.start_kill();
    }
}

pub struct PreparedNetwork {
    pub owner: NetworkNamespace,
    pub engine: Tap,
    /// An exclusive diagnostic endpoint. Production Firecracker must never use this mode.
    pub probe_guest: Option<Tap>,
}

/// Pass a pinned membership descriptor to the trusted gate helper, never a PID.
pub fn contain_child(command: &mut Command, cgroup: &File) -> Result<()> {
    if rustix::fs::fstatfs(cgroup).map_err(Error::unavailable)?.f_type as u64 != 0x6367_7270 {
        return Err(Error::access_denied("child owner requires a pinned cgroup-v2 directory"));
    }
    let membership = rustix::fs::openat(cgroup, "cgroup.procs",
        rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty()).map_err(Error::unavailable)?;
    command.stdout(Stdio::from(membership));
    Ok(())
}

/// Called by the trusted helper before receiving permission for namespace effects.
/// Writing zero moves this caller. Exec must replace stdout with /dev/null so the
/// membership capability never reaches namespace setup or the VMM.
pub fn attach_child() -> Result<()> {
    let membership = std::io::stdout();
    if rustix::fs::fstatfs(membership.as_fd()).map_err(Error::unavailable)?.f_type as u64 != 0x6367_7270 {
        return Err(Error::access_denied("helper lacks its pinned cgroup membership descriptor"));
    }
    if rustix::io::write(membership.as_fd(), b"0").map_err(Error::unavailable)? != 1 {
        return Err(Error::unavailable("helper cgroup membership was not committed"));
    }
    Ok(())
}

pub async fn prepare(
    helper_executable: &Path,
    probe_guest: bool,
    cgroup: &File,
    fence: &dyn EffectFence,
    deadline: Instant,
) -> Result<PreparedNetwork> {
    fence.check()?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() || remaining > MAX_SETUP {
        return Err(Error::bad_parameter("namespace setup requires a deadline within 30 seconds"));
    }
    let expires = SystemTime::now().checked_add(remaining)
        .ok_or_else(|| Error::bad_parameter("namespace deadline overflow"))?
        .duration_since(UNIX_EPOCH).map_err(Error::bad_parameter)?.as_millis();
    let expires: u64 = expires.try_into().map_err(Error::bad_parameter)?;
    let (parent, child_socket) = net::socketpair(net::AddressFamily::UNIX, net::SocketType::SEQPACKET,
        net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK, None).map_err(Error::unavailable)?;
    let control = AsyncFd::new(parent).map_err(Error::unavailable)?;
    // The trusted helper joins through the pinned descriptor before reading its
    // gate. EOF causes exit without namespace effects; no numeric PID is moved.
    let mut command = Command::new(helper_executable);
    command.arg("--egress-network-launcher").env_clear()
        .stdin(Stdio::from(child_socket)).stdout(Stdio::null()).stderr(Stdio::inherit())
        .kill_on_drop(true);
    contain_child(&mut command, cgroup)?;
    let child = command.spawn().map_err(Error::unavailable)?;
    let pid = child.id().ok_or_else(|| Error::unavailable("namespace supervisor has no process id"))?;
    let mut owner = NetworkNamespace { child, control: Some(control), namespaces: None, pid, probe: probe_guest };
    let result = timeout_at(deadline, async {
        let control = owner.control.as_ref().ok_or_else(|| Error::unavailable("namespace control closed"))?;
        fence.check()?;
        // The fresh SEQPACKET buffer is empty: one synchronous bounded write puts
        // no await between the fence check and the namespace-effect permission.
        let mut gate = [0u8; 12];
        gate[..4].copy_from_slice(b"PWG1");
        gate[4..].copy_from_slice(&expires.to_be_bytes());
        let sent = net::send(control.get_ref(), &gate, SendFlags::NOSIGNAL).map_err(Error::unavailable)?;
        if sent != gate.len() { return Err(Error::unavailable("network launch gate was not released")); }
        let mut request = [0u8; 13];
        request[..4].copy_from_slice(HELLO);
        request[4] = u8::from(probe_guest);
        request[5..].copy_from_slice(&expires.to_be_bytes());
        send_bytes(control, &request).await.map_err(Error::unavailable)?;
        let mut descriptors = receive_descriptors(control, if probe_guest { 4 } else { 3 }).await?;
        let network = descriptors.pop().ok_or_else(|| Error::unavailable("missing network namespace descriptor"))?;
        let user = descriptors.pop().ok_or_else(|| Error::unavailable("missing user namespace descriptor"))?;
        let probe = if probe_guest { descriptors.pop() } else { None };
        let engine = descriptors.pop().ok_or_else(|| Error::unavailable("missing engine TAP descriptor"))?;
        let engine = Tap::from_fd(engine).map_err(Error::unavailable)?;
        let probe_guest = probe.map(Tap::from_fd).transpose().map_err(Error::unavailable)?;
        Ok((engine, probe_guest, user, network))
    }).await.map_err(|_| Error::unavailable("namespace preparation exceeded deadline")).and_then(|v| v);
    match result {
        Ok((engine, probe_guest, user, network)) => {
            owner.namespaces = Some((user, network));
            if let Err(error) = fence.check() {
                owner.stop(Instant::now() + REAP).await?;
                return Err(error);
            }
            Ok(PreparedNetwork { owner, engine, probe_guest })
        }
        Err(error) => {
            let _ = owner.stop(Instant::now() + REAP).await;
            Err(error)
        }
    }
}

/// Gate before unshare: all subsequent namespace processes inherit the caller's
/// already-recorded runtime cgroup. The control socket is private to that owner.
pub async fn run_launcher() -> Result<()> {
    attach_child()?;
    let control = AsyncFd::new(std::io::stdin().as_fd().try_clone_to_owned()
        .map_err(Error::unavailable)?).map_err(Error::unavailable)?;
    let mut gate = [0u8; 13];
    let count = timeout_at(Instant::now() + Duration::from_secs(5),
        receive_bytes(&control, &mut gate)).await
        .map_err(|_| Error::unavailable("network launch gate expired"))?
        .map_err(Error::unavailable)?;
    if count != 12 || &gate[..4] != b"PWG1" {
        return Err(Error::access_denied("network launch was not released"));
    }
    let expires = u64::from_be_bytes(gate[4..12].try_into().map_err(Error::bad_parameter)?);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(Error::unavailable)?.as_millis();
    if u128::from(expires) <= now || u128::from(expires) - now > MAX_SETUP.as_millis() {
        return Err(Error::access_denied("namespace effect permission expired"));
    }
    drop(control);
    let helper = std::env::current_exe().map_err(Error::unavailable)?;
    let error = std::process::Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "--net", "--pid", "--fork", "--kill-child=KILL", "--"])
        .arg(helper).arg("--egress-network-helper")
        .env_clear().stdout(Stdio::null()).exec();
    Err(Error::unavailable(format!("network namespace exec failed: {error}")))
}

/// Called only by the host executable's exact hidden helper dispatch, before normal CLI parsing.
pub async fn run_helper() -> Result<()> {
    if rustix::process::getpid().as_raw_nonzero().get() != 1 {
        return Err(Error::access_denied("network helper must be isolated PID-namespace init"));
    }
    let mapping = std::fs::read_to_string("/proc/self/uid_map").map_err(Error::unavailable)?;
    let mut fields = mapping.split_whitespace();
    if fields.next() != Some("0") || fields.next().is_none()
        || fields.next() != Some("1") || fields.next().is_some() {
        return Err(Error::access_denied("network helper requires a single-user private namespace"));
    }
    let stdin = std::io::stdin();
    let control = AsyncFd::new(stdin.as_fd().try_clone_to_owned().map_err(Error::unavailable)?)
        .map_err(Error::unavailable)?;
    let mut request = [0u8; 14];
    let count = timeout_at(Instant::now() + Duration::from_secs(5), receive_bytes(&control, &mut request)).await
        .map_err(|_| Error::unavailable("missing namespace setup request"))?.map_err(Error::unavailable)?;
    if count != 13 || &request[..4] != HELLO || request[4] > 1 {
        return Err(Error::bad_parameter("invalid namespace setup request"));
    }
    let expiry = UNIX_EPOCH.checked_add(Duration::from_millis(u64::from_be_bytes(
        request[5..13].try_into().map_err(Error::bad_parameter)?)))
        .ok_or_else(|| Error::bad_parameter("invalid namespace deadline"))?;
    let remaining = expiry.duration_since(SystemTime::now()).map_err(Error::bad_parameter)?;
    if remaining.is_zero() || remaining > MAX_SETUP {
        return Err(Error::bad_parameter("expired or unbounded namespace deadline"));
    }
    let deadline = Instant::now() + remaining;
    let probe = request[4] == 1;
    // These are network-namespace sysctls. No host interface, address or route is touched.
    for (name, value) in [
        ("/proc/sys/net/ipv4/ip_forward", "0"),
        ("/proc/sys/net/ipv6/conf/all/forwarding", "0"),
        ("/proc/sys/net/ipv6/conf/default/forwarding", "0"),
        ("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1"),
        ("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1"),
        ("/proc/sys/net/ipv6/conf/all/accept_ra", "0"),
        ("/proc/sys/net/ipv6/conf/default/accept_ra", "0"),
        ("/proc/sys/net/ipv6/conf/all/autoconf", "0"),
        ("/proc/sys/net/ipv6/conf/default/autoconf", "0"),
    ] {
        if Instant::now() >= deadline { return Err(Error::unavailable("namespace setup expired")); }
        std::fs::write(name, value).map_err(Error::unavailable)?;
    }
    let mut configuration = ::tun::Configuration::default();
    configuration.name("tap-engine").layer(::tun::Layer::L2).mtu(1500);
    configuration.platform(|p| { p.packet_information(false); });
    let engine = ::tun::create(&configuration).map_err(Error::unavailable)?;
    run_command("/usr/bin/ip", &["-batch", "-"], b"link add name br-guest type bridge stp_state 0 mcast_snooping 0\ntuntap add dev tap-fc mode tap user 0\nlink set dev br-guest address 06:ff:ff:ff:ff:10\nlink set dev tap-fc address 06:ff:ff:ff:ff:11 mtu 1500 master br-guest\nlink set dev tap-engine address 06:ff:ff:ff:ff:12 mtu 1500 master br-guest\nlink set dev br-guest up\nlink set dev tap-fc up\nlink set dev tap-engine up\n", deadline).await?;
    run_command("/usr/bin/nft", &["-f", "-"], br#"table inet pathways {
 chain input { type filter hook input priority 0; policy drop; }
 chain output { type filter hook output priority 0; policy drop; }
 chain forward { type filter hook forward priority 0; policy drop; iifname "br-guest" oifname "br-guest" accept; }
}
table bridge pathways {
 chain forward { type filter hook forward priority 0; policy drop;
  iifname "tap-fc" oifname "tap-engine" accept;
  iifname "tap-engine" oifname "tap-fc" accept;
 }
}
"#, deadline).await?;
    let guest = if probe {
        let mut cfg = ::tun::Configuration::default();
        cfg.name("tap-fc").layer(::tun::Layer::L2).mtu(1500);
        cfg.platform(|p| { p.packet_information(false); });
        Some(::tun::create(&cfg).map_err(Error::unavailable)?)
    } else { None };
    // tun 0.6 exposes AsRawFd, not AsFd. Safely duplicate our own live queue using
    // pidfd_getfd; never reopen /proc/self/fd and never adopt an unowned raw integer.
    let self_pid = rustix::process::pidfd_open(rustix::process::getpid(), rustix::process::PidfdFlags::empty())
        .map_err(Error::unavailable)?;
    let mut descriptors = Vec::with_capacity(4);
    descriptors.push(rustix::process::pidfd_getfd(&self_pid, engine.as_raw_fd(), rustix::process::PidfdGetfdFlags::empty())
        .map_err(Error::unavailable)?);
    if let Some(guest) = &guest {
        descriptors.push(rustix::process::pidfd_getfd(&self_pid, guest.as_raw_fd(), rustix::process::PidfdGetfdFlags::empty())
            .map_err(Error::unavailable)?);
    }
    descriptors.push(std::fs::File::open("/proc/self/ns/user").map_err(Error::unavailable)?.into());
    descriptors.push(std::fs::File::open("/proc/self/ns/net").map_err(Error::unavailable)?.into());
    timeout_at(deadline, send_descriptors(&control, &descriptors)).await
        .map_err(|_| Error::unavailable("TAP descriptor handoff expired"))??;
    // The engine (and diagnostic peer, if requested) now exclusively owns its queue.
    drop(descriptors);
    drop(engine);
    drop(guest);
    let mut byte = [0; 1];
    if receive_bytes(&control, &mut byte).await.map_err(Error::unavailable)? != 0 {
        return Err(Error::bad_parameter("unexpected namespace control message"));
    }
    Ok(())
}

async fn run_command(binary: &str, args: &[&str], input: &[u8], deadline: Instant) -> Result<()> {
    let mut child = Command::new(binary).args(args).stdin(Stdio::piped())
        .stdout(Stdio::null()).stderr(Stdio::inherit()).kill_on_drop(true).spawn().map_err(Error::unavailable)?;
    let result = timeout_at(deadline, async {
        let mut stdin = child.stdin.take().ok_or_else(|| Error::unavailable("setup child has no stdin"))?;
        stdin.write_all(input).await.map_err(Error::unavailable)?;
        drop(stdin);
        let status = child.wait().await.map_err(Error::unavailable)?;
        if !status.success() { return Err(Error::unavailable(format!("{binary} rejected isolated network setup: {status}"))); }
        Ok(())
    }).await;
    match result {
        Ok(result) => result,
        Err(_) => {
            child.start_kill().map_err(Error::unavailable)?;
            timeout_at(Instant::now() + REAP, child.wait()).await
                .map_err(|_| Error::unavailable("setup subprocess did not reap"))?.map_err(Error::unavailable)?;
            Err(Error::unavailable("isolated network setup command expired"))
        }
    }
}

async fn send_bytes(socket: &AsyncFd<OwnedFd>, bytes: &[u8]) -> std::io::Result<()> {
    loop {
        let mut ready = socket.writable().await?;
        match ready.try_io(|fd| rustix::io::write(fd.get_ref(), bytes).map_err(std::io::Error::from)) {
            Ok(Ok(n)) if n == bytes.len() => return Ok(()),
            Ok(Ok(_)) => return Err(std::io::Error::other("partial namespace control packet")),
            Ok(Err(error)) => return Err(error),
            Err(_) => continue,
        }
    }
}

async fn receive_bytes(socket: &AsyncFd<OwnedFd>, bytes: &mut [u8]) -> std::io::Result<usize> {
    loop {
        let mut ready = socket.readable().await?;
        match ready.try_io(|fd| rustix::io::read(fd.get_ref(), &mut *bytes).map_err(std::io::Error::from)) {
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
}

async fn send_descriptors(socket: &AsyncFd<OwnedFd>, descriptors: &[OwnedFd]) -> Result<()> {
    if descriptors.len() > 4 {
        return Err(Error::unavailable("namespace descriptor capacity exceeded"));
    }
    let mut fds = [socket.get_ref().as_fd(); 4];
    for (slot, descriptor) in fds.iter_mut().zip(descriptors) { *slot = descriptor.as_fd(); }
    loop {
        let mut ready = socket.writable().await.map_err(Error::unavailable)?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        if !ancillary.push(SendAncillaryMessage::ScmRights(&fds[..descriptors.len()])) {
            return Err(Error::unavailable("TAP handoff exceeds descriptor capacity"));
        }
        match ready.try_io(|fd| net::sendmsg(fd.get_ref(), &[IoSlice::new(HELLO)], &mut ancillary, SendFlags::NOSIGNAL)
            .map_err(std::io::Error::from)) {
            Ok(Ok(4)) => return Ok(()),
            Ok(Ok(_)) => return Err(Error::unavailable("partial TAP descriptor handoff")),
            Ok(Err(error)) => return Err(Error::unavailable(error)),
            Err(_) => continue,
        }
    }
}

async fn receive_descriptors(socket: &AsyncFd<OwnedFd>, expected: usize) -> Result<Vec<OwnedFd>> {
    loop {
        let mut ready = socket.readable().await.map_err(Error::unavailable)?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut space);
        let mut bytes = [0; 5];
        let result = ready.try_io(|fd| net::recvmsg(fd.get_ref(), &mut [IoSliceMut::new(&mut bytes)],
            &mut ancillary, RecvFlags::CMSG_CLOEXEC).map_err(std::io::Error::from));
        match result {
            Err(_) => continue,
            Ok(Err(error)) => return Err(Error::unavailable(error)),
            Ok(Ok(message)) => {
                if message.bytes != 4 || &bytes[..4] != HELLO
                    || message.flags.intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC) {
                    return Err(Error::unavailable("invalid or truncated TAP handoff"));
                }
                let mut descriptors = Vec::with_capacity(4);
                for message in ancillary.drain() {
                    match message {
                        RecvAncillaryMessage::ScmRights(rights) => descriptors.extend(rights),
                        _ => return Err(Error::unavailable("unexpected TAP ancillary message")),
                    }
                }
                if descriptors.len() != expected {
                    return Err(Error::unavailable("wrong TAP descriptor count"));
                }
                return Ok(descriptors);
            }
        }
    }
}
