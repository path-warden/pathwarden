//! Own a dedicated process group (or PTY session) until its children have stopped and been reaped.

use pw_errs::{Error, Result};
use rustix::process::{Pid, PidfdFlags, Signal, WaitId, WaitidOptions};
use std::os::fd::AsFd;
use tokio::process::Child;
use tokio::signal::unix::{signal, SignalKind};
use tokio_util::sync::CancellationToken;

pub(crate) struct ProcessGroup {
    child: Child,
    pid: Pid,
    changed: tokio::signal::unix::Signal,
    reaped: bool,
}

impl ProcessGroup {
    /// Register before spawning. Adopt orphaned grandchildren so cleanup can reap them rather than
    /// trusting the host's init process to do so. All waits below address only our owned identities.
    pub(crate) fn notifications() -> Result<tokio::signal::unix::Signal> {
        static SUBREAPER: std::sync::OnceLock<std::result::Result<(), rustix::io::Errno>> =
            std::sync::OnceLock::new();
        (*SUBREAPER
            .get_or_init(|| rustix::process::set_child_subreaper(Some(rustix::process::getpid()))))
        .map_err(Error::unavailable)?;
        signal(SignalKind::child()).map_err(Error::unavailable)
    }

    /// Retain the leader PID, which becomes the dedicated SID/PGID before user code starts.
    /// Spawn can return before setsid; cancellation must also handle that pre-transition window.
    pub(crate) fn new(child: Child, changed: tokio::signal::unix::Signal) -> Result<Self> {
        let pid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw)
            .ok_or_else(|| Error::unavailable("SSH child has no owned process identity"))?;
        Ok(Self {
            child,
            pid,
            changed,
            reaped: false,
        })
    }

    pub(crate) async fn wait(
        mut self,
        cancel: CancellationToken,
    ) -> Result<std::process::ExitStatus> {
        loop {
            // Do not reap yet: the leader pins its PGID/SID while subordinate jobs are stopped.
            match rustix::process::waitid(
                WaitId::Pid(self.pid),
                WaitidOptions::EXITED | WaitidOptions::NOHANG | WaitidOptions::NOWAIT,
            ) {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => {
                    if error == rustix::io::Errno::CHILD {
                        self.reaped = true;
                    }
                    return Err(Error::unavailable(format!(
                        "SSH child ownership lost: {error}"
                    )));
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                notification = self.changed.recv() => {
                    if notification.is_none() { return Err(Error::unavailable("SSH child monitor exited")); }
                }
            }
        }
        // Stop the retained direct child first: before setsid() completes, the wrapper
        // can still be in the daemon's session and must not be mistaken for an owned group.
        match rustix::process::kill_process(self.pid, Signal::Kill) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(error) => {
                return Err(Error::unavailable(format!(
                    "SSH child stop failed: {error}"
                )))
            }
        }
        if self.owns_group() {
            match rustix::process::kill_process_group(self.pid, Signal::Kill) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(error) => {
                    return Err(Error::unavailable(format!(
                        "SSH group stop failed: {error}"
                    )))
                }
            }
        }
        // Interactive shells create job-control process groups. Their SID, not merely the shell's
        // PGID, is the ownership boundary. Keep the leader unreaped until every member is gone.
        while self.stop_members()? {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let status = self.child.wait().await.map_err(Error::unavailable)?;
        self.reaped = true;
        Ok(status)
    }

    fn stop_members(&self) -> Result<bool> {
        let mut remaining = false;
        let mut stat = Vec::new();
        for entry in std::fs::read_dir("/proc").map_err(Error::unavailable)? {
            let entry = entry.map_err(Error::unavailable)?;
            let Some(raw) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
            else {
                continue;
            };
            let Some(pid) = Pid::from_raw(raw) else {
                continue;
            };
            if pid == self.pid || !self.contains(pid, &mut stat)? {
                continue;
            }
            let fd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::SRCH) => continue,
                Err(error) => return Err(Error::unavailable(error)),
            };
            // Recheck after opening the stable handle: PID reuse cannot redirect the signal. If an
            // old handle has exited while a new member reused its PID, the next scan finds it.
            if !self.contains(pid, &mut stat)? {
                continue;
            }
            remaining = true;
            match rustix::process::pidfd_send_signal(&fd, Signal::Kill) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(error) => return Err(Error::unavailable(error)),
            }
            match rustix::process::waitid(
                WaitId::PidFd(fd.as_fd()),
                WaitidOptions::EXITED | WaitidOptions::NOHANG,
            ) {
                Ok(_) | Err(rustix::io::Errno::CHILD | rustix::io::Errno::INTR) => {}
                Err(error) => return Err(Error::unavailable(error)),
            }
        }
        Ok(remaining)
    }

    fn owns_group(&self) -> bool {
        rustix::process::getpgid(Some(self.pid)).is_ok_and(|pgid| pgid == self.pid)
    }

    fn contains(&self, pid: Pid, stat: &mut Vec<u8>) -> Result<bool> {
        use std::io::Read;
        let mut file = match std::fs::File::open(format!("/proc/{}/stat", pid.as_raw_nonzero())) {
            Ok(file) => file,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) =>
            {
                return Ok(false)
            }
            Err(error) => return Err(Error::unavailable(error)),
        };
        stat.clear();
        match file.read_to_end(stat) {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) => {
                return Ok(false)
            }
            Err(error) => return Err(Error::unavailable(error)),
        }
        let name_end = stat
            .iter()
            .rposition(|byte| *byte == b')')
            .ok_or_else(|| Error::unavailable("malformed process ownership record"))?;
        let fields = std::str::from_utf8(&stat[name_end + 1..]).map_err(Error::unavailable)?;
        let identity = fields
            .split_whitespace()
            .nth(3)
            .and_then(|value| value.parse::<i32>().ok())
            .ok_or_else(|| Error::unavailable("missing process ownership identity"))?;
        Ok(identity == self.pid.as_raw_nonzero().get())
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if !self.reaped {
            if let Err(error) = rustix::process::kill_process(self.pid, Signal::Kill) {
                if error != rustix::io::Errno::SRCH {
                    tracing::error!(%error, "SSH child cancellation failed");
                }
            }
            if self.owns_group() {
                if let Err(error) = rustix::process::kill_process_group(self.pid, Signal::Kill) {
                    if error != rustix::io::Errno::SRCH {
                        tracing::error!(%error, "SSH group cancellation failed");
                    }
                }
            }
            if let Err(error) = self.stop_members() {
                tracing::error!(%error, "SSH descendant stop remains unproven");
            }
            if let Err(error) = self.child.start_kill() {
                tracing::warn!(%error, "SSH child cancellation failed");
            }
        }
    }
}
