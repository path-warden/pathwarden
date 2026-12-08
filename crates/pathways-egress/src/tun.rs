//! Owned, non-blocking TAP queue adapter.
//!
//! The queue is created by the namespace helper and transferred with `SCM_RIGHTS`.
//! This module deliberately does not create interfaces or alter host networking.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;

use async_io::Async;

/// A single TAP queue.  Each read and write is one complete Ethernet frame.
pub struct Tap {
    io: Async<File>,
}

impl std::fmt::Debug for Tap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tap").finish_non_exhaustive()
    }
}

impl Tap {
    /// Adopt a queue descriptor received from the namespace helper.
    ///
    /// Packet information must be disabled (`IFF_NO_PI`). Adoption sets non-blocking mode.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        let file = File::from(fd);
        let flags = rustix::fs::fcntl_getfl(&file)?;
        rustix::fs::fcntl_setfl(&file, flags | rustix::fs::OFlags::NONBLOCK)?;
        Async::new(file).map(|io| Self { io })
    }

    /// Read one frame, clearing readiness only after the kernel reports WouldBlock.
    pub async fn read_frame(&self, frame: &mut [u8]) -> io::Result<usize> {
        self.io.read_with(|file| {
            let mut file = file;
            file.read(&mut *frame)
        }).await
    }

    /// Write one complete frame. Partial writes are treated as an error: TAP
    /// writes are packet operations, and splitting one packet is unsafe.
    pub async fn write_frame(&self, frame: &[u8]) -> io::Result<()> {
        self.write_checked(frame, || Ok(())).await
    }

    /// Keep the caller's ownership lock through the nonblocking syscall. Revocation and
    /// adapter destruction cannot acknowledge stop while a checked write is still running.
    pub(crate) async fn write_checked<F, G>(&self, frame: &[u8], acquire: F) -> io::Result<()>
    where F: Fn() -> io::Result<G> {
        if frame.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty TAP frame"));
        }
        self.io.write_with(|file| {
            let _ownership = acquire()?;
            let mut file = file;
            match file.write(frame) {
                Ok(n) if n == frame.len() => Ok(()),
                Ok(n) => Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("partial TAP frame write: {n}/{}", frame.len()),
                )),
                Err(e) => Err(e),
            }
        }).await
    }
}

