use crate::{EgressPolicySnapshot, PathwaySpec, Placement, VmHandle};
use pw_audit::ReleaseRef;
use pw_errs::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{self, Write};

/// The exact runtime action and arguments authorized by an audit release.
pub enum RuntimeScope<'a> {
    Provision(&'a PathwaySpec, &'a Placement, &'a EgressPolicySnapshot),
    UpdateEgress(&'a VmHandle, &'a str, &'a EgressPolicySnapshot),
    Start(&'a VmHandle),
    WaitReady(&'a VmHandle),
    ConnectInfo(&'a VmHandle),
    Status(&'a VmHandle),
}

struct HashWriter(Sha256);
impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_part(writer: &mut HashWriter, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(writer, value)
        .map_err(|e| Error::internal(format!("scope fingerprint: {e}")))
}

impl RuntimeScope<'_> {
    /// Hash the domain, action arguments (including injected identity), and exact release reference.
    /// Serialization is streamed directly into the digest and never materializes secret payloads.
    pub fn fingerprint(&self, release: &ReleaseRef) -> Result<String> {
        let mut writer = HashWriter(Sha256::new());
        writer.0.update(b"pathwarden/runtime-scope/v1\0");
        match self {
            Self::Provision(spec, placement, snapshot) => {
                write_part(&mut writer, &"provision")?;
                write_part(&mut writer, spec)?;
                write_part(&mut writer, placement)?;
                write_part(&mut writer, snapshot)?;
            }
            Self::UpdateEgress(handle, expected, snapshot) => {
                write_part(&mut writer, &"update_egress")?;
                write_part(&mut writer, handle)?;
                write_part(&mut writer, expected)?;
                write_part(&mut writer, snapshot)?;
            }
            Self::Start(handle) => {
                write_part(&mut writer, &"start")?;
                write_part(&mut writer, handle)?;
            }
            Self::WaitReady(handle) => {
                write_part(&mut writer, &"wait_ready")?;
                write_part(&mut writer, handle)?;
            }
            Self::ConnectInfo(handle) => {
                write_part(&mut writer, &"connect_info")?;
                write_part(&mut writer, handle)?;
            }
            Self::Status(handle) => {
                write_part(&mut writer, &"status")?;
                write_part(&mut writer, handle)?;
            }
        }
        write_part(&mut writer, release)?;
        Ok(format!("{:x}", writer.0.finalize()))
    }
}
