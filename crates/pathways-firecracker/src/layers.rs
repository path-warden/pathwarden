use crate::catalog::{verify_contents, VerifiedImage, VerifiedImages};
use pw_errs::{Error, Result};
use pw_pathways::{protected, EffectFence};
use rustix::fs::{mkdirat, openat, renameat, unlinkat, AtFlags, Mode, OFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_RECEIPT: u64 = 65536;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LayerHandle {
    pub allocation: String,
    pub id: String,
    pub generation: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ImageReceipt {
    digest: String,
    size_bytes: u64,
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Allocating,
    Prepared,
    BootIntent,
    Attached,
    Absent,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    version: u32,
    handle: LayerHandle,
    owner: String,
    operation_id: String,
    pathway_id: String,
    phase: Phase,
    pid: Option<u32>,
    process_start: Option<String>,
    cgroup_path: Option<PathBuf>,
    sandbox: Option<crate::sandbox::CleanupReceipt>,
    kernel: Option<ImageReceipt>,
    rootfs: Option<ImageReceipt>,
    /// Version-2 receipts lack the gated network/host-FD ownership invariant.
    #[serde(default)]
    host_owner: Option<ProcessOwner>,
    #[serde(default)]
    directory: Option<crate::sandbox::NamespaceIdentity>,
    #[serde(default)]
    cgroup: Option<crate::sandbox::CgroupIdentity>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProcessOwner {
    pid: u32,
    incarnation: String,
}

impl Ownership {
    fn identity(&self) -> pw_pathways::RecoveryIdentity {
        pw_pathways::RecoveryIdentity {
            runtime: pw_pathways::RuntimeIdentity { owner: self.owner.clone(),
                pathway_id: self.pathway_id.clone(), generation: self.handle.generation.clone() },
            provision_operation_id: self.operation_id.clone(),
        }
    }
}

pub(crate) struct Layers {
    root: File,
    path: PathBuf,
    metadata: Mutex<()>,
}

pub(crate) struct Prepared {
    pub handle: LayerHandle,
    pub kernel: String,
    pub rootfs: String,
}

fn failed(message: &str) -> Error {
    Error::unavailable(message)
}
fn denied(message: &str) -> Error {
    Error::access_denied(message)
}

impl Layers {
    pub fn open(path: &Path) -> Result<Self> {
        if !path.is_absolute()
            || path == Path::new("/")
            || path.components().collect::<PathBuf>().as_os_str() != path.as_os_str()
            || path.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(denied(
                "private image root must be an absolute canonical directory",
            ));
        }
        Ok(Self {
            root: protected::open_directory(path)?,
            path: path.to_path_buf(),
            metadata: Mutex::new(()),
        })
    }

    pub fn prepare(&self, mut images: VerifiedImages, fence: &dyn EffectFence) -> Result<Prepared> {
        let mut allocation = Sha256::new();
        allocation.update((images.operation_id.len() as u64).to_be_bytes());
        allocation.update(images.operation_id.as_bytes());
        allocation.update(images.generation.as_bytes());
        let allocation = format!("{:x}", allocation.finalize());
        let id = format!("fc-{}-{}", uuid::Uuid::new_v4(), &allocation[..16]);
        let handle = LayerHandle {
            allocation,
            id,
            generation: images.generation,
        };
        let mut ownership = Ownership {
            version: 3,
            handle: handle.clone(),
            owner: images.owner,
            operation_id: images.operation_id,
            pathway_id: images.pathway_id,
            phase: Phase::Allocating,
            pid: None,
            process_start: None,
            cgroup_path: None,
            sandbox: None,
            kernel: None,
            rootfs: None,
            host_owner: Some(ProcessOwner { pid: std::process::id(),
                incarnation: process_identity(std::process::id())?
                    .ok_or_else(|| failed("cannot identify runtime host owner"))? }),
            directory: None,
            cgroup: None,
        };
        let directory = {
            let _metadata = self.metadata.lock().map_err(|_| failed("physical metadata lock poisoned"))?;
            fence.check()?;
            self.claim(&ownership)?;
            fence.check()?;
            mkdirat(&self.root, &handle.id, Mode::RWXU)
                .map_err(|_| failed("cannot allocate private image directory"))?;
            self.root.sync_all()
                .map_err(|_| failed("cannot persist private image directory"))?;
            let directory = self.directory(&handle)?;
            let metadata = directory.metadata().map_err(|_| failed("cannot inspect allocation directory"))?;
            ownership.directory = Some(crate::sandbox::NamespaceIdentity {
                device: metadata.dev(), inode: metadata.ino(),
            });
            self.update_locked(&ownership)?;
            directory
        };
        ownership.kernel = Some(copy_image(
            &mut images.kernel,
            &directory,
            "kernel",
            true,
            fence,
        )?);
        ownership.rootfs = Some(copy_image(
            &mut images.rootfs,
            &directory,
            "rootfs",
            false,
            fence,
        )?);
        // Only this empty API directory is writable in the VMM mount namespace. Mounting
        // the allocation directory would expose a writable alias of the pinned kernel.
        mkdirat(&directory, "runtime", Mode::RWXU)
            .map_err(|_| failed("cannot allocate private API directory"))?;
        directory
            .sync_all()
            .map_err(|_| failed("cannot persist private images"))?;
        ownership.phase = Phase::Prepared;
        fence.check()?;
        self.update(&ownership)?;
        Ok(Prepared {
            kernel: self.image_path(&handle, "kernel")?,
            rootfs: self.image_path(&handle, "rootfs")?,
            handle,
        })
    }

    fn image_path(&self, handle: &LayerHandle, name: &str) -> Result<String> {
        self.path
            .join(&handle.id)
            .join(name)
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| failed("private image path is not UTF-8"))
    }

    pub fn socket(&self, handle: &LayerHandle) -> Result<String> {
        self.image_path(handle, "runtime/api.sock")
    }

    pub fn remove_socket(&self, handle: &LayerHandle) -> Result<()> {
        let ownership = self.read(handle)?;
        if ownership.phase == Phase::Allocating { return Ok(()); }
        let Some(allocation) = self.open_allocation(&ownership)? else { return Ok(()); };
        let runtime = match openat(&allocation, "runtime", DIRECTORY, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(_) => return Err(failed("cannot pin private API directory for cleanup")),
        };
        let socket = match openat(&runtime, "api.sock",
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(_) => return Err(failed("cannot inspect private API socket")),
        };
        let metadata = socket.metadata().map_err(|_| failed("cannot inspect private API socket inode"))?;
        if !metadata.file_type().is_socket() || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.nlink() != 1 {
            return Err(denied("private API socket was substituted or shared"));
        }
        match unlinkat(&runtime, "api.sock", AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(_) => return Err(failed("cannot remove owned API socket")),
        }
        runtime.sync_all().map_err(|_| failed("cannot persist API socket absence"))
    }


    pub fn boot_intent(&self, handle: &LayerHandle, cgroup_path: &Path) -> Result<()> {
        let mut ownership = self.read(handle)?;
        if ownership.phase != Phase::Prepared {
            return Err(denied("private images are not available for a new boot"));
        }
        let directory = self.directory(handle)?;
        self.check_image(&directory, "kernel", ownership.kernel.as_ref(), false)?;
        self.check_image(&directory, "rootfs", ownership.rootfs.as_ref(), false)?;
        if !cgroup_path.is_absolute()
            || cgroup_path.file_name().and_then(|name| name.to_str()) != Some(handle.id.as_str())
        {
            return Err(denied("cgroup intent does not match the private allocation"));
        }
        ownership.cgroup_path = Some(cgroup_path.to_owned());
        ownership.phase = Phase::BootIntent;
        self.update(&ownership)
    }

    pub fn cgroup_created(&self, handle: &LayerHandle, cgroup: &crate::sandbox::CgroupIdentity) -> Result<()> {
        let mut ownership = self.read(handle)?;
        if ownership.version != 3 || ownership.phase != Phase::BootIntent
            || ownership.cgroup.is_some() || ownership.cgroup_path.as_ref() != Some(&cgroup.path) {
            return Err(denied("cgroup publication does not match boot intent"));
        }
        ownership.cgroup = Some(cgroup.clone());
        self.update(&ownership)
    }

    pub fn attached(&self, handle: &LayerHandle, receipt: &crate::sandbox::CleanupReceipt) -> Result<()> {
        let mut ownership = self.read(handle)?;
        let pid = receipt.pid;
        let process_start = receipt.process_start.as_str();
        if ownership.phase != Phase::BootIntent || pid == 0
            || ownership.cgroup_path.as_ref() != Some(&receipt.cgroup_path)
        {
            return Err(denied("invalid private image attachment"));
        }
        if ownership.version == 3 && ownership.cgroup.as_ref() != Some(&crate::sandbox::CgroupIdentity {
            path: receipt.cgroup_path.clone(), device: receipt.cgroup_device, inode: receipt.cgroup_inode,
        }) {
            return Err(denied("sandbox does not own the recorded network cgroup"));
        }
        ownership.pid = Some(pid);
        if process_identity(pid)?.as_deref() != Some(process_start) {
            return Err(failed(
                "runtime exited before private image attachment was recorded",
            ));
        }
        ownership.process_start = Some(process_start.to_owned());
        ownership.sandbox = Some(receipt.clone());
        ownership.phase = Phase::Attached;
        self.update(&ownership)
    }



    fn remove_storage(&self, ownership: &Ownership) -> Result<()> {
        let handle = &ownership.handle;
        let directory = self.open_allocation(ownership)?;
        if let Some(directory) = directory {
            if ownership.directory.is_none() && ownership.version == 3 {
                // No file can be created before the directory receipt is committed.
                // At this interrupted mkdir boundary only an empty reserved name is removable.
                if ownership.phase != Phase::Allocating {
                    return Err(denied("allocation directory has no durable identity"));
                }
                unlinkat(&self.root, &handle.id, AtFlags::REMOVEDIR)
                    .map_err(|_| failed("unreceipted allocation directory is not empty"))?;
                self.root.sync_all().map_err(|_| failed("cannot persist empty allocation removal"))?;
                return Ok(());
            }
            for (name, receipt) in [
                ("kernel", ownership.kernel.as_ref()),
                ("rootfs", ownership.rootfs.as_ref()),
            ] {
                let present = if ownership.phase == Phase::Allocating && receipt.is_none() {
                    self.check_partial_image(&directory, name)?
                } else {
                    self.check_image(&directory, name, receipt, true)?
                };
                if present {
                    unlinkat(&directory, name, AtFlags::empty())
                        .map_err(|_| failed("cannot remove owned private image"))?;
                }
            }
            match unlinkat(&directory, "runtime", AtFlags::REMOVEDIR) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(_) => return Err(failed("private API directory is not positively absent")),
            }
            directory
                .sync_all()
                .map_err(|_| failed("cannot persist private image removal"))?;
            // Unknown files, substituted images, or a socket left by a live runtime prevent release.
            unlinkat(&self.root, &handle.id, AtFlags::REMOVEDIR)
                .map_err(|_| failed("private image directory is not positively absent"))?;
        }
        self.root
            .sync_all()
            .map_err(|_| failed("cannot persist private image absence"))?;
        Ok(())
    }

    fn open_allocation(&self, ownership: &Ownership) -> Result<Option<File>> {
        let directory = match openat(&self.root, &ownership.handle.id, DIRECTORY, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(failed("cannot inspect allocation directory")),
        };
        let metadata = directory.metadata().map_err(|_| failed("cannot inspect allocation inode"))?;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o777 != 0o700
            || ownership.directory.as_ref().is_some_and(|expected|
                metadata.dev() != expected.device || metadata.ino() != expected.inode) {
            return Err(denied("allocation directory was substituted or shared"));
        }
        Ok(Some(directory))
    }

    fn check_partial_image(&self, directory: &File, name: &str) -> Result<bool> {
        let file = match openat(directory, name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(false),
            Err(_) => return Err(failed("cannot inspect interrupted private image copy")),
        };
        let metadata = file.metadata().map_err(|_| failed("cannot inspect interrupted copy inode"))?;
        if !metadata.is_file() || metadata.nlink() != 1
            || metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(denied("interrupted image is shared or not a private regular file"));
        }
        Ok(true)
    }

    fn directory(&self, handle: &LayerHandle) -> Result<File> {
        let directory = File::from(
            openat(&self.root, &handle.id, DIRECTORY, Mode::empty())
                .map_err(|_| failed("cannot open private image directory"))?,
        );
        let metadata = directory
            .metadata()
            .map_err(|_| failed("cannot inspect private image directory"))?;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o777 != 0o700
        {
            return Err(denied(
                "private image directory has unsafe ownership or permissions",
            ));
        }
        Ok(directory)
    }

    fn check_image(
        &self,
        directory: &File,
        name: &str,
        receipt: Option<&ImageReceipt>,
        missing_ok: bool,
    ) -> Result<bool> {
        let receipt = receipt.ok_or_else(|| denied("private image has no verified receipt"))?;
        let file = match openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) if missing_ok => return Ok(false),
            Err(_) => return Err(failed("cannot inspect owned private image")),
        };
        let metadata = file
            .metadata()
            .map_err(|_| failed("cannot inspect owned private image descriptor"))?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.dev() != receipt.device
            || metadata.ino() != receipt.inode
            || metadata.len() != receipt.size_bytes
            || metadata.mode() & 0o077 != 0
        {
            return Err(denied("private image was substituted or shared"));
        }
        Ok(true)
    }

    fn receipt_name(handle: &LayerHandle) -> Result<String> {
        if handle.allocation.len() != 64
            || !handle
                .allocation
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || handle.id.len() != 56
            || !handle.id.starts_with("fc-")
            || handle.generation.is_empty()
            || handle.generation.len() > 256
            || !handle
                .id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b'-')
        {
            return Err(denied("invalid private image handle"));
        }
        Ok(format!("{}.ownership.json", handle.allocation))
    }

    fn claim(&self, ownership: &Ownership) -> Result<()> {
        let name = Self::receipt_name(&ownership.handle)?;
        let mut file = File::from(openat(&self.root, &name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::RUSR | Mode::WUSR)
            .map_err(|_| denied("operation generation already owns private images, or ownership cannot be persisted"))?);
        serde_json::to_writer(&mut file, ownership)
            .map_err(|_| failed("cannot write private image ownership"))?;
        file.sync_all()
            .map_err(|_| failed("cannot persist private image ownership"))?;
        self.root
            .sync_all()
            .map_err(|_| failed("cannot persist private image ownership directory"))
    }

    fn read(&self, handle: &LayerHandle) -> Result<Ownership> {
        let ownership = self.read_allocation(&handle.allocation)?;
        if ownership.handle != *handle { return Err(denied("private image ownership mismatch")); }
        Ok(ownership)
    }

    fn read_allocation(&self, allocation: &str) -> Result<Ownership> {
        self.read_receipt(allocation).map(|(ownership, _)| ownership)
    }

    fn read_receipt(&self, allocation: &str) -> Result<(Ownership, Vec<u8>)> {
        if allocation.len() != 64 || !allocation.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
            return Err(denied("invalid allocation receipt identity"));
        }
        let name = format!("{allocation}.ownership.json");
        let file = File::from(
            openat(
                &self.root,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|_| denied("private image ownership is unavailable"))?,
        );
        let metadata = file
            .metadata()
            .map_err(|_| denied("cannot inspect private image ownership"))?;
        if !metadata.is_file()
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.nlink() != 1
            || metadata.mode() & 0o777 != 0o600
            || metadata.len() > MAX_RECEIPT
        {
            return Err(denied("unsafe private image ownership receipt"));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_RECEIPT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| denied("cannot read private image ownership"))?;
        if bytes.len() as u64 > MAX_RECEIPT {
            return Err(denied("private image ownership receipt is too large"));
        }
        let ownership: Ownership = serde_json::from_slice(&bytes)
            .map_err(|_| denied("invalid private image ownership receipt"))?;
        if !matches!(ownership.version, 2 | 3) || ownership.handle.allocation != allocation {
            return Err(denied("private image ownership mismatch"));
        }
        Self::receipt_name(&ownership.handle)?;
        ownership.identity().validate()?;
        let mut expected = Sha256::new();
        expected.update((ownership.operation_id.len() as u64).to_be_bytes());
        expected.update(ownership.operation_id.as_bytes());
        expected.update(ownership.handle.generation.as_bytes());
        if format!("{:x}", expected.finalize()) != allocation
            || !ownership.handle.id.ends_with(&allocation[..16]) {
            return Err(denied("allocation hash does not bind the recorded operation and generation"));
        }
        Ok((ownership, bytes))
    }

    fn update(&self, ownership: &Ownership) -> Result<()> {
        let _metadata = self.metadata.lock().map_err(|_| failed("physical metadata lock poisoned"))?;
        self.update_locked(ownership)
    }

    fn update_locked(&self, ownership: &Ownership) -> Result<()> {
        let name = Self::receipt_name(&ownership.handle)?;
        let temporary = format!("{}.{}.tmp", name, uuid::Uuid::new_v4());
        let mut file = File::from(
            openat(
                &self.root,
                &temporary,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| failed("cannot prepare private image ownership update"))?,
        );
        serde_json::to_writer(&mut file, ownership)
            .map_err(|_| failed("cannot write private image ownership update"))?;
        file.sync_all()
            .map_err(|_| failed("cannot persist private image ownership update"))?;
        renameat(&self.root, &temporary, &self.root, &name)
            .map_err(|_| failed("cannot publish private image ownership update"))?;
        self.root
            .sync_all()
            .map_err(|_| failed("cannot persist private image ownership publication"))
    }
    pub(crate) fn inventory(
        &self,
        cursor: Option<&str>,
        live: impl Fn(&pw_pathways::RecoveryIdentity) -> bool,
    ) -> Result<pw_pathways::InventoryPage> {
        use pw_pathways::{InventoryEntry, InventoryPage, InventoryState, recovery::INVENTORY_PAGE_SIZE};
        use std::collections::{BTreeMap, BTreeSet};
        let _metadata = self.metadata.lock().map_err(|_| failed("physical metadata lock poisoned"))?;
        if cursor.is_some_and(|value| value.is_empty() || value.len() > 512 || !value.is_ascii()) {
            return Err(denied("invalid physical inventory cursor"));
        }
        let mut unknown = BTreeSet::new();
        let mut overflow = false;
        for entry in rustix::fs::Dir::read_from(&self.root).map_err(|_| failed("cannot open physical inventory"))? {
            let entry = entry.map_err(|_| failed("cannot enumerate physical inventory"))?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." || name.ends_with(b".ownership.json") { continue; }
            if unknown.len() < 4096 { unknown.insert(name.to_vec()); } else { overflow = true; }
        }
        // Retain at most one page plus its continuation, independent of receipt history.
        let mut entries = BTreeMap::new();
        let mut offer = |entry: InventoryEntry| {
            if cursor.is_none_or(|cursor| entry.resource_id.as_str() > cursor) {
                entries.insert(entry.resource_id.clone(), entry);
                if entries.len() > INVENTORY_PAGE_SIZE + 1 { entries.pop_last(); }
            }
        };
        let quarantine = |name: &[u8], reason: &str| InventoryEntry {
            resource_id: format!("quarantine:{:x}", Sha256::digest(name)),
            identity: None, previous_host: None,
            state: InventoryState::Quarantined { reason: reason.to_owned() },
        };
        let mut recovery_required = overflow;
        for entry in rustix::fs::Dir::read_from(&self.root).map_err(|_| failed("cannot reopen physical inventory"))? {
            let entry = entry.map_err(|_| failed("cannot enumerate physical receipts"))?;
            let name = entry.file_name().to_bytes();
            if !name.ends_with(b".ownership.json") { continue; }
            let allocation = std::str::from_utf8(name).ok()
                .and_then(|name| name.strip_suffix(".ownership.json"));
            let ownership = allocation.ok_or_else(|| denied("invalid receipt name"))
                .and_then(|allocation| self.read_allocation(allocation));
            match ownership {
                Ok(ownership) => {
                    unknown.remove(ownership.handle.id.as_bytes());
                    let identity = ownership.identity();
                    let state = match self.open_allocation(&ownership) {
                        Err(_) => InventoryState::Quarantined { reason: "allocation directory cannot be authenticated".to_owned() },
                        Ok(Some(_)) if ownership.phase == Phase::Absent =>
                            InventoryState::Quarantined { reason: "absent receipt still has an allocation directory".to_owned() },
                        Ok(_) if ownership.phase == Phase::Absent => InventoryState::Absent,
                        Ok(_) if ownership.version != 3 || ownership.host_owner.is_none() =>
                            InventoryState::Quarantined { reason: "legacy receipt lacks aggregate namespace ownership".to_owned() },
                        Ok(_) if live(&identity) => InventoryState::Live,
                        Ok(_) => InventoryState::Present,
                    };
                    recovery_required |= matches!(state, InventoryState::Quarantined { .. })
                        || matches!(state, InventoryState::Present);
                    offer(InventoryEntry { resource_id: ownership.handle.allocation,
                        identity: Some(identity), previous_host: None, state });
                }
                Err(_) => {
                    recovery_required = true;
                    offer(quarantine(name, "malformed, unsafe, or unreadable ownership receipt"));
                }
            }
        }
        for name in unknown {
            recovery_required = true;
            offer(quarantine(&name, "unattributed physical allocation or interrupted metadata"));
        }
        if overflow { offer(quarantine(b"inventory-overflow", "physical inventory exceeds bounded unattributed-entry capacity")); }
        let next = if entries.len() > INVENTORY_PAGE_SIZE {
            entries.pop_last();
            entries.last_key_value().map(|(key, _)| key.clone())
        } else { None };
        let page = InventoryPage { entries: entries.into_values().collect(), next, recovery_required };
        page.validate()?;
        Ok(page)
    }

    pub(crate) fn validate_recovery(&self, request: &pw_pathways::RecoveryRequest) -> Result<()> {
        request.validate()?;
        if self.read_allocation(&request.resource_id)?.identity() != request.identity {
            return Err(denied("recovery request does not own this exact physical receipt"));
        }
        Ok(())
    }

    pub(crate) fn absence_proof(&self, request: &pw_pathways::RecoveryRequest) -> Result<pw_pathways::AbsenceProof> {
        let (ownership, bytes) = self.read_receipt(&request.resource_id)?;
        if ownership.identity() != request.identity || ownership.phase != Phase::Absent
            || self.open_allocation(&ownership)?.is_some() {
            return Err(denied("physical absence is not durably established for this request"));
        }
        let proof = pw_pathways::AbsenceProof { request: request.clone(),
            receipt_sha256: format!("{:x}", Sha256::digest(bytes)) };
        proof.validate_for(request)?;
        Ok(proof)
    }

    pub(crate) async fn recovery_cleanup(
        &self, request: &pw_pathways::RecoveryRequest, fence: &dyn EffectFence,
    ) -> Result<pw_pathways::AbsenceProof> {
        self.validate_recovery(request)?;
        let ownership = self.read_allocation(&request.resource_id)?;
        if ownership.phase == Phase::Absent { return self.absence_proof(request); }
        if ownership.version != 3 {
            return Err(denied("legacy ownership cannot prove network and namespace absence"));
        }
        let owner = ownership.host_owner.as_ref().ok_or_else(|| denied("physical receipt lacks host FD ownership"))?;
        if owner.pid == 0 || owner.incarnation.is_empty()
            || process_identity(owner.pid)?.as_deref() == Some(owner.incarnation.as_str()) {
            return Err(failed("previous host may still own namespace or egress descriptors"));
        }
        // All helper/init/VMM descendants inherit this cgroup before either startup gate
        // opens. The dead original host and an empty removed group exhaust namespace,
        // TAP, API, and packet-engine descriptor owners; VMM death alone does not.
        fence.check()?;
        self.cleanup_proven_owners(ownership).await?;
        self.absence_proof(request)
    }

    /// Only the retained autonomous driver calls this after joining every owner.
    /// Unlike reopened recovery, that join proves closure of this live host's FDs.
    pub(crate) async fn release_joined(&self, handle: &LayerHandle) -> Result<()> {
        let ownership = self.read(handle)?;
        let owner = ownership.host_owner.as_ref().ok_or_else(|| denied("joined receipt lacks host ownership"))?;
        if ownership.version != 3 || owner.pid != std::process::id()
            || process_identity(owner.pid)?.as_deref() != Some(owner.incarnation.as_str()) {
            return Err(denied("joined cleanup does not own this host incarnation"));
        }
        self.cleanup_proven_owners(ownership).await
    }

    async fn cleanup_proven_owners(&self, mut ownership: Ownership) -> Result<()> {
        if ownership.phase == Phase::Absent {
            return if self.open_allocation(&ownership)?.is_none() { Ok(()) }
                else { Err(denied("absent receipt still has allocated storage")) };
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
        match (&ownership.cgroup, &ownership.cgroup_path) {
            (Some(cgroup), Some(path)) if cgroup.path == *path =>
                crate::sandbox::recover_cgroup(cgroup, deadline).await?,
            (None, Some(path)) if ownership.phase == Phase::BootIntent =>
                crate::sandbox::recover_empty_intent(path)?,
            (None, None) if matches!(ownership.phase, Phase::Allocating | Phase::Prepared) => {}
            _ => return Err(denied("physical receipt lacks exact pre-effect cgroup ownership")),
        }
        if let (Some(pid), Some(incarnation)) = (ownership.pid, ownership.process_start.as_deref()) {
            if process_identity(pid)?.as_deref() == Some(incarnation) {
                return Err(failed("recorded runtime process has not been reaped"));
            }
        }
        let _metadata = self.metadata.lock().map_err(|_| failed("physical metadata lock poisoned"))?;
        self.remove_socket(&ownership.handle)?;
        self.remove_storage(&ownership)?;
        ownership.phase = Phase::Absent;
        self.update_locked(&ownership)
    }
}

/// Kernel boot identity plus process start ticks distinguish PID reuse and host restart. Only an
/// explicit missing process or a different incarnation proves the recorded process is gone.
pub(crate) fn process_identity(pid: u32) -> Result<Option<String>> {
    if pid == 0 {
        return Err(denied("invalid runtime process id"));
    }
    let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(failed("cannot establish runtime process identity")),
    };
    let (_, fields) = stat
        .rsplit_once(") ")
        .ok_or_else(|| failed("invalid runtime process identity"))?;
    let ticks = fields
        .split_whitespace()
        .nth(19)
        .ok_or_else(|| failed("missing runtime process start time"))?;
    if ticks.is_empty() || !ticks.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(failed("invalid runtime process start time"));
    }
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| failed("cannot establish host boot identity"))?;
    Ok(Some(format!("{}:{ticks}", boot.trim())))
}

fn copy_image(
    source: &mut VerifiedImage,
    directory: &File,
    name: &str,
    readonly: bool,
    fence: &dyn EffectFence,
) -> Result<ImageReceipt> {
    fence.check()?;
    let mut destination = File::from(
        openat(
            directory,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| failed("cannot allocate exclusive private image"))?,
    );
    fence.check()?;
    if rustix::fs::ioctl_ficlone(&destination, &source.file).is_err() {
        destination
            .set_len(0)
            .map_err(|_| failed("cannot reset private image before sparse copy"))?;
        source
            .file
            .seek(SeekFrom::Start(0))
            .map_err(|_| failed("cannot rewind base image"))?;
        let mut remaining = source.size_bytes;
        let mut buffer = [0u8; 65536];
        while remaining > 0 {
            fence.check()?;
            let want = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| failed("private image length overflow"))?;
            let count = source
                .file
                .read(&mut buffer[..want])
                .map_err(|_| failed("cannot read immutable base image"))?;
            if count == 0 {
                return Err(denied("base image truncated during private copy"));
            }
            fence.check()?;
            if buffer[..count].iter().all(|byte| *byte == 0) {
                destination
                    .seek(SeekFrom::Current(count as i64))
                    .map_err(|_| failed("cannot create sparse private image"))?;
            } else {
                destination
                    .write_all(&buffer[..count])
                    .map_err(|_| failed("cannot copy private image blocks"))?;
            }
            remaining -= count as u64;
        }
        fence.check()?;
        destination
            .set_len(source.size_bytes)
            .map_err(|_| failed("cannot finalize private image length"))?;
    }
    verify_contents(&mut destination, &source.digest, source.size_bytes)?;
    fence.check()?;
    if readonly {
        destination
            .set_permissions(std::fs::Permissions::from_mode(0o400))
            .map_err(|_| failed("cannot protect private kernel"))?;
    }
    destination
        .sync_all()
        .map_err(|_| failed("cannot persist verified private image"))?;
    let metadata = destination
        .metadata()
        .map_err(|_| failed("cannot inspect verified private image"))?;
    let base = source
        .file
        .metadata()
        .map_err(|_| failed("cannot inspect immutable base descriptor"))?;
    if metadata.nlink() != 1 || metadata.dev() == base.dev() && metadata.ino() == base.ino() {
        return Err(denied("private image shares the base inode"));
    }
    Ok(ImageReceipt {
        digest: source.digest.clone(),
        size_bytes: source.size_bytes,
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}
