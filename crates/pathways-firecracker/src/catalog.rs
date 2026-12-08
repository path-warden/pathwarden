//! Operator-signed image resolution. Verified descriptors, not catalog pathnames, leave this module.
use pw_errs::{Error, Result};
use pw_pathways::{protected, ImageSource, PathwaySpec};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Protected host-side catalog inputs. No catalog files or keys are supplied by a provision caller.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    pub root: PathBuf,
    pub manifest: PathBuf,
    pub signature: PathBuf,
    pub trusted_key: PathBuf,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ImageKind {
    Kernel,
    Rootfs,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Image {
    pub kind: ImageKind,
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImagePair {
    pub kernel: String,
    pub rootfs: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub version: u32,
    pub catalog_root: PathBuf,
    pub policy_revision: String,
    pub images: BTreeMap<String, Image>,
    pub owners: BTreeMap<String, BTreeSet<ImagePair>>,
}

pub(crate) struct Catalog {
    root: File,
    manifest: Manifest,
}

pub(crate) struct VerifiedImage {
    pub file: File,
    pub digest: String,
    pub size_bytes: u64,
}

pub(crate) struct VerifiedImages {
    pub owner: String,
    pub operation_id: String,
    pub generation: String,
    pub pathway_id: String,
    pub kernel: VerifiedImage,
    pub rootfs: VerifiedImage,
}

fn denied(message: &str) -> Error {
    Error::access_denied(message)
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

fn canonical_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
        && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
}

impl Catalog {
    pub fn load(config: &CatalogConfig) -> Result<Self> {
        if !config.root.is_absolute()
            || config.root == Path::new("/")
            || config.root.components().collect::<PathBuf>().as_os_str() != config.root.as_os_str()
            || config.root.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(denied(
                "catalog root must be an absolute canonical directory",
            ));
        }
        let bytes = protected::read_file(&config.manifest)?;
        let signature = String::from_utf8(protected::read_file(&config.signature)?)
            .map_err(|_| denied("catalog signature is not UTF-8"))?;
        let key = String::from_utf8(protected::read_file(&config.trusted_key)?)
            .map_err(|_| denied("catalog signing key is not UTF-8"))?;
        pw_upgrade::verify_artifact(&[key], &bytes, signature.trim())?;
        let manifest: Manifest =
            serde_json::from_slice(&bytes).map_err(|_| denied("invalid catalog manifest"))?;
        if manifest.version != 1
            || manifest.catalog_root != config.root
            || manifest.policy_revision.is_empty()
            || manifest.policy_revision.len() > 128
            || manifest.images.is_empty()
            || manifest.owners.is_empty()
        {
            return Err(denied("invalid catalog authority"));
        }
        let mut paths = BTreeSet::new();
        for (digest, image) in &manifest.images {
            if !valid_digest(digest)
                || !canonical_relative(&image.path)
                || image.size_bytes == 0
                || !paths.insert(&image.path)
            {
                return Err(denied("invalid or shared catalog image mapping"));
            }
        }
        for (owner, pairs) in &manifest.owners {
            if owner.is_empty() || owner.len() > 256 || owner.contains('\0') || pairs.is_empty() {
                return Err(denied("invalid catalog owner grant"));
            }
            for pair in pairs {
                if !manifest
                    .images
                    .get(&pair.kernel)
                    .is_some_and(|image| image.kind == ImageKind::Kernel)
                    || !manifest
                        .images
                        .get(&pair.rootfs)
                        .is_some_and(|image| image.kind == ImageKind::Rootfs)
                {
                    return Err(denied(
                        "catalog owner grant references an invalid image pair",
                    ));
                }
            }
        }
        let root = protected::open_directory(&config.root)?;
        if root
            .metadata()
            .map_err(|_| denied("cannot inspect catalog root"))?
            .mode()
            & 0o222
            != 0
        {
            return Err(denied("catalog root is not immutable"));
        }
        Ok(Self { root, manifest })
    }

    /// The Root overwrites injected identity before hashing the exact provision scope into an audit
    /// release. The host verifies that scope before calling the local adapter. Certificate decoding
    /// here selects that authenticated owner's catalog grant; it is not certificate authentication.
    pub fn verify(&self, spec: &PathwaySpec) -> Result<VerifiedImages> {
        let ImageSource::KernelRootfs { kernel, rootfs } = &spec.image else {
            return Err(denied(
                "Firecracker requires catalog kernel/rootfs references",
            ));
        };
        if !valid_digest(kernel) || !valid_digest(rootfs) {
            return Err(denied("arbitrary image paths are forbidden"));
        }
        let identity = spec
            .identity
            .as_ref()
            .ok_or_else(|| denied("catalog admission requires Root-injected identity"))?;
        for value in [
            &identity.operation_id,
            &identity.generation,
            &identity.pathway_id,
        ] {
            if value.is_empty() || value.len() > 256 || value.contains('\0') {
                return Err(denied("invalid image allocation ownership"));
            }
        }
        if identity.cert_pem.len() > 65536 {
            return Err(denied("image owner certificate is too large"));
        }
        let mut pem = identity.cert_pem.as_bytes();
        let certificate = rustls_pemfile::certs(&mut pem)
            .next()
            .transpose()
            .map_err(|_| denied("invalid image owner certificate"))?
            .ok_or_else(|| denied("missing image owner certificate"))?;
        let certificate = pw_identity::parse_cert_der(certificate.as_ref())?;
        if certificate.is_expired(SystemTime::now()) {
            return Err(denied("expired image owner certificate"));
        }
        let owner = certificate.identity.username;
        let pair = ImagePair {
            kernel: kernel.clone(),
            rootfs: rootfs.clone(),
        };
        if !self
            .manifest
            .owners
            .get(&owner)
            .is_some_and(|pairs| pairs.contains(&pair))
        {
            return Err(denied("image pair is not authorized for this owner"));
        }
        let kernel_image = self
            .manifest
            .images
            .get(kernel)
            .ok_or_else(|| denied("unknown kernel digest"))?;
        let rootfs_image = self
            .manifest
            .images
            .get(rootfs)
            .ok_or_else(|| denied("unknown rootfs digest"))?;
        // disk_mib is the total storage reservation, not a promise to resize the guest filesystem.
        // Charge both immutable bases and both private copies, even if reflinks initially share blocks.
        let needed = kernel_image
            .size_bytes
            .checked_add(rootfs_image.size_bytes)
            .and_then(|n| n.checked_mul(2))
            .ok_or_else(|| denied("image storage accounting overflow"))?;
        let reserved = u64::from(spec.disk_mib)
            .checked_mul(1024 * 1024)
            .ok_or_else(|| denied("disk reservation overflow"))?;
        if needed > reserved {
            return Err(denied(
                "image bases and private copies exceed disk reservation",
            ));
        }
        let kernel = self.open(kernel, kernel_image)?;
        let rootfs = self.open(rootfs, rootfs_image)?;
        let kernel_metadata = kernel
            .file
            .metadata()
            .map_err(|_| denied("cannot inspect verified kernel"))?;
        let rootfs_metadata = rootfs
            .file
            .metadata()
            .map_err(|_| denied("cannot inspect verified rootfs"))?;
        if kernel_metadata.ino() == rootfs_metadata.ino()
            && kernel_metadata.dev() == rootfs_metadata.dev()
        {
            return Err(denied("kernel and rootfs share an inode"));
        }
        Ok(VerifiedImages {
            owner,
            operation_id: identity.operation_id.clone(),
            generation: identity.generation.clone(),
            pathway_id: identity.pathway_id.clone(),
            kernel,
            rootfs,
        })
    }

    fn open(&self, digest: &str, image: &Image) -> Result<VerifiedImage> {
        let mut file = protected::open_immutable_at(&self.root, &image.path)?;
        verify_contents(&mut file, digest, image.size_bytes)?;
        Ok(VerifiedImage {
            file,
            digest: digest.to_owned(),
            size_bytes: image.size_bytes,
        })
    }
}

/// Hash exactly the admitted length, reject growth/truncation and metadata changes, and rewind the
/// pinned descriptor for the copy. Copy verification repeats this check on the destination.
pub(crate) fn verify_contents(file: &mut File, expected: &str, length: u64) -> Result<()> {
    let before = file
        .metadata()
        .map_err(|_| denied("cannot inspect image descriptor"))?;
    if !before.is_file() || before.len() != length || length == 0 {
        return Err(denied("image size or type mismatch"));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| denied("cannot rewind image"))?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut remaining = length;
    while remaining != 0 {
        let want = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| denied("image length overflow"))?;
        let count = file
            .read(&mut buffer[..want])
            .map_err(|_| denied("cannot read image descriptor"))?;
        if count == 0 {
            return Err(denied("image truncated during verification"));
        }
        hash.update(&buffer[..count]);
        remaining -= count as u64;
    }
    if file
        .read(&mut buffer[..1])
        .map_err(|_| denied("cannot check image length"))?
        != 0
    {
        return Err(denied("image grew during verification"));
    }
    let after = file
        .metadata()
        .map_err(|_| denied("cannot recheck image descriptor"))?;
    if before.len() != after.len()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || expected != format!("sha256:{:x}", hash.finalize())
    {
        return Err(denied("image digest or descriptor stability mismatch"));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| denied("cannot rewind verified image"))?;
    Ok(())
}
