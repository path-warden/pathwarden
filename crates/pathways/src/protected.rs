//! Descriptor-based access to operator-owned authority inputs and immutable catalog files.
//!
//! Qualification and image admission share this traversal: no symlinks, writable untrusted
//! ancestors, device/FIFO reads, or stat/open substitution. Callers retain the opened descriptor.
use pw_errs::{Error, Result};
use rustix::fs::{open, openat, Mode, OFlags};
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const MAX_FILE: u64 = 1024 * 1024;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn denied(message: &str) -> Error {
    Error::access_denied(message)
}

fn check(metadata: &Metadata, directory: bool, immutable: bool) -> Result<()> {
    if (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
        || (metadata.uid() != 0 && metadata.uid() != rustix::process::geteuid().as_raw())
        || metadata.mode() & 0o022 != 0
        || (immutable && metadata.mode() & 0o222 != 0)
        || (immutable && !directory && metadata.nlink() != 1)
    {
        return Err(denied(
            "protected path has unsafe type, ownership, links, or permissions",
        ));
    }
    Ok(())
}

fn descend(
    mut directory: File,
    relative: &Path,
    leaf_directory: bool,
    immutable: bool,
) -> Result<File> {
    check(
        &directory
            .metadata()
            .map_err(|_| denied("cannot inspect protected directory"))?,
        true,
        immutable,
    )?;
    if relative.is_absolute()
        || relative.components().collect::<PathBuf>().as_os_str() != relative.as_os_str()
    {
        return Err(denied("noncanonical protected path"));
    }
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(denied("noncanonical protected path"));
        };
        let is_directory = components.peek().is_some() || leaf_directory;
        let flags = if is_directory {
            DIRECTORY
        } else {
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK
        };
        let file = File::from(
            openat(&directory, name, flags, Mode::empty())
                .map_err(|_| denied("cannot securely open protected input"))?,
        );
        check(
            &file
                .metadata()
                .map_err(|_| denied("cannot inspect protected input"))?,
            is_directory,
            immutable,
        )?;
        directory = file;
    }
    if !leaf_directory && relative.as_os_str().is_empty() {
        return Err(denied("protected input is a directory"));
    }
    Ok(directory)
}

fn absolute(path: &Path, directory: bool) -> Result<File> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| denied("cannot resolve protected directory"))?
            .join(path)
    };
    let relative = path
        .strip_prefix("/")
        .map_err(|_| denied("protected path is not absolute"))?;
    let root = File::from(
        open("/", DIRECTORY, Mode::empty()).map_err(|_| denied("cannot open protected root"))?,
    );
    descend(root, relative, directory, false)
}

/// Open a regular operator-owned file through protected ancestors; never follow symlinks.
pub fn open_file(path: &Path) -> Result<File> {
    absolute(path, false)
}

/// Pin an operator-owned directory through protected ancestors.
pub fn open_directory(path: &Path) -> Result<File> {
    absolute(path, true)
}

/// Open an immutable regular file beneath an already pinned catalog root. The root, every
/// descendant directory, and the file must be non-writable; hard-linked catalog files are rejected.
pub fn open_immutable_at(root: &File, relative: &Path) -> Result<File> {
    descend(
        root.try_clone()
            .map_err(|_| denied("cannot retain catalog root"))?,
        relative,
        false,
        true,
    )
}

/// Read a bounded authority document from the same descriptor that passed ownership checks.
pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    let file = open_file(path)?;
    let length = file
        .metadata()
        .map_err(|_| denied("cannot inspect protected input"))?
        .len();
    if length > MAX_FILE {
        return Err(denied("protected input too large"));
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| denied("cannot read protected input"))?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(denied("protected input too large"));
    }
    Ok(bytes)
}
