use pw_errs::{Error, Result};
use pw_pathways::GuestBootstrap;
use reqwest::Client;
use std::collections::HashMap;
use std::path::Path;
use zeroize::Zeroizing;
use std::time::Duration;

const MMDS_BASE: &str = "http://169.254.169.254";
const TOKEN_PATH: &str = "/latest/api/token";
const DOCUMENT_PATH: &str = "/pathways";
const MAX_TOKEN: usize = 4096;
const MAX_BODY: usize = pw_pathways::MAX_BOOTSTRAP_BYTES;
const MARKER: &str = "/run/pathway-agent/bootstrap-consumed";

pub struct LoadedBootstrap {
    pub document: GuestBootstrap,
}

pub async fn load() -> Result<LoadedBootstrap> {
    let args = read_cmdline()?;
    let digest = required(&args, "pathwarden.bootstrap_sha256")?;
    let pathway_id = required(&args, "pathwarden.pathway_id")?;
    let generation = required(&args, "pathwarden.generation")?;
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .connect_timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| Error::unavailable(format!("MMDS client: {e}")))?;
    let token_response = client
        .put(format!("{MMDS_BASE}{TOKEN_PATH}"))
        .header("x-aws-ec2-metadata-token-ttl-seconds", "60")
        .send()
        .await
        .map_err(|e| Error::unavailable(format!("MMDS token request: {e}")))?;
    if !token_response.status().is_success() || token_response.content_length().is_some_and(|n| n as usize > MAX_TOKEN) {
        return Err(Error::unauthenticated("MMDS token request rejected"));
    }
    let token: Zeroizing<Vec<u8>> = bounded(token_response, MAX_TOKEN).await?;
    if token.is_empty() || token.contains(&b'\n') || token.contains(&b'\r') {
        return Err(Error::unauthenticated("invalid MMDS token"));
    }
    let response = client
        .get(format!("{MMDS_BASE}{DOCUMENT_PATH}"))
        .header("accept", "application/json")
        .header("x-aws-ec2-metadata-token", token.as_slice())
        .send()
        .await
        .map_err(|e| Error::unavailable(format!("MMDS bootstrap request: {e}")))?;
    if !response.status().is_success() || response.content_length().is_some_and(|n| n as usize > MAX_BODY) {
        return Err(Error::unauthenticated("MMDS bootstrap request rejected"));
    }
    let body = bounded(response, MAX_BODY).await?;
    let value: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| Error::bad_parameter(format!("invalid MMDS bootstrap: {e}")))?;
    let canonical = Zeroizing::new(serde_json::to_vec(&value)
        .map_err(|e| Error::bad_parameter(format!("canonicalize MMDS bootstrap: {e}")))?);
    let document = GuestBootstrap::validate(&canonical, &digest, &pathway_id, &generation)?;
    consume_marker()?;
    Ok(LoadedBootstrap { document })
}

async fn bounded(mut response: reqwest::Response, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(limit));
    while let Some(chunk) = response.chunk().await.map_err(|e| Error::unavailable(format!("MMDS response: {e}")))? {
        if out.len().saturating_add(chunk.len()) > limit {
            return Err(Error::bad_parameter("MMDS response exceeds limit"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn read_cmdline() -> Result<HashMap<String, String>> {
    let raw = std::fs::read_to_string("/proc/cmdline").map_err(|e| Error::unavailable(format!("read kernel command line: {e}")))?;
    let mut args = HashMap::new();
    for item in raw.split_whitespace() {
        if matches!(item, "pathwarden.bootstrap_sha256" | "pathwarden.pathway_id" | "pathwarden.generation") {
            return Err(Error::bad_parameter("malformed pathwarden kernel argument"));
        }
        let Some((key, value)) = item.split_once('=') else { continue };
        if !matches!(key, "pathwarden.bootstrap_sha256" | "pathwarden.pathway_id" | "pathwarden.generation") {
            continue;
        }
        if value.is_empty() || args.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(Error::bad_parameter("duplicate or malformed pathwarden kernel argument"));
        }
    }
    Ok(args)
}

fn required(args: &HashMap<String, String>, key: &str) -> Result<String> {
    args.get(key).cloned().ok_or_else(|| Error::bad_parameter(format!("missing kernel argument {key}")))
}

fn consume_marker() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let parent = Path::new(MARKER).parent().ok_or_else(|| Error::internal("marker path has no parent"))?;
    match std::fs::DirBuilder::new().mode(0o700).create(parent) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(Error::unavailable(error)),
    }
    consume_once(&pw_pathways::protected::open_directory(parent)?)
}

fn consume_once(directory: &std::fs::File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    use rustix::fs::{openat, Mode, OFlags};
    let metadata = directory.metadata().map_err(Error::unavailable)?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o777 != 0o700 {
        return Err(Error::access_denied("bootstrap marker directory is not private to the agent"));
    }
    let fd = openat(directory, "bootstrap-consumed",
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR)
        .map_err(|error| Error::unauthenticated(format!("bootstrap already consumed or marker unavailable: {error}")))?;
    let mut file = std::fs::File::from(fd);
    std::io::Write::write_all(&mut file, b"consumed").map_err(Error::unavailable)?;
    file.sync_all().map_err(Error::unavailable)?;
    directory.sync_all().map_err(Error::unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn bootstrap_consumption_is_exclusive_and_rejects_substitution() -> Result<()> {
        let temp = tempfile::tempdir().map_err(Error::unavailable)?;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).map_err(Error::unavailable)?;
        let directory = std::fs::File::open(temp.path()).map_err(Error::unavailable)?;
        consume_once(&directory)?;
        assert!(consume_once(&directory).is_err());
        let marker = temp.path().join("bootstrap-consumed");
        assert_eq!(std::fs::read(&marker).map_err(Error::unavailable)?, b"consumed");
        std::fs::remove_file(&marker).map_err(Error::unavailable)?;
        let target = temp.path().join("target");
        std::fs::write(&target, b"unchanged").map_err(Error::unavailable)?;
        symlink(&target, &marker).map_err(Error::unavailable)?;
        assert!(consume_once(&directory).is_err());
        assert_eq!(std::fs::read(&target).map_err(Error::unavailable)?, b"unchanged");
        std::fs::remove_file(&marker).map_err(Error::unavailable)?;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o755)).map_err(Error::unavailable)?;
        assert!(consume_once(&directory).is_err());
        assert!(!marker.exists());
        Ok(())
    }
}
