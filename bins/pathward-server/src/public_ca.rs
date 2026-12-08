use pw_errs::{Error, Result};
use std::io::Write;
use std::path::Path;

/// Validate and print the configured public CA bundle without starting the server.
pub(crate) fn print_from_env() -> Result<()> {
    let path = super::configured_value("PATHWARD_PUBLIC_CA_FILE")?.ok_or_else(|| {
        Error::bad_parameter("PATHWARD_PUBLIC_CA_FILE is required for --print-public-ca")
    })?;
    let bytes = std::fs::read(&path)
        .map_err(|error| Error::internal(format!("read public CA file {path}: {error}")))?;
    validate_bundle(&bytes)?;
    std::io::stdout().write_all(&bytes)
        .map_err(|error| Error::internal(format!("print public CA file: {error}")))
}

fn validate_bundle(bytes: &[u8]) -> Result<()> {
    let mut offset = 0;
    let mut certificates = 0usize;
    while offset < bytes.len() {
        while offset < bytes.len() && bytes[offset].is_ascii_whitespace() {
            offset += 1;
        }
        if offset == bytes.len() {
            break;
        }
        const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
        const END: &[u8] = b"-----END CERTIFICATE-----";
        if !bytes[offset..].starts_with(BEGIN) {
            return Err(Error::bad_parameter(
                "public CA file must contain certificates only",
            ));
        }
        let end = bytes[offset..]
            .windows(END.len())
            .position(|window| window == END)
            .map(|index| offset + index + END.len())
            .ok_or_else(|| Error::bad_parameter("invalid public CA PEM"))?;
        let block = &bytes[offset..end];
        let mut input = block;
        let mut certs = rustls_pemfile::certs(&mut input);
        let der = certs.next().transpose()
            .map_err(|_| Error::bad_parameter("invalid public CA PEM"))?
            .ok_or_else(|| Error::bad_parameter("empty public CA PEM"))?;
        if certs.next().is_some() {
            return Err(Error::bad_parameter("invalid public CA PEM"));
        }
        rustls::RootCertStore::empty().add(der)
            .map_err(|_| Error::bad_parameter("invalid public trust certificate"))?;
        certificates += 1;
        offset = end;
    }
    if certificates == 0 {
        return Err(Error::bad_parameter(
            "public CA file contains no certificates",
        ));
    }
    Ok(())
}

/// Atomically publish the CA certificates in the effective trust snapshot.
///
/// The output contains public CA certificates only; no signing key, recovery
/// material, or administrator credential is written. The caller owns the
/// snapshot semantics: this must be invoked again after CA rotation.
pub(crate) fn export(path: &str, public_keys: &[String]) -> Result<()> {
    if path.trim().is_empty() {
        return Err(Error::bad_parameter(
            "PATHWARD_PUBLIC_CA_FILE must not be empty",
        ));
    }
    if public_keys.is_empty() {
        return Err(Error::internal(
            "effective TLS trust view contains no public CA certificates",
        ));
    }

    let destination = Path::new(path);
    if destination.file_name().is_none() {
        return Err(Error::bad_parameter(
            "PATHWARD_PUBLIC_CA_FILE must name a file",
        ));
    }
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut contents = public_keys.join("\n");
    contents.push('\n');
    let temporary = parent.join(format!(
        ".{}.tmp-{}",
        destination
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| Error::bad_parameter(
                "PATHWARD_PUBLIC_CA_FILE must be valid Unicode",
            ))?,
        uuid::Uuid::new_v4()
    ));

    let result = (|| -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, destination)?;
        std::fs::File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.map_err(|error| Error::internal(format!("write public CA file {path}: {error}")))
}

#[cfg(test)]
mod tests {
    use super::export;
    use pw_backend::{Backend, MemoryBackend};
    use pw_ca::{CaType, CertAuthority, Encryptor, Issuer};
    use pw_test_support::TestResult;
    use std::sync::Arc;

    #[tokio::test]
    async fn exports_ca_only_and_replaces_previous_snapshot() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let ca = CertAuthority::load_or_init(
            "public-ca-test",
            Encryptor::from_master(b"public-ca-test-key")?,
            backend,
            audit,
        )
        .await?;
        let ca_pems = ca.ca_certs(CaType::Tls).await?;
        let directory =
            std::env::temp_dir().join(format!("pathward-public-ca-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory)?;
        let path = directory.join("public-ca.pem");
        let expected = ca_pems.join("\n") + "\n";
        std::fs::write(&path, b"stale snapshot")?;
        export(path.to_str().ok_or("non-UTF8 test path")?, &ca_pems)?;
        let first = std::fs::read_to_string(&path)?;
        assert_eq!(first, expected);
        assert!(!first.contains("PRIVATE KEY"));
        super::validate_bundle(first.as_bytes())?;
        assert!(super::validate_bundle(format!("{first}private material").as_bytes()).is_err());
        assert!(super::validate_bundle(b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----").is_err());

        std::fs::write(&path, b"another stale snapshot")?;
        export(path.to_str().ok_or("non-UTF8 test path")?, &ca_pems)?;
        let second = std::fs::read_to_string(&path)?;
        assert_eq!(second, expected);
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }
}
