use super::qualification::*;
use crate::{
    Capabilities, EgressMode, EgressPolicy, ImageKind, ImageSource, NetworkMode, PathwaySpec,
};
use pw_test_support::TestResult;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}
fn save(path: &Path, bytes: impl AsRef<[u8]>) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

struct Fixture {
    _directory: tempfile::TempDir,
    files: ProfileFiles,
    expected: QualificationInputs,
    profile: CapabilityProfile,
    record: QualificationRecord,
    signer: rcgen::KeyPair,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let directory = tempfile::tempdir_in(std::env::current_dir()?)?;
        let hash = "a".repeat(64);
        let profile = CapabilityProfile {
            version: 1,
            id: "reference".into(),
            revision: "profile-1".into(),
            backend: "firecracker".into(),
            transport: "remote".into(),
            capabilities: Capabilities {
                image_kinds: vec![ImageKind::KernelRootfs],
                network_modes: vec![NetworkMode::Tap],
                max_vcpus: 4,
                max_mem_mib: 4096,
                max_disk_mib: 8192,
                supports_restricted_egress: true,
                supports_snapshot: false,
            },
            host_labels: BTreeMap::from([("isolation".into(), "qualified".into())]),
            policy_revision: "policy-1".into(),
            catalog_root: "/var/lib/pathwarden/catalog".into(),
            catalog_digest: hash.clone(),
            catalog_signing_key_digest: hash.clone(),
            kernel_digest: hash.clone(),
            rootfs_digest: hash.clone(),
            control_plane_digest: hash.clone(),
            host_agent_digest: hash.clone(),
            guest_agent_digest: hash.clone(),
            firecracker_digest: hash.clone(),
            configuration_digest: hash.clone(),
            trust_anchor_digest: hash.clone(),
            topology: Topology {
                network: "tap".into(),
                tunnel_readiness: true,
                restricted_egress: true,
                ip_families: vec!["ipv4".into(), "ipv6".into()],
                protocols: vec!["tcp".into(), "udp".into()],
                isolated_namespace: true,
                tap_count: 2,
            },
        };
        let profile_bytes = serde_json::to_vec(&profile)?;
        let files = ProfileFiles {
            profile: directory.path().join("profile.json"),
            record: directory.path().join("record.json"),
            signature: directory.path().join("signature.jwt"),
            trusted_key: directory.path().join("public.pem"),
        };
        let record = QualificationRecord {
            version: 1,
            issued_at: 100,
            expires_at: 300,
            measurement: RuntimeMeasurement {
                profile_sha256: pw_upgrade::artifact_claims(&profile_bytes).sha256,
                profile_revision: profile.revision.clone(),
                backend: profile.backend.clone(),
                host_id: "host-1".into(),
                host_generation: "generation-1".into(),
                host_labels: profile.host_labels.clone(),
                host_kernel_release: "fixture-kernel".into(),
                firecracker_version: "fixture-version".into(),
                guest_uid: 0,
                policy_revision: profile.policy_revision.clone(),
                configuration_sha256: hash.clone(),
                catalog_digest: hash.clone(),
                catalog_signing_key_digest: hash.clone(),
                kernel_digest: hash.clone(),
                rootfs_digest: hash.clone(),
                control_plane_digest: hash.clone(),
                host_agent_digest: hash.clone(),
                guest_agent_digest: hash.clone(),
                firecracker_digest: hash.clone(),
                trust_anchor_digest: hash.clone(),
                topology: profile.topology.clone(),
            },
            probes: REQUIRED_PROBES
                .iter()
                .map(|name| ProbeResult {
                    name: (*name).into(),
                    passed: true,
                    evidence_sha256: hash.clone(),
                })
                .collect(),
        };
        let signer = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        save(&files.profile, profile_bytes)?;
        save(&files.trusted_key, signer.public_key_pem())?;
        let fixture = Self {
            _directory: directory,
            files,
            expected: QualificationInputs {
                control_plane_sha256: hash.clone(),
                configuration_sha256: hash,
            },
            profile,
            record,
            signer,
        };
        fixture.sign()?;
        Ok(fixture)
    }

    fn sign(&self) -> TestResult {
        let bytes = serde_json::to_vec(&self.record)?;
        let signature = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256),
            &pw_upgrade::artifact_claims(&bytes),
            &jsonwebtoken::EncodingKey::from_ec_pem(self.signer.serialize_pem().as_bytes())?,
        )?;
        save(&self.files.record, bytes)?;
        save(&self.files.signature, signature)?;
        Ok(())
    }

    fn load(&self) -> pw_errs::Result<QualifiedProfile> {
        QualifiedProfile::load(&self.files, &self.expected, at(200))
    }

    fn spec(&self) -> PathwaySpec {
        PathwaySpec {
            backend: "remote".into(),
            image: ImageSource::KernelRootfs {
                kernel: format!("sha256:{}", self.profile.kernel_digest),
                rootfs: format!("sha256:{}", self.profile.rootfs_digest),
            },
            vcpus: 2,
            mem_mib: 512,
            disk_mib: 1024,
            network: NetworkMode::Tap,
            egress: EgressPolicy {
                mode: EgressMode::Restricted,
                allowed: Vec::new(),
            },
            labels: BTreeMap::new(),
            ttl_secs: 60,
            identity: None,
        }
    }
}

#[test]
fn signed_catalog_admission_rejects_host_paths_and_non_tunnel_readiness() -> TestResult {
    let fixture = Fixture::new()?;
    let qualified = fixture.load()?;
    let profile = qualified.profile();
    let mut spec = fixture.spec();
    profile.validate_spec(&spec, profile.capabilities(), true)?;
    assert!(profile
        .validate_spec(&spec, profile.capabilities(), false)
        .is_err());
    spec.backend = "firecracker".into();
    assert!(profile
        .validate_spec(&spec, profile.capabilities(), true)
        .is_err());
    spec.backend = "remote".into();
    spec.image = ImageSource::KernelRootfs {
        kernel: "/host/kernel".into(),
        rootfs: "/host/rootfs".into(),
    };
    assert!(profile
        .validate_spec(&spec, profile.capabilities(), true)
        .is_err());
    Ok(())
}

#[test]
fn signature_and_current_configuration_are_both_required() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.load()?;
    let mut stale = fixture.expected.clone();
    stale.configuration_sha256 = "b".repeat(64);
    assert!(QualifiedProfile::load(&fixture.files, &stale, at(200)).is_err());
    let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    save(&fixture.files.trusted_key, other.public_key_pem())?;
    assert!(fixture.load().is_err());
    save(&fixture.files.trusted_key, fixture.signer.public_key_pem())?;
    save(&fixture.files.record, b"{}")?;
    assert!(fixture.load().is_err());
    Ok(())
}

#[test]
fn signed_but_incomplete_or_mismatched_evidence_cannot_qualify() -> TestResult {
    let mut fixture = Fixture::new()?;
    let original = fixture.record.clone();
    fixture.record.probes[0].passed = false;
    fixture.sign()?;
    assert!(fixture.load().is_err());
    fixture.record = original.clone();
    fixture.record.probes[0] = fixture.record.probes[1].clone();
    fixture.sign()?;
    assert!(fixture.load().is_err());
    fixture.record = original;
    fixture.record.measurement.rootfs_digest = "b".repeat(64);
    fixture.sign()?;
    assert!(fixture.load().is_err());
    Ok(())
}

#[test]
fn qualification_expires_at_the_exact_boundary() -> TestResult {
    let fixture = Fixture::new()?;
    QualifiedProfile::load(&fixture.files, &fixture.expected, at(299))?;
    assert!(QualifiedProfile::load(&fixture.files, &fixture.expected, at(300)).is_err());
    assert!(QualifiedProfile::load(&fixture.files, &fixture.expected, at(99)).is_err());
    Ok(())
}

#[test]
fn authority_inputs_reject_symlinks_writable_paths_and_oversized_files() -> TestResult {
    let fixture = Fixture::new()?;
    let target = fixture.files.profile.with_extension("target");
    fs::rename(&fixture.files.profile, &target)?;
    symlink(&target, &fixture.files.profile)?;
    assert!(fixture.load().is_err());
    fs::remove_file(&fixture.files.profile)?;
    fs::rename(target, &fixture.files.profile)?;
    fs::set_permissions(&fixture.files.profile, fs::Permissions::from_mode(0o666))?;
    assert!(fixture.load().is_err());
    fs::set_permissions(&fixture.files.profile, fs::Permissions::from_mode(0o600))?;
    let directory = fixture._directory.path();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o777))?;
    let rejected = fixture.load().is_err();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    assert!(rejected);
    fs::OpenOptions::new()
        .write(true)
        .open(&fixture.files.profile)?
        .set_len(1024 * 1024 + 1)?;
    assert!(fixture.load().is_err());
    Ok(())
}

#[tokio::test]
async fn runtime_binding_retains_live_backend_continuity() -> TestResult {
    use pw_backend::authority::{AdmissionChecks, AuthorityStatus, AuthorityWatch};
    let fixture = Fixture::new()?;
    let qualified = fixture.load()?;
    let status = AuthorityStatus::default();
    let (mut watch, _) = AuthorityWatch::open(
        pw_backend::MemoryBackend::new(),
        "/hosts/",
        status.clone(),
        Vec::new(),
    )
    .await?;
    watch.applied()?;
    let monitor = tokio::spawn(async move {
        while watch.next().await.is_ok() {
            if watch.applied().is_err() {
                break;
            }
        }
    });
    let checks = AdmissionChecks::new(
        vec![pw_backend::Condition::Absent {
            key: "/hosts/revoked".into(),
        }],
        status.wait_ready().await?,
    );
    let runtime = QualifiedRuntime {
        measurement: fixture.record.measurement.clone(),
        expires_at: at(250),
        checks,
    };
    let retained = qualified.authorize(runtime.clone(), at(200))?;
    let mut replaced = runtime.clone();
    replaced.measurement.host_generation = "generation-2".into();
    assert!(qualified.authorize(replaced, at(200)).is_err());
    assert!(qualified.authorize(runtime.clone(), at(250)).is_err());
    monitor.abort();
    let _ = monitor.await;
    assert!(retained.check().is_err());
    assert!(qualified.authorize(runtime, at(200)).is_err());
    Ok(())
}
