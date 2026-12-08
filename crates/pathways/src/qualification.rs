//! Signed production qualification, bound to the exact profile and a live runtime authority.
use crate::protected::read_file;
use crate::spec::{Capabilities, EgressMode, ImageKind, ImageSource, NetworkMode, PathwaySpec};
use pw_backend::authority::AdmissionChecks;
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The isolated harness must supply every probe; aggregate success is not evidence of coverage.
pub const REQUIRED_PROBES: &[&str] = &[
    "kvm",
    "firecracker_api",
    "cgroup_namespace",
    "tap",
    "runtime_directory",
    "catalog",
    "clock",
    "trust",
    "guest_privilege",
    "guest_bootstrap",
    "tunnel",
    "allowed_egress",
    "filesystem_isolation",
    "process_isolation",
    "credential_isolation",
    "traffic_isolation",
    "inbound_denial",
    "ipv4_egress_policy",
    "ipv6_egress_policy",
    "dns_rebinding",
    "egress_crash_denial",
];

#[derive(Debug, Clone)]
pub struct ProfileFiles {
    pub profile: PathBuf,
    pub record: PathBuf,
    pub signature: PathBuf,
    pub trusted_key: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualificationInputs {
    pub control_plane_sha256: String,
    pub configuration_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityProfile {
    pub version: u32,
    pub id: String,
    pub revision: String,
    pub backend: String,
    pub transport: String,
    pub capabilities: Capabilities,
    pub host_labels: BTreeMap<String, String>,
    pub policy_revision: String,
    pub catalog_root: String,
    pub catalog_digest: String,
    pub catalog_signing_key_digest: String,
    pub kernel_digest: String,
    pub rootfs_digest: String,
    pub control_plane_digest: String,
    pub host_agent_digest: String,
    pub guest_agent_digest: String,
    pub firecracker_digest: String,
    pub configuration_digest: String,
    pub trust_anchor_digest: String,
    pub topology: Topology,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Topology {
    pub network: String,
    pub tunnel_readiness: bool,
    pub restricted_egress: bool,
    pub ip_families: Vec<String>,
    pub protocols: Vec<String>,
    pub isolated_namespace: bool,
    pub tap_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeMeasurement {
    pub profile_sha256: String,
    pub profile_revision: String,
    pub backend: String,
    pub host_id: String,
    pub host_generation: String,
    pub host_labels: BTreeMap<String, String>,
    pub host_kernel_release: String,
    pub firecracker_version: String,
    pub guest_uid: u32,
    pub policy_revision: String,
    pub configuration_sha256: String,
    pub catalog_digest: String,
    pub catalog_signing_key_digest: String,
    pub kernel_digest: String,
    pub rootfs_digest: String,
    pub control_plane_digest: String,
    pub host_agent_digest: String,
    pub guest_agent_digest: String,
    pub firecracker_digest: String,
    pub trust_anchor_digest: String,
    pub topology: Topology,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeResult {
    pub name: String,
    pub passed: bool,
    pub evidence_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualificationRecord {
    pub version: u32,
    pub measurement: RuntimeMeasurement,
    pub issued_at: u64,
    pub expires_at: u64,
    pub probes: Vec<ProbeResult>,
}

#[derive(Debug, Clone)]
pub struct QualifiedRuntime {
    pub measurement: RuntimeMeasurement,
    pub expires_at: SystemTime,
    pub checks: AdmissionChecks,
}

#[derive(Debug, Clone)]
pub struct QualifiedProfile {
    profile: CapabilityProfile,
    record: QualificationRecord,
    expires_at: SystemTime,
}

fn bad(message: impl std::fmt::Display) -> Error {
    Error::access_denied(message)
}
fn hash_ok(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn name_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.trim() == value
        && !value.chars().any(char::is_control)
}
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn seconds(time: SystemTime) -> Result<u64> {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| bad("invalid qualification time"))
}

impl CapabilityProfile {
    pub fn load(path: &Path, expected: &QualificationInputs) -> Result<Self> {
        Self::parse(&read_file(path)?, expected)
    }

    fn parse(bytes: &[u8], expected: &QualificationInputs) -> Result<Self> {
        let profile: Self =
            serde_json::from_slice(bytes).map_err(|_| bad("invalid capability profile"))?;
        profile.validate()?;
        if profile.control_plane_digest != expected.control_plane_sha256
            || profile.configuration_digest != expected.configuration_sha256
        {
            return Err(bad("profile build/configuration mismatch"));
        }
        Ok(profile)
    }

    fn validate(&self) -> Result<()> {
        if self.version != 1
            || !name_ok(&self.id)
            || !name_ok(&self.revision)
            || !name_ok(&self.policy_revision)
            || self.backend != "firecracker"
            || self.transport != "remote"
        {
            return Err(bad("unsupported capability profile"));
        }
        for hash in [
            &self.catalog_digest,
            &self.catalog_signing_key_digest,
            &self.kernel_digest,
            &self.rootfs_digest,
            &self.control_plane_digest,
            &self.host_agent_digest,
            &self.guest_agent_digest,
            &self.firecracker_digest,
            &self.configuration_digest,
            &self.trust_anchor_digest,
        ] {
            if !hash_ok(hash) {
                return Err(bad("invalid profile digest"));
            }
        }
        let catalog = Path::new(&self.catalog_root);
        if !catalog.is_absolute()
            || catalog.parent().is_none()
            || catalog
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
            || catalog.components().collect::<PathBuf>().as_os_str() != self.catalog_root.as_str()
        {
            return Err(bad("catalog root must be a canonical absolute host path"));
        }
        let topology = &self.topology;
        let capabilities = &self.capabilities;
        if self.host_labels.is_empty()
            || self
                .host_labels
                .iter()
                .any(|(key, value)| !name_ok(key) || !name_ok(value))
            || topology.network != "tap"
            || !topology.tunnel_readiness
            || !topology.restricted_egress
            || !topology.isolated_namespace
            || topology.tap_count != 2
            || topology.ip_families != ["ipv4", "ipv6"]
            || topology.protocols != ["tcp", "udp"]
            || capabilities.image_kinds != [ImageKind::KernelRootfs]
            || capabilities.network_modes != [NetworkMode::Tap]
            || !capabilities.supports_restricted_egress
            || capabilities.supports_snapshot
            || capabilities.max_vcpus == 0
            || capabilities.max_mem_mib == 0
            || capabilities.max_disk_mib == 0
        {
            return Err(bad("incomplete production capability profile"));
        }
        Ok(())
    }

    pub fn validate_spec(
        &self,
        spec: &PathwaySpec,
        capabilities: &Capabilities,
        tunnel: bool,
    ) -> Result<()> {
        self.validate()?;
        if spec.backend != self.transport
            || !tunnel
            || capabilities != &self.capabilities
            || spec.network != NetworkMode::Tap
            || spec.egress.mode != EgressMode::Restricted
        {
            return Err(bad("pathway does not match qualified profile"));
        }
        let ImageSource::KernelRootfs { kernel, rootfs } = &spec.image else {
            return Err(bad(
                "qualified Pathways require catalog kernel/rootfs images",
            ));
        };
        if kernel.strip_prefix("sha256:") != Some(self.kernel_digest.as_str())
            || rootfs.strip_prefix("sha256:") != Some(self.rootfs_digest.as_str())
        {
            return Err(bad("image is not the qualified catalog digest pair"));
        }
        spec.validate_against(capabilities)
    }

    pub fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }
    pub fn host_labels(&self) -> &BTreeMap<String, String> {
        &self.host_labels
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn revision(&self) -> &str {
        &self.revision
    }
    pub fn backend(&self) -> &str {
        &self.backend
    }
}

impl QualifiedProfile {
    pub fn load(
        files: &ProfileFiles,
        expected: &QualificationInputs,
        now: SystemTime,
    ) -> Result<Self> {
        let profile_bytes = read_file(&files.profile)?;
        let profile = CapabilityProfile::parse(&profile_bytes, expected)?;
        let record_bytes = read_file(&files.record)?;
        let key = String::from_utf8(read_file(&files.trusted_key)?)
            .map_err(|_| bad("invalid trusted key"))?;
        let signature = String::from_utf8(read_file(&files.signature)?)
            .map_err(|_| bad("invalid qualification signature"))?;
        pw_upgrade::verify_artifact(&[key], &record_bytes, signature.trim())
            .map_err(|_| bad("qualification signature invalid"))?;
        let record: QualificationRecord = serde_json::from_slice(&record_bytes)
            .map_err(|_| bad("invalid qualification record"))?;
        let now = seconds(now)?;
        if record.version != 1
            || record.expires_at <= record.issued_at
            || now < record.issued_at
            || now >= record.expires_at
        {
            return Err(bad("qualification record expired or invalid"));
        }
        let expires_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(record.expires_at))
            .ok_or_else(|| bad("qualification expiry out of range"))?;
        let names: BTreeSet<_> = record
            .probes
            .iter()
            .map(|probe| probe.name.as_str())
            .collect();
        if record.probes.len() != REQUIRED_PROBES.len()
            || names.len() != record.probes.len()
            || REQUIRED_PROBES.iter().any(|name| !names.contains(name))
            || record
                .probes
                .iter()
                .any(|probe| !probe.passed || !hash_ok(&probe.evidence_sha256))
        {
            return Err(bad(
                "required qualification evidence missing, duplicated, or failed",
            ));
        }
        let measurement = &record.measurement;
        if measurement.profile_sha256 != digest(&profile_bytes)
            || measurement.profile_revision != profile.revision
            || measurement.backend != profile.backend
            || !name_ok(&measurement.host_id)
            || !name_ok(&measurement.host_generation)
            || !name_ok(&measurement.host_kernel_release)
            || !name_ok(&measurement.firecracker_version)
            || profile
                .host_labels
                .iter()
                .any(|(key, value)| measurement.host_labels.get(key) != Some(value))
            || measurement
                .host_labels
                .iter()
                .any(|(key, value)| !name_ok(key) || !name_ok(value))
            || measurement.policy_revision != profile.policy_revision
            || measurement.configuration_sha256 != profile.configuration_digest
            || measurement.catalog_digest != profile.catalog_digest
            || measurement.catalog_signing_key_digest != profile.catalog_signing_key_digest
            || measurement.kernel_digest != profile.kernel_digest
            || measurement.rootfs_digest != profile.rootfs_digest
            || measurement.control_plane_digest != profile.control_plane_digest
            || measurement.host_agent_digest != profile.host_agent_digest
            || measurement.guest_agent_digest != profile.guest_agent_digest
            || measurement.firecracker_digest != profile.firecracker_digest
            || measurement.trust_anchor_digest != profile.trust_anchor_digest
            || measurement.topology != profile.topology
        {
            return Err(bad("qualification binding mismatch"));
        }
        Ok(Self {
            profile,
            record,
            expires_at,
        })
    }

    pub fn profile(&self) -> &CapabilityProfile {
        &self.profile
    }
    pub fn host_id(&self) -> &str {
        &self.record.measurement.host_id
    }
    pub fn host_generation(&self) -> &str {
        &self.record.measurement.host_generation
    }
    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }
    pub fn authorize(&self, runtime: QualifiedRuntime, now: SystemTime) -> Result<AdmissionChecks> {
        if runtime.measurement != self.record.measurement
            || runtime.expires_at <= now
            || now >= self.expires_at
            || seconds(now)? < self.record.issued_at
            || runtime.checks.conditions().is_empty()
        {
            return Err(bad("runtime is not qualified for this profile"));
        }
        runtime.checks.check()?;
        Ok(runtime.checks)
    }
}
