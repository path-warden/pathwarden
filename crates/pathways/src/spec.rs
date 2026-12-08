//! Backend-agnostic Pathway request types and capability validation (design.md §4.1-4.3;
//! Requirements 2.2, 2.3, 2.4, 10.1, 10.7).
//!
//! [`PathwaySpec`] is the *only* input the orchestration core hands a backend. [`Capabilities`]
//! declares what a given backend supports; [`PathwaySpec::validate_against`] is the single gate that
//! rejects an unsupported spec **before** any provisioning side effect.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The image a backend boots. Different VM systems take different image shapes, so this is an enum
/// rather than a flat set of fields; [`Capabilities::image_kinds`] declares which a backend accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageSource {
    /// A microVM kernel + root filesystem (Firecracker, Cloud Hypervisor, QEMU).
    /// Production Firecracker accepts only owner-authorized `sha256:<lowercase digest>` catalog
    /// references. Mock backends keep opaque image inputs; they do not disable production checks.
    KernelRootfs { kernel: String, rootfs: String },
    /// An OCI image reference (Kata Containers and similar).
    Oci(String),
}

impl ImageSource {
    /// The capability-classification of this image source.
    pub fn kind(&self) -> ImageKind {
        match self {
            ImageSource::KernelRootfs { .. } => ImageKind::KernelRootfs,
            ImageSource::Oci(_) => ImageKind::Oci,
        }
    }
}

/// The classification of an [`ImageSource`], used for capability matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageKind {
    KernelRootfs,
    Oci,
}

/// How the guest is connected to the host network. Backends declare the modes they implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// A host tap device (the common microVM case).
    Tap,
    /// A virtio-vsock path.
    Vsock,
    /// User-mode networking (slirp-style).
    UserMode,
    /// An in-memory pipe used by the mock backend (no real device).
    InMemory,
}

/// Whether a Pathway may reach arbitrary destinations or only an explicit allow-list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    /// Only destinations on the allow-list are reachable; everything else is denied.
    Restricted,
    /// Open egress.
    Unrestricted,
}

/// The egress policy enforced by the in-VM transparent interceptor (Requirement 10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicy {
    pub mode: EgressMode,
    /// Allowed destinations (FQDNs or CIDRs). Meaningful only in [`EgressMode::Restricted`].
    #[serde(default)]
    pub allowed: Vec<String>,
}

/// Control-plane policy and catalog snapshot delivered only over trusted host control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicySnapshot {
    pub revision: String,
    pub policy: EgressPolicy,
    /// Canonical guest DNS hostname → exact application catalog identity.
    pub internal_apps: std::collections::BTreeMap<String, String>,
}

impl EgressPolicySnapshot {
    pub const MAX_INTERNAL_APPS: usize = 256;
    pub const MAX_DESTINATIONS: usize = 1024;
    /// Leaves room for bounded runtime identities in the 64 KiB authority request.
    pub const MAX_WIRE_BYTES: usize = 48 * 1024;

    pub fn validate(&self) -> pw_errs::Result<()> {
        use pw_errs::Error;
        if self.revision.is_empty() || self.revision.len() > 128 {
            return Err(Error::bad_parameter("invalid egress policy revision"));
        }
        if self.internal_apps.len() > Self::MAX_INTERNAL_APPS
            || self.internal_apps.iter().any(|(hostname, app)| {
                hostname.is_empty() || hostname.len() > 253 || app.trim().is_empty()
                    || app.len() > 1024 || app.chars().any(char::is_control)
            })
            || self.policy.allowed.len() > Self::MAX_DESTINATIONS
            || self.policy.allowed.iter().any(|name| name.is_empty() || name.len() > 253)
        {
            return Err(Error::bad_parameter("egress snapshot exceeds destination bounds"));
        }
        struct Remaining(usize);
        impl std::io::Write for Remaining {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if bytes.len() > self.0 {
                    return Err(std::io::ErrorKind::InvalidInput.into());
                }
                self.0 -= bytes.len();
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        serde_json::to_writer(Remaining(Self::MAX_WIRE_BYTES), self)
            .map_err(|_| Error::bad_parameter("egress snapshot exceeds authority wire bound"))
    }
}

/// Engine acknowledgement: a revision is ready only after revoked I/O has joined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressStatus {
    pub generation: u64,
    pub revision: String,
    pub ready: bool,
    pub stopped: bool,
}

impl EgressPolicy {
    /// An open egress policy with no allow-list.
    pub fn unrestricted() -> Self {
        EgressPolicy {
            mode: EgressMode::Unrestricted,
            allowed: Vec::new(),
        }
    }

    /// A restricted policy limited to `allowed`.
    pub fn restricted(allowed: Vec<String>) -> Self {
        EgressPolicy {
            mode: EgressMode::Restricted,
            allowed,
        }
    }
}

/// The short-lived delegated identity + finite trust enrollment + tunnel coordinates injected
/// into the guest at provision.
///
/// Filled in by the orchestrator, which discards any API-supplied value. The field serializes
/// for authenticated host transport; operation records exclude it and retain no guest secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectedIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub trust: pw_authclient::TrustEnrollment,
    pub proxy_addr: String,
    pub proxy_sni: String,
    pub pathway_id: String,
    pub operation_id: String,
    pub generation: String,
}

impl std::fmt::Debug for InjectedIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InjectedIdentity")
            .field("cert_pem", &"[redacted]")
            .field("key_pem", &"[redacted]")
            .field("trust", &"[redacted]")
            .field("proxy_addr", &self.proxy_addr)
            .field("proxy_sni", &self.proxy_sni)
            .field("pathway_id", &self.pathway_id)
            .field("operation_id", &self.operation_id)
            .field("generation", &self.generation)
            .finish()
    }
}

/// The backend-agnostic request to materialize a runtime (Requirement 2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathwaySpec {
    /// The backend name this spec targets (resolved via the registry).
    pub backend: String,
    pub image: ImageSource,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk_mib: u32,
    pub network: NetworkMode,
    pub egress: EgressPolicy,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub ttl_secs: u64,
    /// The delegated identity injected by the orchestrator at provision time.
    ///
    /// This **must** be serializable so it crosses the wire to a remote host agent
    /// (`HostCommand::Provision`). API safety does not rely on serde here: the orchestrator
    /// *unconditionally* overwrites this field with a freshly-minted identity before provisioning
    /// (`Orchestrator::create`), so any value supplied in an API request body is discarded and has no
    /// effect (Requirement 1.6 / 10.2).
    #[serde(default)]
    pub identity: Option<InjectedIdentity>,
}

/// What a backend supports. The orchestrator validates a [`PathwaySpec`] against this before any
/// side effect (Requirement 2.3, 2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub image_kinds: Vec<ImageKind>,
    pub network_modes: Vec<NetworkMode>,
    /// Resource ceilings; `0` means "no ceiling" for that dimension.
    pub max_vcpus: u32,
    pub max_mem_mib: u32,
    pub max_disk_mib: u32,
    pub supports_restricted_egress: bool,
    pub supports_snapshot: bool,
}

/// Reachability metadata a backend reports once a runtime is up. Access is always via the reverse
/// tunnel, so this is descriptive (e.g. the pathway tunnel key) rather than a dialable address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ConnectInfo {
    /// The `RelayPool` key the in-VM agent registers under (e.g. `pathway/<id>`).
    pub tunnel_key: String,
}

/// An opaque, serializable backend handle. The orchestrator persists this and uses it to reconcile
/// after a restart. Each backend encodes its own locator inside the string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VmHandle(pub String);

impl VmHandle {
    pub fn new(s: impl Into<String>) -> Self {
        VmHandle(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl PathwaySpec {
    /// Reject a spec a backend cannot satisfy, **before** any provisioning side effect
    /// (Requirements 2.4, 10.7). Returns [`pw_errs::Error::BadParameter`] on the first violation.
    pub fn validate_against(&self, caps: &Capabilities) -> pw_errs::Result<()> {
        use pw_errs::Error;

        if !caps.image_kinds.contains(&self.image.kind()) {
            return Err(Error::bad_parameter(format!(
                "backend does not support image kind {:?}",
                self.image.kind()
            )));
        }
        if !caps.network_modes.contains(&self.network) {
            return Err(Error::bad_parameter(format!(
                "backend does not support network mode {:?}",
                self.network
            )));
        }
        if caps.max_vcpus != 0 && self.vcpus > caps.max_vcpus {
            return Err(Error::bad_parameter(format!(
                "vcpus {} exceeds backend max {}",
                self.vcpus, caps.max_vcpus
            )));
        }
        if caps.max_mem_mib != 0 && self.mem_mib > caps.max_mem_mib {
            return Err(Error::bad_parameter(format!(
                "mem_mib {} exceeds backend max {}",
                self.mem_mib, caps.max_mem_mib
            )));
        }
        if caps.max_disk_mib != 0 && self.disk_mib > caps.max_disk_mib {
            return Err(Error::bad_parameter(format!(
                "disk_mib {} exceeds backend max {}",
                self.disk_mib, caps.max_disk_mib
            )));
        }
        if self.egress.mode == EgressMode::Restricted && !caps.supports_restricted_egress {
            return Err(Error::bad_parameter(
                "backend cannot enforce restricted egress",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_errs::Error;

    fn full_caps() -> Capabilities {
        Capabilities {
            image_kinds: vec![ImageKind::KernelRootfs, ImageKind::Oci],
            network_modes: vec![NetworkMode::Tap, NetworkMode::InMemory],
            max_vcpus: 4,
            max_mem_mib: 4096,
            max_disk_mib: 8192,
            supports_restricted_egress: true,
            supports_snapshot: false,
        }
    }

    fn base_spec() -> PathwaySpec {
        PathwaySpec {
            backend: "mock".into(),
            image: ImageSource::KernelRootfs {
                kernel: "k".into(),
                rootfs: "r".into(),
            },
            vcpus: 2,
            mem_mib: 1024,
            disk_mib: 2048,
            network: NetworkMode::Tap,
            egress: EgressPolicy::unrestricted(),
            labels: BTreeMap::new(),
            ttl_secs: 600,
            identity: None,
        }
    }

    #[test]
    fn valid_spec_passes() {
        assert!(base_spec().validate_against(&full_caps()).is_ok());
    }

    #[test]
    fn unsupported_image_kind_rejected() {
        let mut spec = base_spec();
        spec.image = ImageSource::Oci("img:latest".into());
        let mut caps = full_caps();
        caps.image_kinds = vec![ImageKind::KernelRootfs];
        assert!(matches!(
            spec.validate_against(&caps),
            Err(Error::BadParameter(_))
        ));
    }

    #[test]
    fn unsupported_network_mode_rejected() {
        let mut spec = base_spec();
        spec.network = NetworkMode::Vsock;
        assert!(matches!(
            spec.validate_against(&full_caps()),
            Err(Error::BadParameter(_))
        ));
    }

    #[test]
    fn over_ceiling_vcpus_rejected_but_equal_ok() {
        let mut spec = base_spec();
        spec.vcpus = 4; // equal to max — boundary, must be allowed
        assert!(spec.validate_against(&full_caps()).is_ok());
        spec.vcpus = 5; // one over — must be rejected
        assert!(matches!(
            spec.validate_against(&full_caps()),
            Err(Error::BadParameter(_))
        ));
    }

    #[test]
    fn over_ceiling_mem_and_disk_rejected() {
        let mut spec = base_spec();
        spec.mem_mib = 4097;
        assert!(matches!(
            spec.validate_against(&full_caps()),
            Err(Error::BadParameter(_))
        ));
        let mut spec = base_spec();
        spec.disk_mib = 8193;
        assert!(matches!(
            spec.validate_against(&full_caps()),
            Err(Error::BadParameter(_))
        ));
    }

    #[test]
    fn zero_ceiling_means_uncapped() {
        let mut caps = full_caps();
        caps.max_vcpus = 0;
        caps.max_mem_mib = 0;
        caps.max_disk_mib = 0;
        let mut spec = base_spec();
        spec.vcpus = 9999;
        spec.mem_mib = 999_999;
        spec.disk_mib = 999_999;
        assert!(spec.validate_against(&caps).is_ok());
    }

    #[test]
    fn restricted_egress_rejected_when_unsupported() {
        let mut spec = base_spec();
        spec.egress = EgressPolicy::restricted(vec!["example.com".into()]);
        let mut caps = full_caps();
        caps.supports_restricted_egress = false;
        assert!(matches!(
            spec.validate_against(&caps),
            Err(Error::BadParameter(_))
        ));
        // ...but allowed when the backend supports it.
        assert!(spec.validate_against(&full_caps()).is_ok());
    }
}
