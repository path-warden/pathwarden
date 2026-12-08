//! `pw-pathways-remote` — run Pathways on separately-deployed host agents (specs/pathways §3.5;
//! Requirement 5).
//!
//! Two sides of one RPC protocol:
//! - [`HostAgentServer`] (host side) serves the protocol by driving a *local* [`pw_pathways::VmBackend`];
//! - [`RemoteBackend`] (control-plane side) implements `VmBackend` by forwarding to a host agent
//!   selected from the [`HostRegistry`].
//!
//! The same spec/capabilities/status types cross the wire as the local trait, so the orchestration
//! core is identical for local and remote backends.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod host;
mod host_authority;
mod recovery_scan;
pub mod authority;
pub mod journal;
pub mod protocol;
pub mod registry;
pub mod remote;

pub use host::{HostAgentServer, HostAuthorityFactory, HostRpcHandler};
pub use host_authority::HostAuthorityClient;
pub use journal::{HostJournal, HostSession};
pub use protocol::{
    ChannelKind, EgressDestination, EgressFlowKey, EgressPurpose,
    EgressRequest, HostCommand, HostReply,
};
pub use registry::{HostEntry, HostHandle, HostInfo, HostRegistry};
pub use remote::{register_host, RemoteBackend};
pub use authority::{AuthorizedEgress, RuntimeEgressAuthority, SourceAuthorityFactory};

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log, ReleaseRef};
    use pw_backend::{Backend, Batch, Item, MemoryBackend};
    use pw_pathways::{
        Capabilities, ComputeStatus, EgressPolicy, ImageKind, ImageSource, MockBackend,
        MockControls, NetworkMode, PathwaySpec, RuntimeIdentity, RuntimeScope, VmBackend,
    };
    use pw_test_support::TestResult;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime};
    mod rpc;

    fn mock_caps() -> Capabilities {
        Capabilities {
            image_kinds: vec![ImageKind::KernelRootfs, ImageKind::Oci],
            network_modes: vec![NetworkMode::InMemory, NetworkMode::Tap],
            max_vcpus: 0,
            max_mem_mib: 0,
            max_disk_mib: 0,
            supports_restricted_egress: true,
            supports_snapshot: false,
        }
    }

    /// Spin up an in-process host agent over a duplex, returning its registry and audit log.
    async fn wired_registry(
        controls: MockControls,
    ) -> TestResult<(Arc<HostRegistry>, Arc<BackendLog>)> {
        wired_backend(Arc::new(MockBackend::with_controls("mock", controls))).await
    }

    async fn wired_backend(
        backend: Arc<dyn VmBackend>,
    ) -> TestResult<(Arc<HostRegistry>, Arc<BackendLog>)> {
        let (agent_io, control_io) = tokio::io::duplex(1 << 20);
        let audit_backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(audit_backend.clone()));
        let host_audit = audit.clone();
        let directory = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let journal = HostJournal::open(directory.path(), b"test-only-pinned-anchor")?;
        let binding = pw_identity::HostBinding {
            host_id: "host-1".into(),
            backend: "mock".into(),
            labels: BTreeMap::new(),
            profile_sha256: "a".repeat(64),
            generation: 1,
            lease_id: uuid::Uuid::new_v4().to_string(),
        };
        let source_expires = SystemTime::now() + Duration::from_secs(60);
        let lease = pw_identity::HostLease {
            binding: binding.clone(),
            expires_at: SystemTime::now() + Duration::from_secs(15),
        };
        audit_backend
            .put(Item::new(
                pw_identity::host_binding_key("host-1"),
                serde_json::to_vec(&binding)?,
            ))
            .await?;
        audit_backend
            .put(Item::new(
                pw_identity::host_lease_key("host-1"),
                serde_json::to_vec(&lease)?,
            ))
            .await?;
        audit_backend
            .put(Item::new(
                pw_identity::host_lease_live_key("host-1", &binding.lease_id),
                Vec::new(),
            ).with_expiry(lease.expires_at))
            .await?;
        let authority = journal.begin(lease, source_expires)?;
        let host_key = pw_tunnel::generate_host_key()?;
        tokio::spawn(async move {
            let _directory = directory;
            if let Err(error) = HostAgentServer::serve_fixture(
                agent_io,
                host_key,
                backend,
                host_audit,
                authority,
                tokio_util::sync::CancellationToken::new(),
            )
            .await
            {
                tracing::debug!(%error, "test host agent stopped");
            }
        });
        let handle = Arc::new(
            pw_tunnel::serve_proxy_server(control_io, None)
                .await?
                .handle,
        );
        let registry_backend = audit_backend;
        let registry = Arc::new(HostRegistry::new(registry_backend));
        register_host(&registry, binding, source_expires, handle, 0).await?;
        Ok((registry, audit))
    }
    async fn authorize(
        audit: &BackendLog,
        scope: RuntimeScope<'_>,
        operation_id: &str,
        phase: &str,
    ) -> TestResult<ReleaseRef> {
        let release = ReleaseRef {
            operation_id: operation_id.into(),
            phase: phase.into(),
        };
        let hash = scope.fingerprint(&release)?;
        audit
            .commit(
                AuditIntent::new(
                    AuditEvent::new("pathway.test.release")
                        .for_operation(operation_id, phase)
                        .with("scope_hash", hash),
                    Vec::new(),
                    None,
                ),
                Batch {
                    operation_id: operation_id.into(),
                    checks: Vec::new(),
                    writes: Vec::new(),
                },
            )
            .await?;
        Ok(release)
    }

    fn remote(registry: Arc<HostRegistry>) -> RemoteBackend {
        RemoteBackend::new("remote", registry, mock_caps(), BTreeMap::new())
    }

    pub(crate) fn spec() -> PathwaySpec {
        PathwaySpec {
            backend: "remote".into(),
            image: ImageSource::KernelRootfs {
                kernel: "k".into(),
                rootfs: "r".into(),
            },
            vcpus: 1,
            mem_mib: 256,
            disk_mib: 512,
            network: NetworkMode::InMemory,
            egress: EgressPolicy::unrestricted(),
            labels: BTreeMap::new(),
            ttl_secs: 60,
            identity: None,
        }
    }
    fn egress() -> pw_pathways::EgressPolicySnapshot {
        pw_pathways::EgressPolicySnapshot {
            revision: "revision-1".into(),
            policy: EgressPolicy::unrestricted(),
            internal_apps: std::collections::BTreeMap::new(),
        }
    }

    async fn delegated_spec(operation: &str) -> TestResult<PathwaySpec> {
        use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
        let backend = MemoryBackend::new();
        let log = Arc::new(BackendLog::new(backend.clone()));
        let ca = CertAuthority::load_or_init(
            "remote-test",
            Encryptor::from_master(b"remote-test")?,
            backend,
            log,
        )
        .await?;
        let pair = ca
            .issue_tls(TlsCertReq {
                operation_id: format!("identity:{operation}"),
                actor: "fixture".into(),
                username: "alice".into(),
                roles: Vec::new(),
                traits: Default::default(),
                cluster: "remote-test".into(),
                ttl: Duration::from_secs(60),
                expires: None,
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                host_binding: None,
                mfa_verified: false,
                checks: Vec::new(),
            })
            .await?;
        let trust = pw_authclient::TrustEnrollment::issue_for_certificate(
            &ca,
            &pair.cert_pem,
            &format!("recovery:{operation}"),
        )
        .await?;
        let mut spec = spec();
        spec.identity = Some(pw_pathways::InjectedIdentity {
            cert_pem: pair.cert_pem,
            key_pem: pair.key_pem,
            trust,
            proxy_addr: "127.0.0.1:443".into(),
            proxy_sni: "localhost".into(),
            pathway_id: format!("pathway-{operation}"),
            operation_id: operation.into(),
            generation: uuid::Uuid::new_v4().to_string(),
        });
        Ok(spec)
    }
    async fn placement(
        be: &RemoteBackend,
        spec: &PathwaySpec,
    ) -> TestResult<pw_pathways::Placement> {
        be.placements(spec)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| pw_errs::Error::unavailable("no placement").into())
    }
    #[tokio::test]
    async fn remote_lifecycle_roundtrip_over_rpc() -> TestResult {
        let (registry, audit) = wired_registry(MockControls::default()).await?;
        let be = remote(registry);
        let pathway = delegated_spec("remote-life").await?;
        let placement = placement(&be, &pathway).await?;
        let egress = egress();
        let r = authorize(
            &audit,
            RuntimeScope::Provision(&pathway, &placement, &egress),
            "remote-life",
            "provision",
        ).await?;
        let handle = be.provision_released(&pathway, &placement, &egress, &r, audit.as_ref()).await?;
        let r = authorize(&audit, RuntimeScope::Start(&handle), "remote-life", "start").await?;
        be.start_released(&handle, &r, audit.as_ref()).await?;
        let r = authorize(&audit, RuntimeScope::WaitReady(&handle), "remote-life", "wait").await?;
        be.wait_ready_released(&handle, Instant::now() + Duration::from_secs(5), &r, audit.as_ref()).await?;
        let r = authorize(&audit, RuntimeScope::Status(&handle), "remote-life", "status").await?;
        assert_eq!(be.status_released(&handle, &r, audit.as_ref()).await?, ComputeStatus::Ready);
        be.destroy(&handle).await?;
        assert_eq!(be.status_released(&handle, &r, audit.as_ref()).await?, ComputeStatus::Terminated);
        Ok(())
    }

    #[tokio::test]
    async fn provision_failure_propagates_across_the_wire() -> TestResult {
        let (registry, audit) = wired_registry(MockControls { fail_provision: true, ..Default::default() }).await?;
        let be = remote(registry.clone());
        let pathway = delegated_spec("remote-fail").await?;
        let placement = placement(&be, &pathway).await?;
        let egress = egress();
        let release = authorize(&audit, RuntimeScope::Provision(&pathway, &placement, &egress), "remote-fail", "provision").await?;
        assert!(be.provision_released(&pathway, &placement, &egress, &release, audit.as_ref()).await.is_err());
        assert!(be.provision(&spec()).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn no_eligible_host_fails_closed() {
        let registry = Arc::new(HostRegistry::new(MemoryBackend::new()));
        let be = remote(registry);
        assert!(be.provision(&spec()).await.is_err());
    }

    #[tokio::test]
    async fn denied_provision_has_no_reservation_or_dispatch() -> TestResult {
        let (registry, audit) = wired_registry(MockControls::default()).await?;
        let be = remote(registry);
        let pathway = spec();
        let placement = placement(&be, &pathway).await?;
        let egress = egress();
        let release = ReleaseRef {
            operation_id: "remote-denied".into(),
            phase: "provision".into(),
        };
        assert!(be
            .provision_released(&pathway, &placement, &egress, &release, audit.as_ref())
            .await
            .is_err());
        assert!(be.provision(&pathway).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn dropped_host_keeps_status_unknown() -> TestResult {
        let (registry, audit) = wired_registry(MockControls::default()).await?;
        let be = remote(registry.clone());
        let pathway = delegated_spec("remote-drop").await?;
        let placement = placement(&be, &pathway).await?;
        let egress = egress();
        let release = authorize(&audit, RuntimeScope::Provision(&pathway, &placement, &egress), "remote-drop", "provision").await?;
        let handle = be.provision_released(&pathway, &placement, &egress, &release, audit.as_ref()).await?;
        let revision = registry.revision("host-1").await?;
        registry.remove("host-1", &revision).await?;
        let status_release = authorize(&audit, RuntimeScope::Status(&handle), "remote-drop", "status").await?;
        assert!(matches!(
            be.status_released(&handle, &status_release, audit.as_ref()).await,
            Err(pw_errs::Error::Unavailable(_))
        ));
        assert!(be.destroy(&handle).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn stale_placement_is_denied_before_remote_allocation() -> TestResult {
        let (registry, audit) = wired_registry(MockControls::default()).await?;
        let be = remote(registry.clone());
        let pathway = delegated_spec("remote-stale-placement").await?;
        let placement = placement(&be, &pathway).await?;
        let egress = egress();
        let (_, connection) = registry.handle_checked("host-1", &[]).await?;
        register_host(
            &registry,
            connection.binding.clone(),
            connection.source_expires,
            connection.handle.clone(),
            0,
        ).await?;
        let release = authorize(
            &audit,
            RuntimeScope::Provision(&pathway, &placement, &egress),
            "remote-stale-placement",
            "provision",
        ).await?;
        assert!(be.provision_released(&pathway, &placement, &egress, &release, audit.as_ref()).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn host_selection_respects_labels() -> TestResult {
        // A host without the required label is not eligible.
        let (registry, _audit) = wired_registry(MockControls::default()).await?;
        let mut labels = BTreeMap::new();
        labels.insert("zone".to_string(), "us-west".to_string());
        let be = RemoteBackend::new("remote", registry, mock_caps(), labels);
        // host-1 carries no labels, so selection fails closed.
        assert!(matches!(
            be.placements(&spec()).await,
            Err(pw_errs::Error::Unavailable(_))
        ));
        Ok(())
    }
}
