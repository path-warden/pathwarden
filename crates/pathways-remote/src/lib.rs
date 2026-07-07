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

pub mod host;
pub mod protocol;
pub mod registry;
pub mod remote;

pub use host::{HostAgentServer, HostRpcHandler};
pub use protocol::{HostCommand, HostReply};
pub use registry::{HostEntry, HostHandle, HostInfo, HostRegistry};
pub use remote::{register_host, RemoteBackend};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pw_pathways::{
        run_conformance, Capabilities, ComputeStatus, EgressPolicy, ImageKind, ImageSource,
        MockBackend, MockControls, NetworkMode, PathwaySpec, VmBackend,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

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

    /// Spin up an in-process host agent over a duplex, returning a registry holding its live tunnel.
    async fn wired_registry(controls: MockControls) -> Arc<HostRegistry> {
        let (agent_io, control_io) = tokio::io::duplex(1 << 20);
        let backend: Arc<dyn VmBackend> = Arc::new(MockBackend::with_controls("mock", controls));
        let host_key = pw_tunnel::generate_host_key().unwrap();
        tokio::spawn(async move {
            let _ = HostAgentServer::serve(agent_io, host_key, backend).await;
        });
        let handle = Arc::new(pw_tunnel::serve_proxy_server(control_io, None).await.unwrap().handle);

        let registry = Arc::new(HostRegistry::new());
        register_host(&registry, "host-1", handle, BTreeMap::new(), 0)
            .await
            .unwrap();
        registry
    }

    fn remote(registry: Arc<HostRegistry>) -> RemoteBackend {
        RemoteBackend::new("remote", registry, mock_caps(), BTreeMap::new())
    }

    fn spec() -> PathwaySpec {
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

    #[tokio::test]
    async fn remote_lifecycle_roundtrip_over_rpc() {
        let registry = wired_registry(MockControls::default()).await;
        let be = remote(registry);

        // capabilities cross the wire via register_host; spec validates against them.
        assert!(spec().validate_against(&be.capabilities()).is_ok());

        let handle = be.provision(&spec()).await.unwrap();
        assert!(handle.0.starts_with("host-1::"), "handle is host-routed: {}", handle.0);
        be.start(&handle).await.unwrap();
        be.wait_ready(&handle, Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(be.status(&handle).await.unwrap(), ComputeStatus::Ready);
        let info = be.connect_info(&handle).await.unwrap();
        assert!(!info.tunnel_key.is_empty());
        be.destroy(&handle).await.unwrap();
    }

    #[tokio::test]
    async fn remote_passes_conformance_suite() {
        let registry = wired_registry(MockControls::default()).await;
        let be = remote(registry);
        run_conformance(&be).await.unwrap();
    }

    #[tokio::test]
    async fn provision_failure_propagates_across_the_wire() {
        let registry = wired_registry(MockControls {
            fail_provision: true,
            ..Default::default()
        })
        .await;
        let be = remote(registry);
        assert!(be.provision(&spec()).await.is_err());
    }

    #[tokio::test]
    async fn no_eligible_host_fails_closed() {
        let registry = Arc::new(HostRegistry::new());
        let be = remote(registry);
        assert!(be.provision(&spec()).await.is_err());
    }

    #[tokio::test]
    async fn dropped_host_makes_status_failed() {
        let registry = wired_registry(MockControls::default()).await;
        let be = remote(registry.clone());
        let handle = be.provision(&spec()).await.unwrap();

        // Host disconnects: its Pathways become unreachable -> Status reports Failed (Req 5.8),
        // and destroy is a no-op success (the runtime is already gone).
        registry.remove("host-1").await;
        assert_eq!(be.status(&handle).await.unwrap(), ComputeStatus::Failed);
        be.destroy(&handle).await.unwrap();
    }

    /// A backend that records the `identity` of the last spec it provisioned, so we can prove the
    /// injected delegated identity survives the host-agent RPC (regression for the serde-skip bug).
    struct CapturingBackend {
        seen: Arc<std::sync::Mutex<Option<pw_pathways::InjectedIdentity>>>,
    }
    #[async_trait::async_trait]
    impl VmBackend for CapturingBackend {
        fn name(&self) -> &str {
            "capturing"
        }
        fn capabilities(&self) -> Capabilities {
            mock_caps()
        }
        async fn provision(&self, spec: &PathwaySpec) -> pw_errs::Result<pw_pathways::VmHandle> {
            *self.seen.lock().map_err(|_| pw_errs::Error::internal("poison"))? =
                spec.identity.clone();
            Ok(pw_pathways::VmHandle::new("cap-0"))
        }
        async fn start(&self, _h: &pw_pathways::VmHandle) -> pw_errs::Result<()> {
            Ok(())
        }
        async fn wait_ready(
            &self,
            _h: &pw_pathways::VmHandle,
            _d: Instant,
        ) -> pw_errs::Result<()> {
            Ok(())
        }
        async fn connect_info(
            &self,
            _h: &pw_pathways::VmHandle,
        ) -> pw_errs::Result<pw_pathways::ConnectInfo> {
            Ok(Default::default())
        }
        async fn status(&self, _h: &pw_pathways::VmHandle) -> pw_errs::Result<ComputeStatus> {
            Ok(ComputeStatus::Ready)
        }
        async fn destroy(&self, _h: &pw_pathways::VmHandle) -> pw_errs::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn injected_identity_survives_the_wire() {
        let seen = Arc::new(std::sync::Mutex::new(None));
        let backend: Arc<dyn VmBackend> = Arc::new(CapturingBackend { seen: seen.clone() });
        let (agent_io, control_io) = tokio::io::duplex(1 << 20);
        let host_key = pw_tunnel::generate_host_key().unwrap();
        tokio::spawn(async move {
            let _ = HostAgentServer::serve(agent_io, host_key, backend).await;
        });
        let handle = Arc::new(pw_tunnel::serve_proxy_server(control_io, None).await.unwrap().handle);
        let registry = Arc::new(HostRegistry::new());
        register_host(&registry, "host-1", handle, BTreeMap::new(), 0)
            .await
            .unwrap();
        let be = remote(registry);

        let mut spec = spec();
        spec.identity = Some(pw_pathways::InjectedIdentity {
            cert_pem: "CERT".into(),
            key_pem: "KEY".into(),
            ca_pem: "CA".into(),
            proxy_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
            pathway_id: "pw-xyz".into(),
        });
        be.provision(&spec).await.unwrap();

        let captured = seen.lock().unwrap().clone();
        let identity = captured.expect("host received the injected identity");
        assert_eq!(identity.cert_pem, "CERT");
        assert_eq!(identity.pathway_id, "pw-xyz");
    }

    #[tokio::test]
    async fn host_selection_respects_labels() {
        // A host without the required label is not eligible.
        let registry = wired_registry(MockControls::default()).await;
        let mut labels = BTreeMap::new();
        labels.insert("zone".to_string(), "us-west".to_string());
        let be = RemoteBackend::new("remote", registry, mock_caps(), labels);
        // host-1 carries no labels, so selection fails closed.
        assert!(be.provision(&spec()).await.is_err());
    }
}
