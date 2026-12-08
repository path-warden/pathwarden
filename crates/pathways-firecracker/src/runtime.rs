//! A resource driver survives cancellation of the provisioning RPC and joins physical teardown.
use crate::{layers, sandbox, FcHandle, FirecrackerConfig};
use pw_errs::{Error, Result};
use pw_pathways::{EffectFence, EgressPolicySnapshot, PathwaySpec, RuntimeIdentity};
use pw_pathways_egress::{engine::{EgressEngine, EngineHandle}, network::{self, PreparedNetwork}, packet::LinkConfig, EgressAuthority, EgressInterceptor, SystemResolver};
use std::{path::{Path, PathBuf}, sync::Arc, time::{Duration, Instant}};
use tokio::{sync::oneshot, task::JoinHandle};
use tokio_util::sync::CancellationToken;

pub(crate) struct Ready {
    pub handle: FcHandle,
    pub engine: EngineHandle,
}

#[derive(Clone)]
pub(crate) struct Fence {
    pub operation: Arc<dyn EffectFence>,
    pub root: CancellationToken,
}
impl EffectFence for Fence {
    fn check(&self) -> Result<()> {
        if self.root.is_cancelled() { return Err(Error::access_denied("runtime root authority lost")); }
        self.operation.check()
    }
}

pub(crate) struct Boot {
    pub config: Arc<FirecrackerConfig>,
    pub layers: Arc<layers::Layers>,
    pub fence: Fence,
    pub catalog: Arc<crate::catalog::Catalog>,
    pub identity: RuntimeIdentity,
    pub operation_id: String,
}

#[derive(Default)]
struct Resources {
    network: Option<PreparedNetwork>,
    engine: Option<(EngineHandle, JoinHandle<Result<()>>)>,
    sandbox: Option<sandbox::SandboxOwner>,
    cgroup: Option<sandbox::Cgroup>,
}

impl Resources {
    async fn stop(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let sandbox = async {
            if let Some(owner) = &mut self.sandbox { owner.stop(deadline).await?; }
            if let Some(cgroup) = &mut self.cgroup { cgroup.stop(deadline).await?; }
            Ok::<_, Error>(())
        };
        let network = async {
            if let Some((handle, task)) = &mut self.engine {
                // The engine has its own bounded shutdown. The autonomous owner keeps
                // joining even if the enclosing guard's stop-proof deadline expires.
                task.await
                    .map_err(|error| Error::unavailable(format!("packet engine task failed: {error}")))?
                    .or_else(|error| if handle.status().stopped { Ok(()) } else { Err(error) })?;
                if !handle.status().stopped { return Err(Error::unavailable("packet engine stop remains unproven")); }
            }
            if let Some(mut network) = self.network.take() { network.owner.stop(deadline.into()).await?; }
            Ok(())
        };
        let (sandbox, network) = tokio::join!(sandbox, network);
        sandbox?;
        network?;
        Ok(())
    }
}

impl Boot {
    /// The result is only the joined cleanup proof. Provisioning errors travel through `ready`.
    pub async fn run(self, spec: PathwaySpec, snapshot: EgressPolicySnapshot,
        authority: Arc<dyn EgressAuthority>, ready: oneshot::Sender<Result<Ready>>) -> Result<()> {
        let mut resources = Resources::default();
        let mut ready = Some(ready);
        let mut prepared = None;
        let result = async {
            self.fence.check()?;
            let catalog = self.catalog.clone();
            let layers = self.layers.clone();
            let fence = self.fence.clone();
            // Keep the blocking worker inside the retained driver. Cancellation of the
            // provisioning request cannot detach image creation from root cleanup.
            let (images, spec) = tokio::task::spawn_blocking(move || {
                fence.check()?;
                let images = layers.prepare(catalog.verify(&spec)?, &fence)?;
                Ok::<_, Error>((images, spec))
            }).await.map_err(|error| Error::unavailable(format!("private image worker: {error}")))??;
            prepared = Some(images);
            let prepared = prepared.as_ref().ok_or_else(|| Error::internal("private images missing"))?;
            self.fence.check()?;
            let link = LinkConfig::default();
            let interceptor = Arc::new(EgressInterceptor::new(snapshot,
                [link.gateway_v4.into(), link.gateway_v6.into()], authority,
                Arc::new(pw_pathways_egress::forward::SocketDialer), Arc::new(SystemResolver::new()?)).await?);
            let helper = std::env::current_exe().map_err(Error::unavailable)?;
            let cgroup_path = sandbox::cgroup_path(Path::new(&self.config.cgroup_root), &prepared.handle.id)?;
            self.fence.check()?;
            self.layers.boot_intent(&prepared.handle, &cgroup_path)?;
            let limits = sandbox::Limits { vcpus: spec.vcpus,
                memory_bytes: (u64::from(spec.mem_mib) + 128) * 1024 * 1024, pids: 64 };
            let cgroup = sandbox::create_cgroup(Path::new(&self.config.cgroup_root), &prepared.handle.id, limits)?;
            self.layers.cgroup_created(&prepared.handle, &cgroup.receipt())?;
            resources.cgroup = Some(cgroup);
            let cgroup = resources.cgroup.as_ref().ok_or_else(|| Error::internal("runtime cgroup missing"))?;
            let network = network::prepare(&helper, false, cgroup.descriptor(),
                &self.fence, (Instant::now() + Duration::from_secs(2)).into()).await?;
            resources.network = Some(network);
            let network = resources.network.as_ref().ok_or_else(|| Error::internal("private network owner missing"))?;
            let namespaces = network.owner.namespace_descriptors()?;
            self.fence.check()?;
            let network = resources.network.take().ok_or_else(|| Error::internal("private network handoff missing"))?;
            // An immutable allocation has one engine. Restart requires a new allocation;
            // RuntimeIdentity binds the externally visible generation independently.
            let (engine, handle) = EgressEngine::prepare(network, link, interceptor, 1).await?;
            resources.engine = Some((handle.clone(), tokio::spawn(engine.run())));
            let socket = self.layers.socket(&prepared.handle)?;
            let private_dir = Path::new(&socket).parent()
                .ok_or_else(|| Error::internal("private API directory missing"))?.to_owned();
            let launched = sandbox::launch(sandbox::SandboxConfig {
                helper_executable: helper, firecracker: PathBuf::from(&self.config.binary),
                bubblewrap: PathBuf::from(&self.config.bubblewrap), private_dir,
                api_socket: PathBuf::from(&socket), kernel: PathBuf::from(&prepared.kernel),
                rootfs: PathBuf::from(&prepared.rootfs), cgroup_root: PathBuf::from(&self.config.cgroup_root),
                layer_id: prepared.handle.id.clone(), namespaces,
            }, &self.fence, Instant::now() + Duration::from_secs(2),
                resources.cgroup.take().ok_or_else(|| Error::internal("runtime cgroup handoff missing"))?).await?;
            let receipt = launched.owner.receipt.clone();
            resources.sandbox = Some(launched.owner);
            self.layers.attached(&prepared.handle, &receipt)?;
            launched.startup_gate.release(&self.fence)?;
            tokio::select! {
                biased;
                _ = self.fence.root.cancelled() => return Err(Error::access_denied("runtime authority lost during configuration")),
                result = crate::configure(&socket, &spec, &self.fence) => result?,
            }
            drop(spec);
            self.fence.check()?;
            let handle = FcHandle { id: prepared.handle.id.clone(), socket,
                pid: receipt.pid, process_start: receipt.process_start,
                layer: prepared.handle.clone(), runtime: self.identity.clone(),
                operation_id: self.operation_id.clone() };
            ready.take().ok_or_else(|| Error::internal("runtime readiness sender missing"))?
                .send(Ok(Ready { handle, engine: resources.engine.as_ref()
                    .ok_or_else(|| Error::internal("runtime engine missing"))?.0.clone() }))
                .map_err(|_| Error::unavailable("provisioning owner disappeared"))?;
            let sandbox = resources.sandbox.as_mut()
                .ok_or_else(|| Error::internal("sandbox owner missing"))?;
            loop {
                tokio::select! {
                    biased;
                    _ = self.fence.root.cancelled() => break,
                    result = sandbox.wait_exit() => {
                        result?;
                        return Err(Error::unavailable("sandbox process exited"));
                    },
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {
                        if resources.engine.as_ref().is_none_or(|(_, task)| task.is_finished()) {
                            return Err(Error::unavailable("packet engine exited"));
                        }
                    }
                }
            }
            Ok(())
        }.await;
        if let Some(ready) = ready {
            let error = match result {
                Err(error) => error,
                Ok(()) => Error::internal("runtime ended before completing preparation"),
            };
            let _ = ready.send(Err(error));
        }
        self.fence.root.cancel();
        resources.stop().await?;
        let prepared = prepared.as_ref().ok_or_else(|| Error::unavailable("allocation failed before returning its owned receipt; reconciliation required"))?;
        self.layers.release_joined(&prepared.handle).await
    }
}
