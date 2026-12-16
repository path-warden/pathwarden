//! Policy admission and owned forwarding. The packet engine releases a first packet only
//! after this layer returns a fresh, runtime-scoped SessionGuard.

use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_pathways::EgressPolicySnapshot;
use pw_session::guard::SessionGuard;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::{Mutex, RwLock, mpsc}, task::JoinSet};
use tokio_util::sync::CancellationToken;
use crate::{decision::DestinationPolicy, dns::{DnsResolver, NameResolver, MAX_DNS_WIRE}, flow::{FlowKey, Transport},
    forward::{Datagram, DialTarget, Dialer, Upstream, MAX_FLOWS, UDP_IDLE, CONNECT_DEADLINE, pump_datagrams}};

pub const UPDATE_DEADLINE: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Destination {
    Dns,
    ControlPlane,
    Forward(DialTarget),
}

/// Implemented at an authenticated control-plane boundary, never by guest metadata.
/// Admission must atomically validate current owner/lock/runtime/policy predicates and
/// enroll the returned guard. Its existing monitor supplies 1s heartbeat/3s continuity.
#[async_trait]
pub trait EgressAuthority: Send + Sync {
    fn cancellation_token(&self) -> CancellationToken;
    async fn admit(&self, key: FlowKey, destination: &Destination, revision: &str) -> Result<AuthorityGrant>;
    async fn accept_policy(&self, snapshot: &EgressPolicySnapshot) -> Result<()>;
}

/// One-shot authority and, for internal TCP applications or guest control, its scoped proxy stream.
/// The stream must share the guard's joined forwarded-protocol ownership.
pub struct AuthorityGrant {
    pub guard: SessionGuard,
    pub upstream: Option<Box<dyn Upstream>>,
}

pub enum Flow {
    Tcp { key: FlowKey, guest: Box<dyn Upstream> },
    Udp { key: FlowKey, guest: Box<dyn Datagram> },
}

impl Flow {
    pub fn key(&self) -> FlowKey {
        match self { Self::Tcp { key, .. } | Self::Udp { key, .. } => *key }
    }
}

pub struct Admission {
    pub(crate) key: FlowKey,
    pub(crate) revision: Arc<str>,
    pub(crate) destination: Destination,
    pub(crate) guard: SessionGuard,
    pub(crate) upstream: Option<Box<dyn Upstream>>,
}

impl Admission {
    pub(crate) async fn stop(self) -> Result<()> {
        drop(self.upstream);
        self.guard.stop().await
    }
}

pub struct AdmittedFlow {
    pub(crate) flow: Flow,
    pub(crate) admission: Admission,
}

#[async_trait]
pub trait PacketSource: Send {
    async fn next_flow(&mut self) -> Result<Option<AdmittedFlow>>;
    fn close(&mut self);
}

#[async_trait]
impl PacketSource for mpsc::Receiver<AdmittedFlow> {
    async fn next_flow(&mut self) -> Result<Option<AdmittedFlow>> { Ok(self.recv().await) }
    fn close(&mut self) { mpsc::Receiver::close(self); }
}

pub struct EgressInterceptor {
    authority: Arc<dyn EgressAuthority>,
    dialer: Arc<dyn Dialer>,
    dns: Mutex<DnsResolver>,
    revision: RwLock<Arc<str>>,
    /// Read by `admit`, which the Linux-only engine drives.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    gateways: [IpAddr; 2],
}

impl EgressInterceptor {
    pub async fn new(snapshot: EgressPolicySnapshot, gateways: [IpAddr; 2], authority: Arc<dyn EgressAuthority>,
        dialer: Arc<dyn Dialer>, resolver: Arc<dyn NameResolver>) -> Result<Self> {
        snapshot.validate()?;
        let compiled = Arc::new(DestinationPolicy::compile(&snapshot.policy, &snapshot.internal_apps)?);
        tokio::time::timeout(UPDATE_DEADLINE, authority.accept_policy(&snapshot)).await
            .map_err(|_| Error::unavailable("initial egress policy admission timed out"))??;
        if authority.cancellation_token().is_cancelled() {
            return Err(Error::access_denied("runtime authority is cancelled"));
        }
        Ok(Self { authority, dialer, dns: Mutex::new(DnsResolver::new(compiled, resolver)?),
            revision: RwLock::new(Arc::from(snapshot.revision)), gateways })
    }

    pub fn cancellation_token(&self) -> CancellationToken { self.authority.cancellation_token() }

    pub async fn revision(&self) -> Arc<str> { self.revision.read().await.clone() }

    /// `None` is a denied admission; `Err` means its joined stop proof failed.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) async fn admit(&self, key: FlowKey, stop: &CancellationToken) -> Result<Option<Admission>> {
        let deadline = tokio::time::Instant::now() + CONNECT_DEADLINE;
        let cancel = self.cancellation_token();
        let prepared: Result<_> = async {
        let revision = self.revision().await;
        let destination = tokio::select! {
            biased;
            _ = stop.cancelled() => return Err(Error::access_denied("egress admission stopped")),
            _ = cancel.cancelled() => return Err(Error::access_denied("runtime authority was lost")),
            _ = tokio::time::sleep_until(deadline) => return Err(Error::unavailable("egress admission deadline")),
            result = async {
                if key.destination.port() == 53 && self.gateways.contains(&key.destination.ip()) {
                    Ok(Destination::Dns)
                } else if key.transport == Transport::Tcp
                    && pw_pathways::runtime::is_guest_control(key.destination)
                {
                    Ok(Destination::ControlPlane)
                } else {
                    self.dns.lock().await.candidate(key.destination).map(Destination::Forward)
                }
            } => result?,
        };
        let guard = tokio::select! {
            biased;
            _ = stop.cancelled() => return Err(Error::access_denied("egress admission stopped")),
            _ = tokio::time::sleep_until(deadline) => return Err(Error::unavailable("egress admission deadline")),
            _ = cancel.cancelled() => return Err(Error::access_denied("runtime authority was lost")),
            result = self.authority.admit(key, &destination, &revision) => result?,
        };
        Ok((revision, destination, guard))
        }.await;
        let (revision, destination, AuthorityGrant { guard, upstream }) = match prepared {
            Ok(prepared) => prepared,
            Err(_) => return Ok(None),
        };
        let flow_cancel = guard.cancellation_token();
        let has_upstream = upstream.is_some();
        let checked = tokio::select! {
            biased;
            _ = stop.cancelled() => Err(Error::access_denied("egress admission stopped")),
            _ = tokio::time::sleep_until(deadline) => Err(Error::unavailable("egress admission deadline")),
            _ = cancel.cancelled() => Err(Error::access_denied("runtime authority was lost")),
            _ = flow_cancel.cancelled() => Err(Error::access_denied("flow authority was lost")),
            result = async {
                let scoped = matches!(&destination,
                    Destination::Forward(DialTarget::InternalApp { .. }) | Destination::ControlPlane);
                if scoped && key.transport != Transport::Tcp || scoped != has_upstream {
                    return Err(Error::access_denied("scoped stream disagrees with admitted destination"));
                }
                if let Destination::Forward(target) = &destination {
                    self.dns.lock().await.refresh_destination(target).await?;
                }
                if self.revision.read().await.as_ref() != revision.as_ref() {
                    return Err(Error::access_denied("egress policy changed during admission"));
                }
                Ok(())
            } => result,
        };
        if checked.is_err() {
            drop(upstream);
            guard.stop().await?;
            return Ok(None);
        }
        Ok(Some(Admission { key, revision, destination, guard, upstream }))
    }

    /// Called by the engine only after old-revision forwarding and pending admissions have
    /// stopped. Success alone is not the external ACK: the engine publishes its generation.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) async fn install(&self, expected_revision: &str, snapshot: EgressPolicySnapshot) -> Result<()> {
        snapshot.validate()?;
        if self.revision.read().await.as_ref() != expected_revision || snapshot.revision == expected_revision {
            return Err(Error::access_denied("egress policy revision disagreement"));
        }
        let policy = Arc::new(DestinationPolicy::compile(&snapshot.policy, &snapshot.internal_apps)?);
        self.authority.accept_policy(&snapshot).await?;
        if self.cancellation_token().is_cancelled() {
            return Err(Error::access_denied("runtime authority was lost during policy update"));
        }
        self.dns.lock().await.install_policy(policy)?;
        *self.revision.write().await = Arc::from(snapshot.revision);
        Ok(())
    }

    async fn forward(self: Arc<Self>, admitted: AdmittedFlow) -> Result<Result<()>> {
        let AdmittedFlow { flow, admission } = admitted;
        let key = flow.key();
        if key != admission.key || self.revision.read().await.as_ref() != admission.revision.as_ref() {
            drop(flow);
            admission.stop().await?;
            return Ok(Err(Error::access_denied("flow does not own its admitted tuple and revision")));
        }
        admission.guard.run_with_stop_proof(async move {
            match (flow, admission.destination) {
                (Flow::Tcp { mut guest, key }, Destination::ControlPlane) if key.transport == Transport::Tcp => {
                    let mut upstream = admission.upstream
                        .ok_or_else(|| Error::access_denied("guest control-plane stream missing"))?;
                    tokio::io::copy_bidirectional(&mut guest, &mut upstream).await.map_err(Error::unavailable)?;
                    Ok(())
                }
                (Flow::Tcp { mut guest, key }, Destination::Forward(target)) if key.transport == Transport::Tcp => {
                    let mut upstream = match target {
                        DialTarget::InternalApp { .. } => admission.upstream
                            .ok_or_else(|| Error::access_denied("scoped application stream missing"))?,
                        external @ DialTarget::External { .. } => tokio::time::timeout(CONNECT_DEADLINE, self.dialer.dial_tcp(&external)).await
                            .map_err(|_| Error::unavailable("TCP egress connection deadline"))??,
                    };
                    tokio::io::copy_bidirectional(&mut guest, &mut upstream).await.map_err(Error::unavailable)?;
                    Ok(())
                }
                (Flow::Udp { guest, key }, Destination::Forward(target)) if key.transport == Transport::Udp => {
                    let upstream = tokio::time::timeout(CONNECT_DEADLINE, self.dialer.dial_udp(&target)).await
                        .map_err(|_| Error::unavailable("UDP egress connection deadline"))??;
                    pump_datagrams(guest.as_ref(), upstream.as_ref(), key.destination).await
                }
                (Flow::Tcp { mut guest, key }, Destination::Dns) if key.transport == Transport::Tcp => {
                    let mut wire = [0u8; MAX_DNS_WIRE];
                    let mut output = Vec::with_capacity(MAX_DNS_WIRE);
                    loop {
                        let count = tokio::time::timeout(UDP_IDLE, guest.read_u16()).await
                            .map_err(|_| Error::unavailable("DNS stream idle deadline"))?.map_err(Error::unavailable)? as usize;
                        if count == 0 || count > wire.len() { return Err(Error::bad_parameter("oversized TCP DNS question")); }
                        tokio::time::timeout(UDP_IDLE, guest.read_exact(&mut wire[..count])).await
                            .map_err(|_| Error::unavailable("DNS question body deadline"))?.map_err(Error::unavailable)?;
                        self.dns.lock().await.answer(&wire[..count], &mut output).await?;
                        tokio::time::timeout(UDP_IDLE, async {
                            guest.write_u16(output.len() as u16).await?;
                            guest.write_all(&output).await
                        }).await.map_err(|_| Error::unavailable("DNS response deadline"))?.map_err(Error::unavailable)?;
                    }
                }
                (Flow::Udp { guest, key }, Destination::Dns) if key.transport == Transport::Udp => {
                    let mut wire = [0u8; MAX_DNS_WIRE + 1];
                    let mut output = Vec::with_capacity(MAX_DNS_WIRE);
                    loop {
                        let count = tokio::time::timeout(UDP_IDLE, guest.recv(&mut wire)).await
                            .map_err(|_| Error::unavailable("DNS association idle deadline"))?.map_err(Error::unavailable)?;
                        self.dns.lock().await.answer(&wire[..count], &mut output).await?;
                        tokio::time::timeout(UDP_IDLE, guest.send(&output)).await
                            .map_err(|_| Error::unavailable("DNS datagram response deadline"))?.map_err(Error::unavailable)?;
                    }
                }
                _ => Err(Error::access_denied("flow transport disagrees with ownership")),
            }
        }).await
    }

    /// The outer result proves joined cleanup; the inner result preserves the forwarding outcome.
    /// Revocation must deny forwarding without turning proven absence into uncertain ownership.
    pub async fn run(self: Arc<Self>, mut source: impl PacketSource, stop: CancellationToken) -> Result<Result<()>> {
        let mut tasks = JoinSet::new();
        let mut active = BTreeMap::<FlowKey, CancellationToken>::new();
        let authority = self.cancellation_token();
        let mut cleanup_failure = None;
        let result = loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => break Ok(()),
                _ = authority.cancelled() => break Err(Error::access_denied("runtime authority lost")),
                result = tasks.join_next(), if !tasks.is_empty() => {
                    match result {
                        Some(Ok((key, Ok(_)))) => { active.remove(&key); }
                        Some(Ok((_, Err(error)))) => {
                            cleanup_failure = Some(error);
                            break Ok(());
                        }
                        Some(Err(error)) => {
                            cleanup_failure = Some(Error::unavailable(error));
                            break Ok(());
                        }
                        None => {}
                    }
                }
                next = source.next_flow(), if tasks.len() < MAX_FLOWS => match next {
                    Ok(Some(flow)) => {
                        let key = flow.flow.key();
                        if active.contains_key(&key) {
                            drop(flow.flow);
                            tasks.spawn(async move { (key, flow.admission.stop().await.map(|()| Ok(()))) });
                            break Err(Error::access_denied("duplicate owned egress tuple"));
                        }
                        active.insert(key, flow.admission.guard.cancellation_token());
                        let owner = self.clone();
                        tasks.spawn(async move { (key, owner.forward(flow).await) });
                    }
                    Ok(None) => break Ok(()),
                    Err(error) => break Err(error),
                }
            }
        };
        source.close();
        for cancel in active.values() { cancel.cancel(); }
        let stopped = tokio::time::timeout(UPDATE_DEADLINE, async {
            // Queued admissions still require joined guard cleanup before acknowledgement.
            while let Some(flow) = source.next_flow().await? {
                drop(flow.flow);
                tasks.spawn(async move {
                    let key = flow.admission.key;
                    (key, flow.admission.stop().await.map(|()| Ok(())))
                });
            }
            while let Some(joined) = tasks.join_next().await {
                let (_, proof) = joined.map_err(Error::unavailable)?;
                let _work_result = proof?;
            }
            Ok::<(), Error>(())
        }).await;
        match stopped {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                return Err(Error::unavailable("egress forwarding stop remains unproven"));
            }
        }
        if let Some(error) = cleanup_failure { return Err(error); }
        Ok(result)
    }
}


