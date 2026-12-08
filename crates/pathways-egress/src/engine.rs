//! A bounded Ethernet-to-transport engine. Authority precedes releasing the held first packet.
use std::{collections::{BTreeMap, VecDeque}, io, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, sync::Arc, time::Duration};
use pw_errs::{Error, Result};
use smoltcp::{iface::{Config, Interface}, wire::{EthernetAddress, HardwareAddress, IpCidr}};
use tokio::{sync::{mpsc, oneshot, watch}, task::JoinSet, time::{Instant, timeout_at}};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use crate::{device::{EthernetDevice, Frame, PENDING_ADMISSIONS}, flow::{FlowKey, Transport},
    forward::{MAX_FLOWS, RUNTIME_BUDGET}, interceptor::{Admission, AdmittedFlow, EgressInterceptor, Flow, UPDATE_DEADLINE},
    network::PreparedNetwork, packet::{classify_frame, LinkConfig, PacketKind, FRAME_CAPACITY},
    stack::{SharedStack, Reserved, BASE_RESERVATION, FLOW_RESERVATION}};
use pw_pathways::{EgressPolicySnapshot, EgressStatus};

const COMMAND_QUEUE: usize = 32;
enum Command {
    Update { expected: String, snapshot: EgressPolicySnapshot, deadline: Instant, reply: oneshot::Sender<Result<EgressStatus>> },
    Stop { deadline: Instant, reply: oneshot::Sender<Result<()>> },
}
#[derive(Clone)]
pub struct EngineHandle { commands: mpsc::Sender<Command>, status: watch::Receiver<EgressStatus>, fence: CancellationToken }
impl EngineHandle {
    pub fn status(&self) -> EgressStatus { self.status.borrow().clone() }
    pub async fn update(&self, expected_revision: String, snapshot: EgressPolicySnapshot) -> Result<EgressStatus> {
        snapshot.validate()?;
        let deadline = Instant::now() + UPDATE_DEADLINE;
        let (reply, result) = oneshot::channel();
        if self.commands.try_send(Command::Update { expected: expected_revision, snapshot, deadline, reply }).is_err() {
            self.fence.cancel(); return Err(Error::unavailable("egress command queue full or closed"));
        }
        match timeout_at(deadline, result).await {
            Ok(Ok(result)) => result,
            _ => { self.fence.cancel(); Err(Error::unavailable("egress update acknowledgement missing; engine fenced")) }
        }
    }
    pub async fn stop(&self) -> Result<()> {
        if self.status().stopped { return Ok(()); }
        let deadline = Instant::now() + UPDATE_DEADLINE;
        let (reply, result) = oneshot::channel();
        if self.commands.try_send(Command::Stop { deadline, reply }).is_err() {
            self.fence.cancel(); return Err(Error::unavailable("egress stop could not be queued"));
        }
        match timeout_at(deadline, result).await {
            Ok(Ok(result)) => result,
            _ => { self.fence.cancel(); Err(Error::unavailable("egress stop remains unproven")) }
        }
    }
}
type Decision = Result<Option<Admission>>;
struct Pending { frame: Box<Frame>, resources: Reserved, decision: Option<Decision> }
struct Forwarding { sender: mpsc::Sender<AdmittedFlow>, stop: CancellationToken, task: AbortOnDropHandle<Result<Result<()>>> }
impl Drop for Forwarding { fn drop(&mut self) { self.stop.cancel(); } }
enum Event {
    Command(Option<Command>), Read(io::Result<usize>), Write(io::Result<()>),
    Wake, Timer, Lost, Fenced,
}

/// Fixed-capacity ownership pool: held packets move by pointer, never by copying frames.
struct FramePool {
    slots: [Option<Box<Frame>>; PENDING_ADMISSIONS],
    available: usize,
}
impl FramePool {
    fn new() -> Self {
        Self { slots: std::array::from_fn(|_| Some(Box::new(Frame::empty()))), available: PENDING_ADMISSIONS }
    }
    fn pop(&mut self) -> Option<Box<Frame>> {
        let index = self.available.checked_sub(1)?;
        let frame = self.slots.get_mut(index)?.take()?;
        self.available = index;
        Some(frame)
    }
    fn push(&mut self, frame: Box<Frame>) -> Result<()> {
        let slot = self.slots.get_mut(self.available).filter(|slot| slot.is_none())
            .ok_or_else(|| Error::unavailable("held packet ownership pool overflow"))?;
        *slot = Some(frame);
        self.available += 1;
        Ok(())
    }
}

pub struct EgressEngine {
    network: Option<PreparedNetwork>, link: LinkConfig, interceptor: Arc<EgressInterceptor>, core: Arc<SharedStack>,
    iface: Interface, device: EthernetDevice, origin: Instant, commands: mpsc::Receiver<Command>,
    status: watch::Sender<EgressStatus>, fence: CancellationToken,
    pending: BTreeMap<FlowKey, Pending>, decisions: JoinSet<(FlowKey, Decision)>, ready: VecDeque<FlowKey>,
    free_frames: FramePool, admission_stop: CancellationToken, forwarding: Option<Forwarding>,
    stop_reply: Option<oneshot::Sender<Result<()>>>, stop_deadline: Option<Instant>, forwarding_unproven: bool,
}
impl EgressEngine {
    pub async fn prepare(network: PreparedNetwork, link: LinkConfig, interceptor: Arc<EgressInterceptor>, generation: u64)
        -> Result<(Self, EngineHandle)> {
        if generation == 0 { return Err(Error::bad_parameter("egress generation must be nonzero")); }
        link.validate().map_err(Error::bad_parameter)?;
        if network.probe_guest.is_some() { return Err(Error::bad_parameter("diagnostic caller must own its guest TAP before preparing the engine")); }
        if interceptor.cancellation_token().is_cancelled() { return Err(Error::access_denied("runtime authority lost")); }
        let mut device = EthernetDevice::new();
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(link.gateway_mac)));
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut device, smoltcp::time::Instant::from_millis(0));
        let mut full = false;
        iface.update_ip_addrs(|addresses| {
            for address in [IpCidr::new(link.gateway_v4.into(), 24), IpCidr::new(link.gateway_v6.into(), 64),
                IpCidr::new(link.gateway_link_local().into(), 64)] {
                full |= addresses.push(address).is_err();
            }
        });
        if full { return Err(Error::unavailable("packet stack address capacity insufficient")); }
        iface.set_any_ip(true); // Every guest frame is gated before this broad IP acceptance.
        let revision = interceptor.revision().await.to_string();
        let (status, status_rx) = watch::channel(EgressStatus { generation, revision, ready: false, stopped: false });
        let (commands_tx, commands) = mpsc::channel(COMMAND_QUEUE);
        let fence = CancellationToken::new();
        let handle = EngineHandle { commands: commands_tx, status: status_rx, fence: fence.clone() };
        Ok((Self { network: Some(network), link, interceptor, core: SharedStack::new(), iface, device,
            origin: Instant::now(), commands, status, fence, pending: BTreeMap::new(), decisions: JoinSet::new(),
            ready: VecDeque::with_capacity(PENDING_ADMISSIONS),
            free_frames: FramePool::new(),
            admission_stop: CancellationToken::new(), forwarding: None, stop_reply: None, stop_deadline: None, forwarding_unproven: false }, handle))
    }
    fn timestamp(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_millis(self.origin.elapsed().as_millis().min(i64::MAX as u128) as i64)
    }
    fn start_forwarding(&mut self) {
        let (sender, receiver) = mpsc::channel(PENDING_ADMISSIONS);
        let stop = CancellationToken::new();
        let task = AbortOnDropHandle::new(tokio::spawn(self.interceptor.clone().run(receiver, stop.clone())));
        self.forwarding = Some(Forwarding { sender, stop, task });
    }
    pub async fn run(mut self) -> Result<()> {
        self.start_forwarding();
        self.status.send_modify(|status| status.ready = true);
        let result = self.drive().await;
        self.status.send_modify(|status| status.ready = false);
        let deadline = self.stop_deadline.unwrap_or_else(|| Instant::now() + UPDATE_DEADLINE);
        let mut stopped = timeout_at(deadline, self.finish(deadline)).await
            .map_err(|_| Error::unavailable("egress shutdown deadline exceeded")).and_then(|result| result);
        if stopped.is_ok() && self.forwarding_unproven {
            stopped = Err(Error::unavailable("an earlier flow stop remains unproven"));
        }
        if stopped.is_ok() { self.status.send_modify(|status| status.stopped = true); }
        if let Some(reply) = self.stop_reply.take() {
            let acknowledgement = stopped.as_ref().map(|_| ()).map_err(|error| Error::unavailable(error.to_string()));
            let _ = reply.send(acknowledgement);
        }
        stopped?;
        result
    }
    async fn drive(&mut self) -> Result<()> {
        let authority = self.interceptor.cancellation_token();
        loop {
            if self.fence.is_cancelled() || authority.is_cancelled() { return Err(Error::access_denied("egress authority fenced")); }
            match self.commands.try_recv() {
                Ok(command) => { if self.command(command).await? { return Ok(()); } continue; }
                Err(mpsc::error::TryRecvError::Disconnected) => return Ok(()),
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            if self.forwarding.as_ref().is_some_and(|forwarding| forwarding.task.is_finished()) {
                self.forwarding_unproven = true;
                return Err(Error::unavailable("egress forwarding owner exited"));
            }
            if self.device.can_receive() {
                if let Err(error) = self.release_decision().await {
                    self.forwarding_unproven = true;
                    return Err(error);
                }
            }
            let now = self.timestamp();
            let delay = {
                let mut core = self.core.lock().map_err(Error::unavailable)?;
                core.polled();
                self.iface.poll_maintenance(now);
                if self.device.outbound().is_none() {
                    self.iface.poll_egress(now, &mut self.device, &mut core.sockets);
                    core.polled();
                }
                self.iface.poll_delay(now, &core.sockets)
                    .map(|delay| Duration::from_millis(delay.total_millis()))
                    .unwrap_or(Duration::from_secs(1)).clamp(Duration::from_millis(1), Duration::from_secs(1))
            };
            self.core.wake_waiters().map_err(Error::unavailable)?;
            let can_read = self.device.can_receive();
            let network = self.network.as_ref().ok_or_else(|| Error::unavailable("network owner missing"))?;
            let (input, output) = self.device.io_buffers();
            let write = async {
                let Some(bytes) = output else { return Err(io::Error::other("no queued frame")); };
                network.engine.write_checked(bytes, || {
                    let core = self.core.lock()?;
                    if self.fence.is_cancelled() || authority.is_cancelled() || !outgoing_allowed(bytes, &core) {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "queued flow no longer owns transmission"));
                    }
                    Ok(core)
                }).await
            };
            let event = tokio::select! {
                command = self.commands.recv() => Event::Command(command),
                _ = self.fence.cancelled() => Event::Fenced,
                _ = authority.cancelled() => Event::Fenced,
                _ = network.owner.lost() => Event::Lost,
                decision = self.decisions.join_next(), if !self.decisions.is_empty() => {
                    match decision {
                        Some(Ok((key, decision))) => {
                            if let Some(pending) = self.pending.get_mut(&key) {
                                pending.decision = Some(decision);
                                self.ready.push_back(key);
                            } else {
                                self.forwarding_unproven = true;
                                if let Some(admission) = decision? { admission.stop().await?; }
                                return Err(Error::unavailable("admission lost its reserved tuple"));
                            }
                        }
                        Some(Err(error)) => {
                            self.forwarding_unproven = true;
                            return Err(Error::unavailable(error));
                        }
                        None => {}
                    }
                    Event::Wake
                },
                result = write, if output.is_some() => Event::Write(result),
                read = network.engine.read_frame(input), if can_read => Event::Read(read),
                _ = self.core.changed.notified() => Event::Wake,
                _ = tokio::time::sleep(delay) => Event::Timer,
            };
            match event {
                Event::Fenced => return Err(Error::access_denied("runtime egress authority lost")),
                Event::Lost => return Err(Error::unavailable("private network namespace owner lost")),
                Event::Command(Some(command)) => { if self.command(command).await? { return Ok(()); } }
                Event::Command(None) => return Ok(()),
                Event::Write(Ok(())) => self.device.sent(),
                Event::Write(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied => self.device.sent(),
                Event::Write(Err(error)) | Event::Read(Err(error)) => return Err(Error::unavailable(error)),
                Event::Read(Ok(0)) => return Err(Error::unavailable("TAP closed")),
                Event::Read(Ok(count)) => { self.device.incoming.len = count; self.ingress()?; }
                Event::Wake | Event::Timer => {}
            }
        }
    }
    fn ingress(&mut self) -> Result<()> {
        if self.device.incoming.len > FRAME_CAPACITY { return Ok(()); }
        let Some(packet) = classify_frame(self.device.incoming.packet(), &self.link) else { return Ok(()); };
        let (key, sequence) = match packet {
            PacketKind::Gateway => {
                let now = self.timestamp();
                let mut core = self.core.lock().map_err(Error::unavailable)?;
                self.device.release_ingress();
                self.iface.poll_ingress_single(now, &mut self.device, &mut core.sockets);
                return Ok(());
            }
            PacketKind::Tcp { key, initial_syn } => (key, initial_syn),
            PacketKind::Udp { key } => (key, None),
        };
        {
            let mut core = self.core.lock().map_err(Error::unavailable)?;
            if core.contains(&key) {
                if core.owns(&key) {
                    let now = self.timestamp();
                    self.device.release_ingress();
                    self.iface.poll_ingress_single(now, &mut self.device, &mut core.sockets);
                    core.received(key);
                }
                return Ok(());
            }
            // Leave the first packet untouched for both retransmissions and changed SYNs.
            if self.pending.contains_key(&key) { return Ok(()); }
            let owners = core.len() + self.pending.len();
            if owners >= MAX_FLOWS || BASE_RESERVATION + (owners + 1) * FLOW_RESERVATION > RUNTIME_BUDGET { return Ok(()); }
        }
        if (key.transport == Transport::Tcp && sequence.is_none()) || self.pending.len() >= PENDING_ADMISSIONS { return Ok(()); }
        let Some(spare) = self.free_frames.pop() else { return Ok(()); };
        let resources = Reserved::new(key.transport);
        let frame = std::mem::replace(&mut self.device.incoming, spare);
        self.pending.insert(key, Pending { frame, resources, decision: None });
        let interceptor = self.interceptor.clone();
        let stop = self.admission_stop.clone();
        self.decisions.spawn(async move { (key, interceptor.admit(key, &stop).await) });
        Ok(())
    }
    async fn release_decision(&mut self) -> Result<()> {
        let Some(key) = self.ready.pop_front() else { return Ok(()); };
        let Some(mut pending) = self.pending.remove(&key) else { return Err(Error::unavailable("ready admission missing")); };
        let decision = pending.decision.take().ok_or_else(|| Error::unavailable("admission has no decision"))?;
        let admission = match decision {
            Ok(Some(admission)) => admission,
            Ok(None) => { self.free_frames.push(pending.frame)?; return Ok(()); }
            Err(error) => { self.forwarding_unproven = true; return Err(error); }
        };
        if admission.guard.cancellation_token().is_cancelled() || admission.revision != self.interceptor.revision().await {
            self.free_frames.push(pending.frame)?; admission.stop().await?; return Ok(());
        }
        let forwarding = self.forwarding.as_ref().ok_or_else(|| Error::unavailable("forwarding owner missing"))?;
        let permit = match forwarding.sender.try_reserve() {
            Ok(permit) => permit,
            Err(_) => { self.free_frames.push(pending.frame)?; admission.stop().await?; return Ok(()); }
        };
        let now = self.timestamp();
        let flow = {
            let mut core = self.core.lock().map_err(Error::unavailable)?;
            let cancel = admission.guard.cancellation_token();
            let result = match pending.resources {
                Reserved::Tcp(reservation) => {
                    let handle = core.listen(key, reservation, cancel).map_err(Error::unavailable)?;
                    std::mem::swap(&mut self.device.incoming, &mut pending.frame);
                    self.device.release_ingress();
                    self.iface.poll_ingress_single(now, &mut self.device, &mut core.sockets);
                    if self.device.ingress_pending() || !core.bound(key, handle) {
                        core.remove(key); None
                    } else {
                        core.received(key);
                        Some(Flow::Tcp { key, guest: Box::new(self.core.tcp(key)) })
                    }
                }
                Reserved::Udp(reservation) => {
                    core.add_udp(key, reservation, cancel).map_err(Error::unavailable)?;
                    std::mem::swap(&mut self.device.incoming, &mut pending.frame);
                    self.device.release_ingress();
                    self.iface.poll_ingress_single(now, &mut self.device, &mut core.sockets);
                    core.received(key);
                    Some(Flow::Udp { key, guest: Box::new(self.core.datagram(key)) })
                }
            };
            self.free_frames.push(pending.frame)?;
            result
        };
        if let Some(flow) = flow { permit.send(AdmittedFlow { flow, admission }); }
        else { admission.stop().await?; }
        Ok(())
    }
    async fn command(&mut self, command: Command) -> Result<bool> {
        match command {
            Command::Stop { deadline, reply } => { self.stop_deadline = Some(deadline); self.stop_reply = Some(reply); Ok(true) }
            Command::Update { expected, snapshot, deadline, reply } => {
                self.status.send_modify(|status| status.ready = false);
                let changed = timeout_at(deadline, async {
                    self.stop_flows().await?;
                    self.interceptor.install(&expected, snapshot).await?;
                    if self.fence.is_cancelled() || self.interceptor.cancellation_token().is_cancelled() {
                        return Err(Error::access_denied("authority lost during policy installation"));
                    }
                    self.core = SharedStack::new();
                    self.admission_stop = CancellationToken::new();
                    self.start_forwarding();
                    let revision = self.interceptor.revision().await.to_string();
                    self.status.send_modify(|status| { status.revision = revision; status.ready = true; });
                    Ok(self.status.borrow().clone())
                }).await.map_err(|_| Error::unavailable("policy cutover exceeded deadline")).and_then(|result| result);
                match changed {
                    Ok(status) => { reply.send(Ok(status)).map_err(|_| Error::unavailable("policy acknowledgement receiver lost"))?; Ok(false) }
                    Err(error) => {
                        let message = error.to_string(); let _ = reply.send(Err(error));
                        Err(Error::unavailable(message))
                    }
                }
            }
        }
    }
    async fn stop_flows(&mut self) -> Result<()> {
        let previously_unproven = self.forwarding_unproven;
        self.forwarding_unproven = true;
        self.core.lock().map_err(Error::unavailable)?.stop();
        self.core.wake_waiters().map_err(Error::unavailable)?;
        self.device.clear(); self.admission_stop.cancel(); self.ready.clear();
        let mut cleanup = JoinSet::new();
        let mut failure = None;
        for (_, pending) in std::mem::take(&mut self.pending) {
            if let Err(error) = self.free_frames.push(pending.frame) { failure.get_or_insert(error); }
            match pending.decision {
                Some(Ok(Some(admission))) => { cleanup.spawn(admission.stop()); }
                Some(Err(error)) => { failure.get_or_insert(error); }
                _ => {}
            }
        }
        let forwarding = self.forwarding.take();
        if let Some(forwarding) = &forwarding { forwarding.stop.cancel(); }
        let decisions = &mut self.decisions;
        let pending_stopped = async {
            while let Some(joined) = decisions.join_next().await {
                match joined.map_err(Error::unavailable).and_then(|(_, decision)| decision) {
                    Ok(Some(admission)) => { cleanup.spawn(admission.stop()); }
                    Ok(None) => {}
                    Err(error) => { failure.get_or_insert(error); }
                }
            }
            while let Some(joined) = cleanup.join_next().await {
                if let Err(error) = joined.map_err(Error::unavailable).and_then(|result| result) {
                    failure.get_or_insert(error);
                }
            }
            failure.map_or(Ok(()), Err)
        };
        let forwarding_stopped = async {
            if let Some(mut forwarding) = forwarding {
                // A denied forwarding outcome is distinct from failure to join its resources.
                let _work_result = (&mut forwarding.task).await.map_err(Error::unavailable)??;
            }
            Ok::<(), Error>(())
        };
        let (pending, forwarding) = tokio::join!(pending_stopped, forwarding_stopped);
        pending?; forwarding?;
        self.forwarding_unproven = previously_unproven;
        Ok(())
    }
    async fn finish(&mut self, deadline: Instant) -> Result<()> {
        let network = self.network.take();
        let stopped_network = async {
            if let Some(PreparedNetwork { mut owner, engine, probe_guest }) = network {
                drop(engine); drop(probe_guest); owner.stop(deadline).await?;
            }
            Ok::<(), Error>(())
        };
        let (flows, network) = tokio::join!(self.stop_flows(), stopped_network);
        flows?; network?;
        Ok(())
    }
}
impl Drop for EgressEngine {
    fn drop(&mut self) {
        self.status.send_modify(|status| status.ready = false);
        self.fence.cancel(); self.admission_stop.cancel();
        if let Ok(mut core) = self.core.lock() { core.stop(); }
        let _ = self.core.wake_waiters();
    }
}

fn outgoing_allowed(frame: &[u8], core: &crate::stack::Stack) -> bool {
    if frame.len() < 14 { return false; }
    let (protocol, source, destination, offset) = match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0806 => return true,
        0x0800 if frame.len() >= 34 => {
            let offset = 14 + usize::from(frame[14] & 15) * 4;
            let source = IpAddr::V4(Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]));
            let destination = IpAddr::V4(Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]));
            (frame[23], source, destination, offset)
        }
        0x86dd if frame.len() >= 54 => {
            if frame[20] == 58 { return frame.get(54).is_some_and(|kind| matches!(kind, 135 | 136)); }
            let (Ok(source), Ok(destination)) = (<[u8; 16]>::try_from(&frame[22..38]), <[u8; 16]>::try_from(&frame[38..54])) else { return false; };
            (frame[20], IpAddr::V6(Ipv6Addr::from(source)), IpAddr::V6(Ipv6Addr::from(destination)), 54)
        }
        _ => return false,
    };
    if frame.len() < offset + 4 { return false; }
    let transport = match protocol { 6 => Transport::Tcp, 17 => Transport::Udp, _ => return false };
    core.owns(&FlowKey { transport,
        destination: SocketAddr::new(source, u16::from_be_bytes([frame[offset], frame[offset + 1]])),
        guest: SocketAddr::new(destination, u16::from_be_bytes([frame[offset + 2], frame[offset + 3]])) })
}
