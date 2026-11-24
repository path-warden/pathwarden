//! Direct asynchronous views of bounded smoltcp buffers; no second TCP byte queue.
use std::{collections::{BTreeMap, VecDeque}, io, net::SocketAddr, pin::Pin, sync::{Arc, Mutex, MutexGuard}, task::{Context, Poll, Waker}};
use async_trait::async_trait;
use smoltcp::{iface::{SocketHandle, SocketSet, SocketStorage}, socket::{tcp, udp}, wire::IpEndpoint};
use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, sync::Notify};
use tokio_util::sync::CancellationToken;
use crate::{flow::{FlowKey, Transport}, forward::{Datagram, TCP_BUFFER, MAX_FLOWS}};

const UDP_PACKETS: usize = 8;
const UDP_BYTES: usize = 1500;
const ENDPOINT_PACKETS: usize = 32;
// Includes socket buffers, forwarding buffers, and bounded forwarded-authority framing.
pub(crate) const FLOW_RESERVATION: usize = 768 * 1024;
pub(crate) const BASE_RESERVATION: usize = 8 * 1024 * 1024;

struct Packet { bytes: [u8; UDP_BYTES], len: usize }
struct DatagramQueue { slots: Box<[Packet]>, head: usize, len: usize }
impl DatagramQueue {
    fn new() -> Self {
        Self { slots: (0..UDP_PACKETS).map(|_| Packet { bytes: [0; UDP_BYTES], len: 0 }).collect(), head: 0, len: 0 }
    }
    fn push(&mut self, bytes: &[u8]) -> bool {
        if self.len == self.slots.len() || bytes.len() > UDP_BYTES { return false; }
        let index = (self.head + self.len) % self.slots.len();
        self.slots[index].bytes[..bytes.len()].copy_from_slice(bytes);
        self.slots[index].len = bytes.len();
        self.len += 1;
        true
    }
    fn pop(&mut self, target: &mut [u8]) -> Option<io::Result<usize>> {
        if self.len == 0 { return None; }
        let packet = &self.slots[self.head];
        let count = packet.len;
        let result = if count > target.len() {
            Err(io::Error::new(io::ErrorKind::InvalidInput, "datagram receive buffer too small"))
        } else {
            target[..count].copy_from_slice(&packet.bytes[..count]);
            Ok(count)
        };
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        Some(result)
    }
}

pub(crate) enum Reserved {
    Tcp(TcpReservation),
    Udp(UdpReservation),
}
pub(crate) struct TcpReservation { receive: Vec<u8>, send: Vec<u8> }
pub(crate) struct UdpReservation(DatagramQueue);
impl Reserved {
    pub fn new(transport: Transport) -> Self {
        match transport {
            Transport::Tcp => Self::Tcp(TcpReservation { receive: vec![0; TCP_BUFFER], send: vec![0; TCP_BUFFER] }),
            Transport::Udp => Self::Udp(UdpReservation(DatagramQueue::new())),
        }
    }
}

struct TcpFlow {
    handle: SocketHandle,
    read: Option<Waker>,
    write: Option<Waker>,
    detached: bool,
    saw_fin: bool,
    graceful: bool,
    cancel: CancellationToken,
}
struct UdpFlow {
    packets: DatagramQueue,
    read: Option<Waker>,
    write: Option<Waker>,
    detached: bool,
    cancel: CancellationToken,
}
enum OwnedFlow { Tcp(TcpFlow), Udp(UdpFlow) }
struct UdpEndpoint { handle: SocketHandle, peers: usize }

pub(crate) struct Stack {
    pub sockets: SocketSet<'static>,
    flows: BTreeMap<FlowKey, OwnedFlow>,
    udp: BTreeMap<SocketAddr, UdpEndpoint>,
    wake: VecDeque<Waker>,
    stopped: bool,
}
pub(crate) struct SharedStack { state: Mutex<Stack>, pub changed: Notify }
fn stopped() -> io::Error { io::Error::new(io::ErrorKind::ConnectionAborted, "egress flow ownership ended") }
fn remember(slot: &mut Option<Waker>, waker: &Waker) {
    if !slot.as_ref().is_some_and(|old| old.will_wake(waker)) { *slot = Some(waker.clone()); }
}
fn queue_wake(queue: &mut VecDeque<Waker>, slot: &mut Option<Waker>) {
    if let Some(waker) = slot.take() { queue.push_back(waker); }
}

impl SharedStack {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { state: Mutex::new(Stack {
            sockets: SocketSet::new((0..MAX_FLOWS).map(|_| SocketStorage::EMPTY).collect::<Vec<_>>()),
            flows: BTreeMap::new(), udp: BTreeMap::new(),
            wake: VecDeque::with_capacity(MAX_FLOWS * 2), stopped: false,
        }), changed: Notify::new() })
    }
    pub fn lock(&self) -> io::Result<MutexGuard<'_, Stack>> {
        self.state.lock().map_err(|_| io::Error::other("egress stack ownership poisoned"))
    }
    /// Invoke executor callbacks without holding the socket mutex.
    pub fn wake_waiters(&self) -> io::Result<()> {
        loop {
            let waker = self.lock()?.wake.pop_front();
            match waker { Some(waker) => waker.wake(), None => return Ok(()) }
        }
    }
    pub fn tcp(self: &Arc<Self>, key: FlowKey) -> TcpStream {
        TcpStream { core: self.clone(), key, write_closed: false }
    }
    pub fn datagram(self: &Arc<Self>, key: FlowKey) -> UdpAssociation {
        UdpAssociation { core: self.clone(), key }
    }
}

impl Stack {
    pub fn len(&self) -> usize { self.flows.len() }
    pub fn owns(&self, key: &FlowKey) -> bool {
        !self.stopped && match self.flows.get(key) {
            Some(OwnedFlow::Tcp(flow)) => !flow.cancel.is_cancelled() || (flow.detached && flow.graceful),
            Some(OwnedFlow::Udp(flow)) => !flow.detached && !flow.cancel.is_cancelled(),
            None => false,
        }
    }
    pub fn contains(&self, key: &FlowKey) -> bool { self.flows.contains_key(key) }
    /// The caller must dispatch the single held SYN and verify the binding immediately.
    pub fn listen(&mut self, key: FlowKey, reservation: TcpReservation, cancel: CancellationToken) -> io::Result<SocketHandle> {
        if self.stopped || self.flows.len() >= MAX_FLOWS || self.flows.contains_key(&key) { return Err(stopped()); }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(reservation.receive),
            tcp::SocketBuffer::new(reservation.send),
        );
        socket.listen(key.destination).map_err(|_| io::Error::other("cannot bind admitted TCP destination"))?;
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(30)));
        let handle = self.sockets.add(socket);
        self.flows.insert(key, OwnedFlow::Tcp(TcpFlow { handle, read: None, write: None,
            detached: false, saw_fin: false, graceful: false, cancel }));
        Ok(handle)
    }
    pub fn bound(&self, key: FlowKey, handle: SocketHandle) -> bool {
        let socket = self.sockets.get::<tcp::Socket>(handle);
        socket.local_endpoint() == Some(IpEndpoint::from(key.destination))
            && socket.remote_endpoint() == Some(IpEndpoint::from(key.guest))
            && matches!(socket.state(), tcp::State::SynReceived | tcp::State::Established)
    }
    pub fn add_udp(&mut self, key: FlowKey, reservation: UdpReservation, cancel: CancellationToken) -> io::Result<()> {
        if self.stopped || self.flows.len() >= MAX_FLOWS || self.flows.contains_key(&key) { return Err(stopped()); }
        let endpoint = match self.udp.entry(key.destination) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; ENDPOINT_PACKETS], vec![0; ENDPOINT_PACKETS * UDP_BYTES]);
                let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; ENDPOINT_PACKETS], vec![0; ENDPOINT_PACKETS * UDP_BYTES]);
                let mut socket = udp::Socket::new(rx, tx);
                socket.bind(key.destination).map_err(|_| io::Error::other("cannot bind admitted UDP destination"))?;
                entry.insert(UdpEndpoint { handle: self.sockets.add(socket), peers: 0 })
            }
        };
        endpoint.peers += 1;
        self.flows.insert(key, OwnedFlow::Udp(UdpFlow { packets: reservation.0, read: None, write: None, detached: false, cancel }));
        Ok(())
    }
    pub fn received(&mut self, key: FlowKey) {
        match key.transport {
            Transport::Tcp => {
                if let Some(OwnedFlow::Tcp(flow)) = self.flows.get_mut(&key) {
                    let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
                    // A passive-open RST makes smoltcp listen again. Each admission owns
                    // exactly one tuple: retire it before another held SYN is dispatched.
                    if socket.state() == tcp::State::Listen { socket.abort(); }
                    flow.saw_fin |= matches!(socket.state(), tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck | tcp::State::TimeWait);
                    queue_wake(&mut self.wake, &mut flow.read);
                    queue_wake(&mut self.wake, &mut flow.write);
                }
            }
            Transport::Udp => {
                let Some(endpoint) = self.udp.get(&key.destination) else { return; };
                let socket = self.sockets.get_mut::<udp::Socket>(endpoint.handle);
                for _ in 0..ENDPOINT_PACKETS {
                    let Ok((payload, metadata)) = socket.recv() else { break; };
                    let Some(local) = metadata.local_address else { continue; };
                    let owner = FlowKey { transport: Transport::Udp, guest: metadata.endpoint.into(),
                        destination: SocketAddr::new(local.into(), key.destination.port()) };
                    if let Some(OwnedFlow::Udp(flow)) = self.flows.get_mut(&owner) {
                        if !flow.detached && !flow.cancel.is_cancelled() && flow.packets.push(payload) {
                            queue_wake(&mut self.wake, &mut flow.read);
                        }
                    }
                }
            }
        }
    }
    pub fn polled(&mut self) {
        for flow in self.flows.values_mut() {
            match flow {
                OwnedFlow::Tcp(flow) => {
                    let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
                    if socket.timeout().is_some() && matches!(socket.state(), tcp::State::Established | tcp::State::CloseWait) {
                        // Bound the handshake, not idle application sessions. Their
                        // lifetime remains controlled by the fresh SessionGuard.
                        socket.set_timeout(None);
                    }
                    if flow.cancel.is_cancelled() && !(flow.detached && flow.graceful) { socket.abort(); }
                    if socket.state() != tcp::State::SynReceived {
                        if socket.can_recv() || !socket.may_recv() { queue_wake(&mut self.wake, &mut flow.read); }
                        if socket.can_send() || !socket.may_send() { queue_wake(&mut self.wake, &mut flow.write); }
                    }
                }
                OwnedFlow::Udp(flow) => {
                    if flow.cancel.is_cancelled() {
                        queue_wake(&mut self.wake, &mut flow.read);
                        queue_wake(&mut self.wake, &mut flow.write);
                    } else {
                        queue_wake(&mut self.wake, &mut flow.write);
                    }
                }
            }
        }
        let Self { flows, sockets, udp, wake, .. } = self;
        flows.retain(|key, flow| {
            let remove = match flow {
                OwnedFlow::Tcp(flow) => flow.detached && sockets.get::<tcp::Socket>(flow.handle).state() == tcp::State::Closed,
                OwnedFlow::Udp(flow) => flow.detached,
            };
            if remove {
                match flow {
                    OwnedFlow::Tcp(flow) => { sockets.remove(flow.handle); queue_wake(wake, &mut flow.read); queue_wake(wake, &mut flow.write); }
                    OwnedFlow::Udp(flow) => {
                        if let Some(endpoint) = udp.get_mut(&key.destination) { endpoint.peers -= 1; }
                        queue_wake(wake, &mut flow.read); queue_wake(wake, &mut flow.write);
                    }
                }
            }
            !remove
        });
        udp.retain(|_, endpoint| {
            if endpoint.peers == 0 { sockets.remove(endpoint.handle); false } else { true }
        });
    }
    pub fn remove(&mut self, key: FlowKey) {
        match self.flows.remove(&key) {
            Some(OwnedFlow::Tcp(mut flow)) => {
                self.sockets.remove(flow.handle);
                queue_wake(&mut self.wake, &mut flow.read); queue_wake(&mut self.wake, &mut flow.write);
            }
            Some(OwnedFlow::Udp(mut flow)) => {
                if let Some(endpoint) = self.udp.get_mut(&key.destination) { endpoint.peers -= 1; }
                queue_wake(&mut self.wake, &mut flow.read); queue_wake(&mut self.wake, &mut flow.write);
                self.udp.retain(|_, endpoint| {
                    if endpoint.peers == 0 { self.sockets.remove(endpoint.handle); false } else { true }
                });
            }
            None => {}
        }
    }
    pub fn stop(&mut self) {
        self.stopped = true;
        while let Some((&key, _)) = self.flows.first_key_value() { self.remove(key); }
    }
}

pub(crate) struct TcpStream { core: Arc<SharedStack>, key: FlowKey, write_closed: bool }
impl AsyncRead for TcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, target: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if target.remaining() == 0 { return Poll::Ready(Ok(())); }
        let mut state = match self.core.lock() { Ok(state) => state, Err(error) => return Poll::Ready(Err(error)) };
        let Stack { sockets, flows, .. } = &mut *state;
        let Some(OwnedFlow::Tcp(flow)) = flows.get_mut(&self.key) else { return Poll::Ready(Err(stopped())); };
        if flow.cancel.is_cancelled() { return Poll::Ready(Err(stopped())); }
        let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
        if socket.can_recv() {
            let result = socket.recv(|bytes| { let count = bytes.len().min(target.remaining()); target.put_slice(&bytes[..count]); (count, ()) })
                .map_err(|_| stopped());
            drop(state); self.core.changed.notify_one();
            Poll::Ready(result)
        } else if socket.state() == tcp::State::SynReceived {
            remember(&mut flow.read, cx.waker()); Poll::Pending
        } else if !socket.may_recv() {
            Poll::Ready(if flow.saw_fin { Ok(()) } else { Err(stopped()) })
        } else { remember(&mut flow.read, cx.waker()); Poll::Pending }
    }
}
impl AsyncWrite for TcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if bytes.is_empty() { return Poll::Ready(Ok(0)); }
        if self.write_closed { return Poll::Ready(Err(stopped())); }
        let mut state = match self.core.lock() { Ok(state) => state, Err(error) => return Poll::Ready(Err(error)) };
        let Stack { sockets, flows, .. } = &mut *state;
        let Some(OwnedFlow::Tcp(flow)) = flows.get_mut(&self.key) else { return Poll::Ready(Err(stopped())); };
        if flow.cancel.is_cancelled() { return Poll::Ready(Err(stopped())); }
        let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
        if socket.can_send() {
            let result = socket.send_slice(bytes).map_err(|_| stopped());
            drop(state); self.core.changed.notify_one(); Poll::Ready(result)
        } else if socket.state() != tcp::State::SynReceived && !socket.may_send() { Poll::Ready(Err(stopped())) }
        else { remember(&mut flow.write, cx.waker()); Poll::Pending }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = match self.core.lock() { Ok(state) => state, Err(error) => return Poll::Ready(Err(error)) };
        let Stack { sockets, flows, .. } = &mut *state;
        let Some(OwnedFlow::Tcp(flow)) = flows.get_mut(&self.key) else { return Poll::Ready(Err(stopped())); };
        if flow.cancel.is_cancelled() { return Poll::Ready(Err(stopped())); }
        let socket = sockets.get::<tcp::Socket>(flow.handle);
        if socket.send_queue() == 0 { Poll::Ready(Ok(())) }
        else if socket.state() == tcp::State::Closed { Poll::Ready(Err(stopped())) }
        else { remember(&mut flow.write, cx.waker()); Poll::Pending }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed { return Poll::Ready(Ok(())); }
        let mut state = match self.core.lock() { Ok(state) => state, Err(error) => return Poll::Ready(Err(error)) };
        let Stack { sockets, flows, .. } = &mut *state;
        let Some(OwnedFlow::Tcp(flow)) = flows.get_mut(&self.key) else { return Poll::Ready(Err(stopped())); };
        if flow.cancel.is_cancelled() { return Poll::Ready(Err(stopped())); }
        let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
        if socket.state() == tcp::State::SynReceived { remember(&mut flow.write, cx.waker()); return Poll::Pending; }
        socket.close();
        drop(state); self.write_closed = true; self.core.changed.notify_one(); Poll::Ready(Ok(()))
    }
}
impl Drop for TcpStream {
    fn drop(&mut self) {
        if let Ok(mut state) = self.core.lock() {
            let Stack { sockets, flows, .. } = &mut *state;
            if let Some(OwnedFlow::Tcp(flow)) = flows.get_mut(&self.key) {
                flow.detached = true;
                flow.graceful = self.write_closed && flow.saw_fin;
                let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
                if flow.graceful { socket.close(); } else { socket.abort(); }
            }
        }
        self.core.changed.notify_one();
    }
}

pub(crate) struct UdpAssociation { core: Arc<SharedStack>, key: FlowKey }
#[async_trait]
impl Datagram for UdpAssociation {
    async fn recv(&self, target: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| {
            let mut state = match self.core.lock() { Ok(state) => state, Err(error) => return Poll::Ready(Err(error)) };
            let Some(OwnedFlow::Udp(flow)) = state.flows.get_mut(&self.key) else { return Poll::Ready(Err(stopped())); };
            if flow.cancel.is_cancelled() || flow.detached { return Poll::Ready(Err(stopped())); }
            if let Some(result) = flow.packets.pop(target) { Poll::Ready(result) }
            else { remember(&mut flow.read, cx.waker()); Poll::Pending }
        }).await
    }
    async fn send(&self, payload: &[u8]) -> io::Result<()> {
        let cap = if self.key.destination.is_ipv4() { 1472 } else { 1452 };
        if payload.len() > cap { return Err(io::Error::new(io::ErrorKind::InvalidInput, "oversized UDP datagram")); }
        std::future::poll_fn(|cx| {
            let mut state = match self.core.lock() { Ok(state) => state, Err(error) => return Poll::Ready(Err(error)) };
            let Stack { sockets, flows, udp, .. } = &mut *state;
            let Some(OwnedFlow::Udp(flow)) = flows.get_mut(&self.key) else { return Poll::Ready(Err(stopped())); };
            if flow.cancel.is_cancelled() || flow.detached { return Poll::Ready(Err(stopped())); }
            let Some(endpoint) = udp.get(&self.key.destination) else { return Poll::Ready(Err(stopped())); };
            let metadata = udp::UdpMetadata { endpoint: self.key.guest.into(), local_address: Some(self.key.destination.ip().into()), meta: Default::default() };
            match sockets.get_mut::<udp::Socket>(endpoint.handle).send_slice(payload, metadata) {
                Ok(()) => { drop(state); self.core.changed.notify_one(); Poll::Ready(Ok(())) }
                Err(udp::SendError::BufferFull) => { remember(&mut flow.write, cx.waker()); Poll::Pending }
                Err(udp::SendError::Unaddressable) => Poll::Ready(Err(stopped())),
            }
        }).await
    }
}
impl Drop for UdpAssociation {
    fn drop(&mut self) {
        if let Ok(mut state) = self.core.lock() {
            if let Some(OwnedFlow::Udp(flow)) = state.flows.get_mut(&self.key) { flow.detached = true; }
        }
        self.core.changed.notify_one();
    }
}
