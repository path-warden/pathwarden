//! In-memory Ethernet tokens. Kernel I/O never runs inside a smoltcp token callback.

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

use crate::packet::FRAME_CAPACITY;

pub(crate) const FRAME_QUEUE: usize = 32;
pub(crate) const PENDING_ADMISSIONS: usize = 64;

pub(crate) struct Frame {
    // The spare byte detects an oversized/truncated TAP frame before parsing it.
    pub bytes: [u8; FRAME_CAPACITY + 1],
    pub len: usize,
}

impl Frame {
    pub fn empty() -> Self {
        Self { bytes: [0; FRAME_CAPACITY + 1], len: 0 }
    }

    pub fn packet(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

struct FrameQueue {
    frames: Box<[Frame]>,
    head: usize,
    len: usize,
}

impl FrameQueue {
    fn new() -> Self {
        Self {
            frames: (0..FRAME_QUEUE).map(|_| Frame::empty()).collect(),
            head: 0,
            len: 0,
        }
    }

    fn has_space(&self) -> bool {
        self.len < self.frames.len()
    }
}

pub(crate) struct EthernetDevice {
    pub incoming: Box<Frame>,
    ready: bool,
    outgoing: FrameQueue,
}

impl EthernetDevice {
    pub fn new() -> Self {
        Self { incoming: Box::new(Frame::empty()), ready: false, outgoing: FrameQueue::new() }
    }

    /// The caller has validated and authorized this one frame. Never stages a batch of SYNs.
    pub fn release_ingress(&mut self) {
        self.ready = true;
    }

    pub fn ingress_pending(&self) -> bool {
        self.ready
    }

    pub fn can_receive(&self) -> bool { !self.ready && self.outgoing.has_space() }

    pub fn io_buffers(&mut self) -> (&mut [u8], Option<&[u8]>) {
        let output = (self.outgoing.len != 0).then(|| self.outgoing.frames[self.outgoing.head].packet());
        (&mut self.incoming.bytes, output)
    }

    pub fn clear(&mut self) {
        self.ready = false;
        self.incoming.len = 0;
        self.outgoing.head = 0;
        self.outgoing.len = 0;
    }

    pub fn outbound(&self) -> Option<&[u8]> {
        (self.outgoing.len != 0).then(|| self.outgoing.frames[self.outgoing.head].packet())
    }

    /// Called only after a complete kernel frame write succeeds.
    pub fn sent(&mut self) {
        if self.outgoing.len != 0 {
            self.outgoing.head = (self.outgoing.head + 1) % self.outgoing.frames.len();
            self.outgoing.len -= 1;
        }
    }
}

pub(crate) struct Receive<'a>(&'a [u8]);
pub(crate) struct Transmit<'a>(&'a mut FrameQueue);

impl RxToken for Receive<'_> {
    fn consume<R, F>(self, f: F) -> R
    where F: FnOnce(&[u8]) -> R {
        f(self.0)
    }
}

impl TxToken for Transmit<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where F: FnOnce(&mut [u8]) -> R {
        // Only smoltcp calls this, using the advertised Ethernet MTU below. A token reserves
        // capacity before dispatch; no allocation, fallible I/O, or silent frame eviction occurs.
        let index = (self.0.head + self.0.len) % self.0.frames.len();
        let frame = &mut self.0.frames[index];
        let result = f(&mut frame.bytes[..len]);
        frame.len = len;
        self.0.len += 1;
        result
    }
}

impl Device for EthernetDevice {
    type RxToken<'a> = Receive<'a>;
    type TxToken<'a> = Transmit<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if !self.ready || !self.outgoing.has_space() {
            return None;
        }
        self.ready = false;
        Some((Receive(self.incoming.packet()), Transmit(&mut self.outgoing)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        self.outgoing.has_space().then_some(Transmit(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = FRAME_CAPACITY;
        capabilities.max_burst_size = Some(FRAME_QUEUE);
        capabilities
    }
}
