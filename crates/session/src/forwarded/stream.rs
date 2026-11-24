//! Data credit is returned only after the application consumes bytes. This keeps
//! the wire reader available for authority frames even when application I/O stalls.
use std::{future::poll_fn, io, pin::Pin, sync::{Arc, atomic::{AtomicUsize, Ordering}}, task::{Context, Poll}};
use futures::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

pub(super) const WINDOW: usize = super::MAX_DATA * 2;

#[derive(Default)]
pub(super) struct Consumed {
    bytes: AtomicUsize,
    waker: AtomicWaker,
}
impl Consumed {
    pub(super) async fn next(&self) -> usize {
        poll_fn(|cx| {
            self.waker.register(cx.waker());
            match self.bytes.swap(0, Ordering::AcqRel) {
                0 => Poll::Pending,
                count => Poll::Ready(count),
            }
        }).await
    }
}

/// Application bytes beneath a forwarded guard. Half-close is directional; reading
/// releases bounded wire credit without allowing application backpressure to stall freshness.
pub struct ForwardedStream {
    inner: DuplexStream,
    consumed: Arc<Consumed>,
}

pub(super) fn pair() -> (ForwardedStream, DuplexStream, Arc<Consumed>) {
    let (inner, wire) = tokio::io::duplex(WINDOW);
    let consumed = Arc::new(Consumed::default());
    (ForwardedStream { inner, consumed: consumed.clone() }, wire, consumed)
}

impl AsyncRead for ForwardedStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buffer);
        let count = buffer.filled().len() - before;
        if count != 0 {
            self.consumed.bytes.fetch_add(count, Ordering::Release);
            self.consumed.waker.wake();
        }
        result
    }
}
impl AsyncWrite for ForwardedStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buffer)
    }
    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffers: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, buffers)
    }
    fn is_write_vectored(&self) -> bool { self.inner.is_write_vectored() }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(super) fn receive_credit(available: &mut usize, bytes: &[u8]) -> pw_errs::Result<()> {
    let count = u32::from_be_bytes(bytes.try_into()
        .map_err(|_| pw_errs::Error::bad_parameter("invalid data credit frame"))?) as usize;
    if count == 0 || count > WINDOW - *available {
        return Err(pw_errs::Error::bad_parameter("unsolicited or excessive data credit"));
    }
    *available += count;
    Ok(())
}

pub(super) fn receive_data(available: &mut usize, count: usize) -> pw_errs::Result<()> {
    if count == 0 || count > *available {
        return Err(pw_errs::Error::bad_parameter("forwarded data exceeds receive credit"));
    }
    *available -= count;
    Ok(())
}
