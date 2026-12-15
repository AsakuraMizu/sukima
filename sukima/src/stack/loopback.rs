//! A loopback device for tests: frames the stack sends come back to it, so
//! sockets of the stack can connect to its own address.

use std::{
    collections::VecDeque,
    future::{self, poll_fn},
    net::Ipv4Addr,
    pin::pin,
    task::Poll,
    time::Duration,
};

use compio::time;
use futures_util::{FutureExt as _, select};
use smoltcp::{
    phy::{self, DeviceCapabilities, Medium},
    time::Instant,
};

use super::{Parts, Stack};

/// The address of [`Stack::detached`].
pub const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

/// A device that receives the frames it sends, in order.
#[derive(Default)]
pub struct Loopback {
    frames: VecDeque<Vec<u8>>,
    /// Whether frames sent from now on are lost rather than coming back.
    pub is_cut: bool,
    /// Copies of the frames sent, once set to record them.
    pub sent: Option<Vec<Vec<u8>>>,
}

impl Loopback {
    /// Returns the frames sent and not yet received.
    pub fn frames(&self) -> impl Iterator<Item = &[u8]> {
        self.frames.iter().map(Vec::as_slice)
    }

    /// Removes the frames sent and not yet received, as if they were lost,
    /// and returns them.
    pub fn take(&mut self) -> Vec<Vec<u8>> {
        self.frames.drain(..).collect()
    }

    /// Makes `frame` the next frame received.
    pub fn inject(&mut self, frame: Vec<u8>) {
        self.frames.push_front(frame);
    }
}

impl phy::Device for Loopback {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let frame = self.frames.pop_front()?;
        Some((Rx(frame), Tx(self)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

pub struct Rx(Vec<u8>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

pub struct Tx<'a>(&'a mut Loopback);

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        if let Some(sent) = &mut self.0.sent {
            sent.push(frame.clone());
        }
        if !self.0.is_cut {
            self.0.frames.push_back(frame);
        }
        result
    }
}

impl Stack {
    /// Does what [`Stack::poll`] does without a link, on `device` at `now`.
    pub(super) fn poll_on(&self, device: &mut Loopback, now: Instant) -> Option<Duration> {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let mut parts = Parts {
            iface: &mut state.iface,
            sockets: &mut state.sockets,
            listeners: &mut state.listeners,
            closing: &mut state.closing,
        };
        parts.poll_on(now, device).map(Into::into)
    }

    /// Runs the stack on a loopback device of its own, as [`Stack::drive`]
    /// runs it on the link. Never returns.
    pub async fn drive_looped(&self) {
        let mut device = Loopback::default();
        loop {
            let now = self.state.borrow().now();
            let delay = self.poll_on(&mut device, now);
            if !device.frames.is_empty() {
                // Frames sent come back at once: take them in, but let the
                // other tasks run first.
                yield_now().await;
                continue;
            }
            let timer = async {
                match delay {
                    Some(delay) => time::sleep(delay).await,
                    None => future::pending().await,
                }
            };
            select! {
                () = pin!(self.kicked().fuse()) => {}
                () = pin!(timer.fuse()) => {}
            }
        }
    }
}

/// Lets the other tasks of the runtime run once.
async fn yield_now() {
    let mut is_yielded = false;
    poll_fn(|cx| {
        if is_yielded {
            Poll::Ready(())
        } else {
            is_yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await
}
