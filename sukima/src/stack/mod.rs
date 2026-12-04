//! sukima's own TCP/IP stack: smoltcp on the AF_XDP device. [`Net::drive`]
//! runs it; TCP connections and name resolution live in the submodules.

mod dns;
mod tcp;

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    future::poll_fn,
    hash::{BuildHasher as _, RandomState},
    io,
    net::Ipv4Addr,
    pin::pin,
    rc::Rc,
    task::{Poll, Waker},
    time::{self as std_time, Duration},
};

use compio::{runtime::fd::PollFd, time};
use futures_util::{FutureExt as _, future, select};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    time::Instant,
    wire::IpCidr,
};

use crate::{config::Config, xsk::Device};

/// Handle to the stack, shared by the driver and every stream on the single
/// runtime thread.
///
/// A borrow of `stack` must never be held across an `.await`: another task
/// borrowing it meanwhile would panic. Waking a waker only schedules its task,
/// so smoltcp waking sockets while the stack is borrowed is fine.
#[derive(Clone)]
pub struct Net {
    stack: Rc<RefCell<Stack>>,
    kick: Rc<Kick>,
}

struct Stack {
    iface: Interface,
    device: Device,
    sockets: SocketSet<'static>,
    dns: SocketHandle,
    hosts: HashMap<String, Ipv4Addr>,
    /// Sockets closed by their stream, removed once the connection is gone.
    closing: Vec<SocketHandle>,
    next_port: u16,
    /// Start of smoltcp's time, on the monotonic clock so that steps of the
    /// wall clock do not move its timers.
    epoch: std_time::Instant,
}

/// Wakes the driver when a socket has new work for the stack outside of
/// [`Net::poll`].
#[derive(Default)]
struct Kick {
    pending: Cell<bool>,
    waker: Cell<Option<Waker>>,
}

impl Net {
    pub fn new(mut device: Device, config: &Config) -> Self {
        let seed = RandomState::new().hash_one(());
        let mut iface_config = IfaceConfig::new(device.mac().into());
        iface_config.random_seed = seed;
        let mut iface = Interface::new(iface_config, &mut device, Instant::ZERO);
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::Ipv4(config.address))
                .expect("one address fits");
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(config.gateway)
            .expect("one route fits");

        let mut sockets = SocketSet::new(vec![]);
        let dns = sockets.add(dns::socket(&config.dns));
        Self {
            stack: Rc::new(RefCell::new(Stack {
                iface,
                device,
                sockets,
                dns,
                hosts: config.hosts.clone(),
                closing: vec![],
                next_port: 49152 + (seed % 16384) as u16,
                epoch: std_time::Instant::now(),
            })),
            kick: Rc::default(),
        }
    }

    /// Runs the stack: processes frames whenever an AF_XDP socket is readable,
    /// a stream kicks it, or a smoltcp timer expires. Returns only on error.
    pub async fn drive(&self) -> io::Result<()> {
        // PollFd owns what it polls, so it gets duplicates of the sockets.
        let sockets = self
            .stack
            .borrow()
            .device
            .sockets()
            .map(|(_, fd)| fd.try_clone_to_owned().and_then(PollFd::new))
            .collect::<io::Result<Vec<_>>>()?;
        loop {
            let delay = self.poll();
            let timer = async {
                match delay {
                    Some(delay) => time::sleep(delay).await,
                    None => future::pending().await,
                }
            };
            select! {
                (ready, ..) = future::select_all(sockets.iter().map(|s| Box::pin(s.read_ready()))).fuse() => ready?,
                () = pin!(self.kicked().fuse()) => {}
                () = pin!(timer.fuse()) => {}
            }
        }
    }

    /// Processes received frames, sends what sockets have queued and returns
    /// how long the stack may sleep, if there is a deadline at all.
    fn poll(&self) -> Option<Duration> {
        let mut stack = self.stack.borrow_mut();
        let stack = &mut *stack;
        let now = Instant::from_micros(stack.epoch.elapsed().as_micros() as i64);
        stack.iface.poll(now, &mut stack.device, &mut stack.sockets);
        tcp::reap(stack);
        stack.iface.poll_delay(now, &stack.sockets).map(Into::into)
    }

    /// Resolves when a socket queued work since the last call.
    async fn kicked(&self) {
        poll_fn(|cx| {
            if self.kick.pending.replace(false) {
                Poll::Ready(())
            } else {
                self.kick.waker.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        })
        .await
    }

    fn kick(&self) {
        self.kick.pending.set(true);
        if let Some(waker) = self.kick.waker.take() {
            waker.wake();
        }
    }
}
