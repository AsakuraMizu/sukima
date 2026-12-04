//! sukima's own TCP/IP stack: smoltcp on the AF_XDP device. [`Stack::drive`]
//! runs it; TCP connections and DNS queries live in the submodules.

mod dns;
mod tcp;

use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    hash::{BuildHasher as _, RandomState},
    io,
    pin::pin,
    rc::Rc,
    task::{Poll, Waker},
    time::{self as std_time, Duration},
};

use anyhow::Context as _;
use compio::{runtime::fd::PollFd, time};
use futures_util::{FutureExt as _, future, select};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    time::Instant,
    wire::IpCidr,
};
use tracing::info;

pub use self::tcp::TcpStream;
use crate::{config::Config, xdp, xsk::Device};

/// Handle to the stack, shared by the driver and every stream on the single
/// runtime thread.
///
/// A borrow of `state` must never be held across an `.await`: another task
/// borrowing it meanwhile would panic. Waking a waker only schedules its task,
/// so smoltcp waking sockets while the state is borrowed is fine.
#[derive(Clone)]
pub struct Stack {
    state: Rc<RefCell<State>>,
    kick: Rc<Kick>,
}

impl Stack {
    /// Attaches the XDP program to the configured interface and opens the
    /// stack on AF_XDP sockets of all its receive queues. The program
    /// detaches when dropped.
    pub fn start(config: &Config) -> anyhow::Result<(Self, xdp::Program)> {
        let mut program = xdp::Program::attach(&config.interface, config.address.address())?;
        let device = Device::open(&config.interface)
            .with_context(|| format!("open AF_XDP sockets on {}", config.interface))?;
        for (queue, fd) in device.sockets() {
            program.register(queue, fd)?;
        }
        info!(
            "{} on {} ({})",
            config.address,
            config.interface,
            device.mac()
        );
        Ok((Self::new(device, config), program))
    }

    fn new(mut device: Device, config: &Config) -> Self {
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
            state: Rc::new(RefCell::new(State {
                iface,
                device,
                sockets,
                dns,
                closing: vec![],
                next_port: tcp::first_port(seed),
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
            .state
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
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let now = Instant::from_micros(state.epoch.elapsed().as_micros() as i64);
        state.iface.poll(now, &mut state.device, &mut state.sockets);
        tcp::reap(state);
        state.iface.poll_delay(now, &state.sockets).map(Into::into)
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

    /// Wakes the driver to process work a socket queued.
    fn kick(&self) {
        self.kick.pending.set(true);
        if let Some(waker) = self.kick.waker.take() {
            waker.wake();
        }
    }
}

struct State {
    iface: Interface,
    device: Device,
    sockets: SocketSet<'static>,
    dns: SocketHandle,
    /// Sockets closed by their stream, removed once the connection is gone.
    closing: Vec<SocketHandle>,
    next_port: u16,
    /// Start of smoltcp's time, on the monotonic clock so that steps of the
    /// wall clock do not move its timers.
    epoch: std_time::Instant,
}

/// Wakes the driver when a socket has new work for the stack outside of
/// [`Stack::poll`].
#[derive(Default)]
struct Kick {
    pending: Cell<bool>,
    waker: Cell<Option<Waker>>,
}
