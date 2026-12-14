//! sukima's own TCP/IP stack: smoltcp on the AF_XDP device. [`Stack::drive`]
//! runs it; the attachment to the interface, TCP connections and UDP sockets
//! live in the submodules.

mod link;
mod tcp;
mod udp;

use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    future::poll_fn,
    hash::{BuildHasher as _, RandomState},
    io,
    net::Ipv4Addr,
    ops::RangeInclusive,
    pin::pin,
    rc::Rc,
    task::{Poll, Waker},
    time::{self as std_time, Duration},
};

use compio::{runtime::fd::PollFd, time};
use futures_util::{FutureExt as _, future, select};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    socket::Socket,
    time::Instant,
    wire::{EthernetAddress, IpCidr},
};

use self::link::{Events, Link, Seen};
pub use self::{tcp::TcpStream, udp::UdpSocket};
use crate::{config::Config, xsk::Detached};

/// How often the stack tries to attach while it has no link.
const ATTACH_RETRY: Duration = Duration::from_millis(200);
/// Local ports with a dedicated address: the dynamic port range of RFC 6335.
const DEFAULT_PORTS: RangeInclusive<u16> = 49152..=65535;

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
    /// Attaches sukima to the configured interface and opens the stack on it.
    pub fn start(config: &Config) -> anyhow::Result<Self> {
        // The address-only XDP program would also take the host's traffic.
        if config.shared_ports.is_some() {
            anyhow::bail!("shared-ports requires port-aware XDP and shared ARP support");
        }
        let link = Link::attach(&config.interface, config.address.address())?;
        Ok(Self::new(config, link.device.mac(), Some(link)))
    }

    /// Opens the stack with `mac` on `link`, or detached without one.
    fn new(config: &Config, mac: EthernetAddress, mut link: Option<Link>) -> Self {
        let ports = config.shared_ports.clone().unwrap_or(DEFAULT_PORTS);
        assert!(
            *ports.start() > 0 && !ports.is_empty(),
            "invalid local port range {ports:?}"
        );
        let mut iface_config = IfaceConfig::new(mac.into());
        iface_config.random_seed = RandomState::new().hash_one(());
        let mut detached = Detached::default();
        let mut iface = match &mut link {
            Some(link) => Interface::new(iface_config, &mut link.device, Instant::ZERO),
            None => Interface::new(iface_config, &mut detached, Instant::ZERO),
        };
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::Ipv4(config.address))
                .expect("one address fits");
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(config.gateway)
            .expect("one route fits");

        Self {
            state: Rc::new(RefCell::new(State {
                iface,
                interface: config.interface.clone(),
                address: config.address.address(),
                link,
                attach_error: None,
                detached,
                sockets: SocketSet::new(vec![]),
                closing: vec![],
                next_tcp_port: random_port(&ports),
                ports,
                epoch: std_time::Instant::now(),
            })),
            kick: Rc::default(),
        }
    }

    /// Opens a stack that never attaches to an interface, for tests of its
    /// sockets.
    #[cfg(test)]
    pub fn detached(ports: RangeInclusive<u16>) -> Self {
        let config = Config {
            interface: "sukima-test".into(),
            address: smoltcp::wire::Ipv4Cidr::new(Ipv4Addr::new(192, 0, 2, 10), 24),
            shared_ports: Some(ports),
            gateway: Ipv4Addr::new(192, 0, 2, 1),
            dns: vec![],
            listen: None,
            socket: None,
            upstream: None,
            hosts: Default::default(),
            experiment: Default::default(),
        };
        Self::new(&config, EthernetAddress([2, 0, 0, 0, 0, 1]), None)
    }

    /// Runs the stack: processes frames whenever an AF_XDP socket is readable,
    /// a stream kicks it, or a smoltcp timer expires, and keeps the attachment
    /// in line with the interface. Returns only on error.
    pub async fn drive(&self) -> io::Result<()> {
        let mut events = Events::open()?;
        loop {
            // PollFd owns what it polls, so it gets duplicates of the sockets.
            let sockets = match &self.state.borrow().link {
                Some(link) => link
                    .device
                    .sockets()
                    .map(|(_, fd)| fd.try_clone_to_owned().and_then(PollFd::new))
                    .collect::<io::Result<Vec<_>>>()?,
                None => vec![],
            };
            let seen = loop {
                let delay = self.poll();
                let timer = async {
                    match delay {
                        Some(delay) => time::sleep(delay).await,
                        None => future::pending().await,
                    }
                };
                let frames = async {
                    if sockets.is_empty() {
                        future::pending().await
                    } else {
                        future::select_all(sockets.iter().map(|s| Box::pin(s.read_ready())))
                            .await
                            .0
                    }
                };
                // Without sockets there is no link: try to attach again from
                // time to time.
                let retry = async {
                    if sockets.is_empty() {
                        time::sleep(ATTACH_RETRY).await
                    } else {
                        future::pending().await
                    }
                };
                let (mut is_notified, mut is_retry_due) = (false, false);
                select! {
                    ready = pin!(frames.fuse()) => ready?,
                    () = pin!(self.kicked().fuse()) => {}
                    () = pin!(timer.fuse()) => {}
                    ready = pin!(events.ready().fuse()) => {
                        ready?;
                        is_notified = true;
                    }
                    () = pin!(retry.fuse()) => is_retry_due = true,
                }
                if is_retry_due {
                    break Seen::default();
                }
                if is_notified {
                    let state = self.state.borrow();
                    let ifindex = state.link.as_ref().map(|link| link.ifindex);
                    let seen = events.drain(&state.interface, ifindex)?;
                    if seen.is_touched {
                        break seen;
                    }
                }
            };
            // The duplicates would keep the old sockets, and the queues they
            // are bound to, from being released.
            drop(sockets);
            self.reconcile(seen);
        }
    }

    /// Processes received frames, sends what sockets have queued and returns
    /// how long the stack may sleep, if there is a deadline at all.
    fn poll(&self) -> Option<Duration> {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let now = Instant::from_micros(state.epoch.elapsed().as_micros() as i64);
        match &mut state.link {
            Some(link) => state.iface.poll(now, &mut link.device, &mut state.sockets),
            None => state
                .iface
                .poll(now, &mut state.detached, &mut state.sockets),
        };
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
    /// Interface sukima attaches to, by name, so that a replacement is found.
    interface: String,
    /// sukima's own address, which the XDP program steals frames for.
    address: Ipv4Addr,
    /// None while the interface is gone or attaching to it failed.
    link: Option<Link>,
    /// Why the last attempt to attach failed, so that a repeated failure is
    /// reported once.
    attach_error: Option<String>,
    /// Device the stack runs on while there is no link.
    detached: Detached,
    sockets: SocketSet<'static>,
    /// Sockets closed by their stream, removed once the connection is gone.
    closing: Vec<SocketHandle>,
    next_tcp_port: u16,
    /// Local ports the stack's sockets may use.
    ports: RangeInclusive<u16>,
    /// Start of smoltcp's time, on the monotonic clock so that steps of the
    /// wall clock do not move its timers.
    epoch: std_time::Instant,
}

impl State {
    /// Searches the range once, wrapping at its end. Each protocol reports
    /// only its own sockets' ports, so TCP and UDP can use the same number.
    fn free_port(&self, first: u16, port_of: impl Fn(&Socket<'_>) -> Option<u16>) -> Option<u16> {
        let used: HashSet<_> = self
            .sockets
            .iter()
            .filter_map(|(_, socket)| port_of(socket))
            .collect();
        (first..=*self.ports.end())
            .chain(*self.ports.start()..first)
            .find(|port| !used.contains(port))
    }
}

/// Picks a starting port in the inclusive range.
fn random_port(ports: &RangeInclusive<u16>) -> u16 {
    let len = u64::from(ports.end() - ports.start()) + 1;
    let offset = RandomState::new().hash_one(()) % len;
    ports.start() + offset as u16
}

/// Wakes the driver when a socket has new work for the stack outside of
/// [`Stack::poll`].
#[derive(Default)]
struct Kick {
    pending: Cell<bool>,
    waker: Cell<Option<Waker>>,
}
