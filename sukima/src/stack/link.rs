//! sukima's attachment to its interface: the XDP program and the AF_XDP sockets
//! it feeds. A change in receive queues replaces only the sockets. Replacing
//! the interface also replaces the program; the stack and its connections stay.

use std::{
    io,
    net::Ipv4Addr,
    ops::RangeInclusive,
    os::fd::{AsFd, BorrowedFd},
};

use anyhow::Context as _;
use compio::runtime::fd::PollFd;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    link::{LinkAttribute, LinkMessage},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use smoltcp::wire::EthernetAddress;
use tracing::{info, warn};

use super::{
    Stack, State,
    arp::{Arp, Probe},
};
use crate::{
    config::{Config, XdpMode},
    xdp,
    xsk::{self, Device},
};

/// Netlink messages in one datagram start at multiples of this.
const NLMSG_ALIGNTO: usize = 4;

pub(super) struct Link {
    /// Absent between closing the old queues and binding their replacements.
    pub(super) device: Option<Device>,
    program: xdp::Program,
    /// Mirrored ARP, present only for a shared address.
    pub(super) arp: Option<Arp>,
    pub(super) probe: Probe,
    pub(super) ifindex: u32,
}

impl Link {
    /// Installs the classifier before opening any sockets: attaching in native
    /// mode can change the number of receive queues (virtio_net adds queues
    /// for XDP transmission), so they are counted only afterwards.
    fn attach(
        ifindex: u32,
        mode: XdpMode,
        address: Ipv4Addr,
        shared_ports: Option<&RangeInclusive<u16>>,
        gateway: Ipv4Addr,
    ) -> anyhow::Result<Self> {
        let mut program = xdp::Program::attach(ifindex, mode, address, shared_ports)?;
        let arp = match shared_ports {
            Some(_) => Some(Arp {
                frames: program.take_arp()?,
            }),
            None => None,
        };
        Ok(Self {
            device: None,
            program,
            arp,
            probe: Probe::new(gateway),
            ifindex,
        })
    }

    /// Watches both ingress paths only while the device can transmit replies.
    pub(super) fn inputs(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        self.device.iter().flat_map(|device| {
            device
                .sockets()
                .map(|(_, fd)| fd)
                .chain(self.arp.iter().map(|arp| arp.frames.as_fd()))
        })
    }

    /// Binds every receive queue. Closing an AF_XDP socket removes its
    /// XSKMAP entries, including on a partially failed registration.
    fn bind(&mut self, interface: &str, address: Ipv4Addr) -> anyhow::Result<EthernetAddress> {
        let device = Device::open(interface)
            .with_context(|| format!("open AF_XDP sockets on {interface}"))?;
        anyhow::ensure!(
            read_ifindex(interface)? == self.ifindex,
            "{interface} replaced"
        );
        for (queue, fd) in device.sockets() {
            self.program.register(queue, fd)?;
        }
        if let Some(arp) = &mut self.arp {
            arp.reset();
        }
        self.probe.reset();
        let mac = device.mac();
        let queues = device.sockets().len();
        info!("{address} on {interface} ({mac}, {queues} queues)");
        self.device = Some(device);
        Ok(mac)
    }
}

impl Stack {
    /// Attaches sukima to the configured interface and opens the stack on it.
    pub fn start(config: &Config) -> anyhow::Result<Self> {
        let interface = &config.interface;
        let ifindex =
            read_ifindex(interface).with_context(|| format!("find interface {interface}"))?;
        let address = config.address.address();
        let mut link = Link::attach(
            ifindex,
            config.xdp_mode,
            address,
            config.shared_ports.as_ref(),
            config.gateway,
        )?;
        let mac = link.bind(interface, address)?;
        Ok(Self::new(config, mac, Some(link)))
    }

    /// Reconciles the attachment after releasing all readiness fd duplicates.
    pub(super) fn reconcile(&self, seen: Seen) {
        let mut state = self.state.borrow_mut();
        match state.refresh_link(seen) {
            Ok(()) => state.attach_error = None,
            Err(e) => {
                let e = format!("{e:#}");
                if state.attach_error.as_ref() != Some(&e) {
                    warn!("attach to {}: {e}", state.interface);
                }
                state.attach_error = Some(e);
            }
        }
    }
}

impl State {
    fn refresh_link(&mut self, seen: Seen) -> anyhow::Result<()> {
        let interface = &self.interface;
        // A device can leave the namespace and come back with the same index.
        if seen.is_deleted {
            self.link = None;
        }
        let ifindex = match read_ifindex(interface) {
            Ok(index) => index,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.link = None;
                return Ok(());
            }
            Err(e) => return Err(e).with_context(|| format!("find interface {interface}")),
        };
        if let Some(link) = &self.link
            && link.ifindex != ifindex
        {
            self.link = None;
        }
        let link = match &mut self.link {
            Some(link) => link,
            None => self.link.insert(Link::attach(
                ifindex,
                self.xdp_mode,
                self.address,
                self.shared_ports.as_ref(),
                self.gateway,
            )?),
        };
        if let Some(device) = &link.device {
            // The kernel may release queue bindings asynchronously. Keep XDP
            // attached throughout the wait and any failed retries.
            let Some(change) = drift(interface, device.sockets().len(), device.mac())? else {
                return Ok(());
            };
            info!("{interface} {change}; rebinding sockets");
            link.device = None;
            return Ok(());
        }

        let mac = link.bind(interface, self.address)?;
        self.iface.set_hardware_addr(mac.into());
        // The device may face other neighbors, the gateway among them.
        // Updating the addresses flushes smoltcp's neighbor cache.
        self.iface.update_ip_addrs(|_| {});
        Ok(())
    }

    /// Returns whether the interface has other receive queues or another MAC
    /// address than the bound sockets were opened for, or cannot be read.
    pub(super) fn is_device_stale(&self) -> bool {
        let Some(device) = self.link.as_ref().and_then(|link| link.device.as_ref()) else {
            return false;
        };
        !matches!(
            drift(&self.interface, device.sockets().len(), device.mac()),
            Ok(None)
        )
    }
}

/// Returns how `interface` differs from sockets opened on its `queues` receive
/// queues with `mac`, if it does.
fn drift(interface: &str, queues: usize, mac: EthernetAddress) -> io::Result<Option<&'static str>> {
    Ok(if xsk::count_queues(interface)? as usize != queues {
        Some("queues changed")
    } else if xsk::read_mac(interface)? != mac {
        Some("changed its MAC address")
    } else {
        None
    })
}

/// Link notifications from the kernel.
pub(super) struct Events {
    socket: PollFd<Socket>,
    buf: Vec<u8>,
}

/// What a batch of notifications says about sukima's interface.
#[derive(Default)]
pub(super) struct Seen {
    /// Some notification concerned the interface.
    pub(super) is_touched: bool,
    /// The device sukima was attached to was deleted or left the namespace,
    /// even if one with the same index is there now.
    pub(super) is_deleted: bool,
}

impl Seen {
    /// Notes what `message` says about the interface named `interface`, last
    /// attached at `ifindex`.
    fn note(&mut self, message: RouteNetlinkMessage, interface: &str, ifindex: Option<u32>) {
        let (link, is_deletion) = match message {
            RouteNetlinkMessage::NewLink(link) => (link, false),
            // Leaving a bridge also sends a deletion, of the bridge port, with
            // family AF_BRIDGE.
            RouteNetlinkMessage::DelLink(link) => {
                let is_device = link.header.interface_family == AddressFamily::Unspec;
                (link, is_device)
            }
            _ => return,
        };
        let is_attached = ifindex == Some(link.header.index);
        if is_attached || is_named(&link, interface) {
            self.is_touched = true;
            self.is_deleted |= is_deletion && is_attached;
        }
    }
}

impl Events {
    pub(super) fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind(&SocketAddr::new(0, 0))?;
        socket.add_membership(libc::RTNLGRP_LINK)?;
        socket.set_non_blocking(true)?;
        Ok(Self {
            socket: PollFd::new(socket)?,
            buf: Vec::with_capacity(64 * 1024),
        })
    }

    /// Resolves when notifications are pending.
    pub(super) async fn ready(&self) -> io::Result<()> {
        self.socket.read_ready().await
    }

    /// Reads the pending notifications and returns what they say about the
    /// interface named `interface`, last attached at `ifindex`.
    pub(super) fn drain(&mut self, interface: &str, ifindex: Option<u32>) -> io::Result<Seen> {
        let mut seen = Seen::default();
        loop {
            self.buf.clear();
            match self.socket.recv(&mut self.buf, 0) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(seen),
                // The kernel dropped notifications: assume the worst.
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    seen.is_touched = true;
                    seen.is_deleted = true;
                    continue;
                }
                Err(e) => return Err(e),
            }
            let mut rest = &self.buf[..];
            while let Ok(message) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(rest) {
                let len = (message.header.length as usize).next_multiple_of(NLMSG_ALIGNTO);
                rest = rest.get(len..).unwrap_or_default();
                if let NetlinkPayload::InnerMessage(message) = message.payload {
                    seen.note(message, interface, ifindex);
                }
            }
        }
    }
}

fn is_named(link: &LinkMessage, interface: &str) -> bool {
    link.attributes
        .iter()
        .any(|a| matches!(a, LinkAttribute::IfName(name) if name == interface))
}

/// Reads the index of `interface`, failing when there is no such interface.
fn read_ifindex(interface: &str) -> io::Result<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))?
        .trim()
        .parse()
        .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use RouteNetlinkMessage::{DelLink, NewLink};

    use super::*;

    const INTERFACE: &str = "eth0";
    /// Index of the device sukima is attached to.
    const ATTACHED: u32 = 2;

    fn link(index: u32, family: AddressFamily, name: Option<&str>) -> LinkMessage {
        let mut link = LinkMessage::default();
        link.header.index = index;
        link.header.interface_family = family;
        link.attributes
            .extend(name.map(|name| LinkAttribute::IfName(name.into())));
        link
    }

    /// Returns whether `messages` touch and delete the attachment at
    /// `ifindex`.
    fn seen<const N: usize>(
        messages: [RouteNetlinkMessage; N],
        ifindex: Option<u32>,
    ) -> (bool, bool) {
        let mut seen = Seen::default();
        for message in messages {
            seen.note(message, INTERFACE, ifindex);
        }
        (seen.is_touched, seen.is_deleted)
    }

    #[test]
    fn a_device_that_left_and_came_back_with_its_index_is_seen_deleted() {
        let messages = [
            DelLink(link(ATTACHED, AddressFamily::Unspec, Some(INTERFACE))),
            NewLink(link(ATTACHED, AddressFamily::Unspec, Some(INTERFACE))),
        ];
        assert_eq!(seen(messages, Some(ATTACHED)), (true, true));
    }

    #[test]
    fn leaving_a_bridge_is_no_deletion() {
        let messages = [DelLink(link(
            ATTACHED,
            AddressFamily::Bridge,
            Some(INTERFACE),
        ))];
        assert_eq!(seen(messages, Some(ATTACHED)), (true, false));
    }

    #[test]
    fn another_device_matters_only_by_the_interface_name() {
        // A device of the name, replacing the attached one or deleted
        // meanwhile, calls for a check, but deletes nothing attached.
        for message in [NewLink as fn(_) -> _, DelLink] {
            let messages = [message(link(7, AddressFamily::Unspec, Some(INTERFACE)))];
            assert_eq!(seen(messages, Some(ATTACHED)), (true, false));
            let messages = [message(link(7, AddressFamily::Unspec, Some(INTERFACE)))];
            assert_eq!(seen(messages, None), (true, false));
        }
        let messages = [
            NewLink(link(7, AddressFamily::Unspec, Some("eth1"))),
            DelLink(link(8, AddressFamily::Unspec, None)),
        ];
        assert_eq!(seen(messages, Some(ATTACHED)), (false, false));
    }
}
