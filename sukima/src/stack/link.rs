//! sukima's attachment to its interface: the XDP program and the AF_XDP sockets
//! it feeds. The kernel announces changes to the interface over netlink, and
//! the attachment is rebuilt whenever the interface it was made for is gone,
//! while the stack and its connections stay.

use std::{
    io,
    net::Ipv4Addr,
    os::fd::{AsFd as _, OwnedFd},
};

use anyhow::Context as _;
use compio::runtime::fd::PollFd;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_route::{
    RouteNetlinkMessage,
    link::{LinkAttribute, LinkMessage},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use tracing::{info, warn};

use super::Stack;
use crate::{
    xdp,
    xsk::{self, Device},
};

/// Netlink messages in one datagram start at multiples of this.
const NLMSG_ALIGNTO: usize = 4;

pub(super) struct Link {
    pub(super) device: Device,
    /// Detaches when dropped.
    _program: xdp::Program,
    pub(super) ifindex: u32,
    queues: u32,
}

impl Link {
    /// Attaches the XDP program to `interface` and opens AF_XDP sockets on all
    /// its receive queues, stealing frames for `address`.
    pub(super) fn attach(interface: &str, address: Ipv4Addr) -> anyhow::Result<Self> {
        let ifindex =
            read_ifindex(interface).with_context(|| format!("find interface {interface}"))?;
        let mut program = xdp::Program::attach(interface, address)?;
        let device = Device::open(interface)
            .with_context(|| format!("open AF_XDP sockets on {interface}"))?;
        let mut queues = 0;
        for (queue, fd) in device.sockets() {
            program.register(queue, fd)?;
            queues += 1;
        }
        info!(
            "{address} on {interface} ({}, {queues} queues)",
            device.mac()
        );
        Ok(Self {
            device,
            _program: program,
            ifindex,
            queues,
        })
    }
}

impl Stack {
    /// Brings the attachment in line with the interface after `seen`: drops it
    /// when the interface is gone, rebuilds it when the interface was deleted,
    /// replaced or changed its queues, and follows a changed MAC address.
    pub(super) fn reconcile(&self, seen: Seen) {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let interface = &state.interface;
        let ifindex = read_ifindex(interface).ok();
        let is_stale = match (&state.link, ifindex) {
            (None, None) => return,
            (Some(_), None) => {
                warn!("{interface} is gone");
                state.link = None;
                return;
            }
            (Some(link), Some(ifindex)) => {
                seen.is_deleted
                    || ifindex != link.ifindex
                    || xsk::count_queues(interface).ok() != Some(link.queues)
            }
            (None, Some(_)) => true,
        };
        if !is_stale {
            if let Ok(mac) = xsk::read_mac(interface)
                && state.iface.hardware_addr() != mac.into()
            {
                info!("{interface} changed its address to {mac}");
                state.iface.set_hardware_addr(mac.into());
            }
            return;
        }
        // The old program must detach before a new one attaches.
        state.link = None;
        match Link::attach(interface, state.address) {
            Ok(link) => {
                state.iface.set_hardware_addr(link.device.mac().into());
                state.link = Some(link);
            }
            Err(e) => warn!("reattach to {interface}: {e:#}"),
        }
    }
}

/// Link notifications from the kernel.
pub(super) struct Events {
    socket: Socket,
    ready: PollFd<OwnedFd>,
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

impl Events {
    pub(super) fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind(&SocketAddr::new(0, 0))?;
        socket.add_membership(libc::RTNLGRP_LINK)?;
        socket.set_non_blocking(true)?;
        // PollFd owns what it polls, so it gets a duplicate of the socket.
        let ready = PollFd::new(socket.as_fd().try_clone_to_owned()?)?;
        Ok(Self {
            socket,
            ready,
            buf: Vec::with_capacity(64 * 1024),
        })
    }

    /// Resolves when notifications are pending.
    pub(super) async fn ready(&self) -> io::Result<()> {
        self.ready.read_ready().await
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
                let (link, is_deletion) = match message.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) => {
                        (link, false)
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(link)) => {
                        (link, true)
                    }
                    _ => continue,
                };
                let is_attached = ifindex == Some(link.header.index);
                if is_attached || is_named(&link, interface) {
                    seen.is_touched = true;
                    seen.is_deleted |= is_deletion && is_attached;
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
