//! ARP outside smoltcp's own discovery: a shared address feeds mirrored frames
//! through smoltcp's normal Ethernet input, and both address modes probe the
//! gateway while it carries traffic.

use std::net::Ipv4Addr;

use aya::maps::{MapData, RingBuf};
use smoltcp::{
    iface::{Interface, SocketSet},
    phy::{self, Device},
    time::{Duration, Instant},
    wire::{
        ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
        HardwareAddress,
    },
};

/// Matches smoltcp's neighbor discovery interval.
const PROBE_INTERVAL: Duration = Duration::from_secs(1);

/// ARP frames the XDP program mirrors for a shared address.
pub(super) struct Arp {
    pub(super) frames: RingBuf<MapData>,
}

impl Arp {
    /// Discards events queued before a rebind. Even under continuous input
    /// don't drain more than could fit in the 64 KiB ring at once.
    pub(super) fn reset(&mut self) {
        for _ in 0..(64 * 1024 / 42) {
            if self.frames.next().is_none() {
                break;
            }
        }
    }

    /// Processes a bounded batch before IP egress. The ring fd remains
    /// readable if more frames are ready.
    pub(super) fn receive(
        &mut self,
        now: Instant,
        iface: &mut Interface,
        device: &mut impl Device,
        sockets: &mut SocketSet<'_>,
    ) {
        for _ in 0..32 {
            let Some(frame) = self.frames.next() else {
                break;
            };
            input(&frame, now, iface, device, sockets);
        }
    }
}

/// Feeds smoltcp a mirrored `frame`, as received on `device`, which carries
/// any reply.
fn input(
    frame: &[u8],
    now: Instant,
    iface: &mut Interface,
    device: &mut impl Device,
    sockets: &mut SocketSet<'_>,
) {
    let mut input = Input {
        frame: Some(Frame(frame)),
        device,
    };
    iface.poll_ingress_single(now, &mut input, sockets);
}

/// Asks for the gateway's current MAC without evicting a working entry, so a
/// silent change is found while connections depend on it.
pub(super) struct Probe {
    gateway: Ipv4Addr,
    /// None requests one probe, even on an idle link.
    next: Option<Instant>,
}

impl Probe {
    pub(super) fn new(gateway: Ipv4Addr) -> Self {
        Self {
            gateway,
            next: None,
        }
    }

    /// Requests a probe on the next refresh, as after a bind.
    pub(super) fn reset(&mut self) {
        self.next = None;
    }

    /// Probes once after a bind, then periodically while `active`. Returns
    /// when to call again, if it should.
    pub(super) fn refresh(
        &mut self,
        now: Instant,
        iface: &Interface,
        device: &mut impl Device,
        active: bool,
    ) -> Option<Duration> {
        if self.next.is_none_or(|next| active && now >= next) {
            self.next = Some(now + PROBE_INTERVAL);
            if let Some(tx) = device.transmit(now) {
                self.send(iface, tx);
            }
        }
        self.next.filter(|_| active).map(|next| next - now)
    }

    fn send(&self, iface: &Interface, tx: impl phy::TxToken) {
        let HardwareAddress::Ethernet(mac) = iface.hardware_addr();
        let request = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: mac,
            source_protocol_addr: iface.ipv4_addr().expect("the stack has one IPv4 address"),
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: self.gateway,
        };
        let len = EthernetFrame::<&[u8]>::buffer_len(request.buffer_len());
        tx.consume(len, |bytes| {
            let mut frame = EthernetFrame::new_unchecked(bytes);
            frame.set_src_addr(mac);
            frame.set_dst_addr(EthernetAddress::BROADCAST);
            frame.set_ethertype(EthernetProtocol::Arp);
            request.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()));
        });
    }
}

/// A single mirrored frame paired with the real device for any reply.
struct Input<'a, D> {
    frame: Option<Frame<'a>>,
    device: &'a mut D,
}

impl<D: Device> Device for Input<'_, D> {
    type RxToken<'a>
        = Frame<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = D::TxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, now: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        Some((self.frame.take()?, self.device.transmit(now)?))
    }

    fn transmit(&mut self, now: Instant) -> Option<Self::TxToken<'_>> {
        self.device.transmit(now)
    }

    fn capabilities(&self) -> phy::DeviceCapabilities {
        self.device.capabilities()
    }
}

struct Frame<'a>(&'a [u8]);

impl phy::RxToken for Frame<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::{
        Stack, has_work,
        loopback::{ADDRESS, Loopback},
    };

    /// The MAC address of [`Stack::detached`].
    const MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 1]);
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
    const PEER_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 2]);
    const UNKNOWN: EthernetAddress = EthernetAddress([0; 6]);

    /// Returns the ARP packets sent, with their destinations, and forgets
    /// them.
    fn sent(device: &mut Loopback) -> Vec<(EthernetAddress, ArpRepr)> {
        device
            .take()
            .iter()
            .filter_map(|bytes| {
                let frame = EthernetFrame::new_checked(bytes.as_slice()).ok()?;
                if frame.ethertype() != EthernetProtocol::Arp {
                    return None;
                }
                let arp = ArpRepr::parse(&ArpPacket::new_checked(frame.payload()).ok()?).ok()?;
                Some((frame.dst_addr(), arp))
            })
            .collect()
    }

    fn arp(
        operation: ArpOperation,
        (source_hardware_addr, source_protocol_addr): (EthernetAddress, Ipv4Addr),
        (target_hardware_addr, target_protocol_addr): (EthernetAddress, Ipv4Addr),
    ) -> ArpRepr {
        ArpRepr::EthernetIpv4 {
            operation,
            source_hardware_addr,
            source_protocol_addr,
            target_hardware_addr,
            target_protocol_addr,
        }
    }

    /// Refreshes `probe` at `millis`, active while the stack has work.
    fn refresh(
        stack: &Stack,
        probe: &mut Probe,
        device: &mut Loopback,
        millis: i64,
    ) -> Option<Duration> {
        let state = stack.state.borrow();
        let active = has_work(&state.sockets);
        probe.refresh(Instant::from_millis(millis), &state.iface, device, active)
    }

    #[test]
    fn probes_the_gateway_once_on_bind_then_every_interval_while_active() {
        let stack = Stack::detached(50000..=50000);
        let gateway = stack.state.borrow().gateway;
        let request = arp(ArpOperation::Request, (MAC, ADDRESS), (UNKNOWN, gateway));
        let probed = [(EthernetAddress::BROADCAST, request)];
        let mut device = Loopback::default();
        let mut probe = Probe::new(gateway);

        assert_eq!(refresh(&stack, &mut probe, &mut device, 0), None);
        assert_eq!(sent(&mut device), probed);
        assert_eq!(refresh(&stack, &mut probe, &mut device, 60_000), None);
        assert_eq!(sent(&mut device), []);

        let query = stack.bind_udp().unwrap();
        let delay = refresh(&stack, &mut probe, &mut device, 60_000);
        assert_eq!(delay, Some(PROBE_INTERVAL));
        assert_eq!(sent(&mut device), probed);
        let delay = refresh(&stack, &mut probe, &mut device, 60_400);
        assert_eq!(delay, Some(Duration::from_millis(600)));
        assert_eq!(sent(&mut device), []);
        let delay = refresh(&stack, &mut probe, &mut device, 61_000);
        assert_eq!(delay, Some(PROBE_INTERVAL));
        assert_eq!(sent(&mut device), probed);

        // Idle again, the probes stop until the next bind.
        drop(query);
        assert_eq!(refresh(&stack, &mut probe, &mut device, 62_000), None);
        assert_eq!(sent(&mut device), []);
        probe.reset();
        assert_eq!(refresh(&stack, &mut probe, &mut device, 70_000), None);
        assert_eq!(sent(&mut device), probed);
    }

    #[test]
    fn a_mirrored_request_is_answered_on_the_device() {
        let stack = Stack::detached(50000..=50000);
        let asked = arp(ArpOperation::Request, (PEER_MAC, PEER), (UNKNOWN, ADDRESS));
        // As mirrored: the Ethernet header and the ARP packet, no padding.
        let mut frame = vec![0; EthernetFrame::<&[u8]>::buffer_len(asked.buffer_len())];
        let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
        ethernet.set_src_addr(PEER_MAC);
        ethernet.set_dst_addr(EthernetAddress::BROADCAST);
        ethernet.set_ethertype(EthernetProtocol::Arp);
        asked.emit(&mut ArpPacket::new_unchecked(ethernet.payload_mut()));

        let mut device = Loopback::default();
        {
            let state = &mut *stack.state.borrow_mut();
            input(
                &frame,
                Instant::ZERO,
                &mut state.iface,
                &mut device,
                &mut state.sockets,
            );
        }
        let reply = arp(ArpOperation::Reply, (MAC, ADDRESS), (PEER_MAC, PEER));
        assert_eq!(sent(&mut device), [(PEER_MAC, reply)]);
    }
}
