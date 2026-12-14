//! Shared IPv4 ARP. XDP leaves the original with the host. Feed its copy
//! through smoltcp's normal Ethernet input so learning, aging and replies all
//! use the stack's own neighbor cache, even when the host loses its address.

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

/// Refresh the configured next hop before a silent MAC change can stall a
/// connection for the lifetime of a cached neighbor.
const PROBE_INTERVAL: Duration = Duration::from_secs(1);

pub(super) struct Arp {
    pub(super) frames: RingBuf<MapData>,
    next_probe: Instant,
}

impl Arp {
    pub(super) fn new(frames: RingBuf<MapData>) -> Self {
        Self {
            frames,
            next_probe: Instant::ZERO,
        }
    }

    /// Discards events queued before a rebind. Even under continuous input
    /// don't drain more than could fit in the 64 KiB ring at once.
    pub(super) fn reset(&mut self) {
        for _ in 0..(64 * 1024 / 42) {
            if self.frames.next().is_none() {
                break;
            }
        }
        self.next_probe = Instant::ZERO;
    }

    /// Processes a bounded batch before IP egress and returns the delay to
    /// the next probe. The ring fd remains readable if more frames are ready.
    pub(super) fn poll(
        &mut self,
        now: Instant,
        iface: &mut Interface,
        device: &mut impl Device,
        sockets: &mut SocketSet<'_>,
        gateway: Ipv4Addr,
    ) -> Duration {
        for _ in 0..32 {
            let Some(frame) = self.frames.next() else {
                break;
            };
            let mut input = Input {
                frame: Some(Frame(&frame)),
                device,
            };
            iface.poll_ingress_single(now, &mut input, sockets);
        }
        if now >= self.next_probe {
            self.next_probe = now + PROBE_INTERVAL;
            if let Some(tx) = device.transmit(now) {
                probe(iface, tx, gateway);
            }
        }
        self.next_probe - now
    }
}

/// Asks for the gateway's current MAC without evicting a working entry.
fn probe(iface: &Interface, tx: impl phy::TxToken, gateway: Ipv4Addr) {
    let HardwareAddress::Ethernet(mac) = iface.hardware_addr();
    let request = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: mac,
        source_protocol_addr: iface.ipv4_addr().expect("the stack has one IPv4 address"),
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: gateway,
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
    use smoltcp::{
        iface::Config,
        phy::{Loopback, Medium, RxToken as _},
        wire::IpCidr,
    };

    use super::*;
    use crate::stack::Stack;

    fn pop(device: &mut Loopback) -> EthernetFrame<Vec<u8>> {
        let (rx, _) = device.receive(Instant::ZERO).expect("expected a frame");
        EthernetFrame::new_checked(rx.consume(<[u8]>::to_vec)).unwrap()
    }

    #[compio::test]
    async fn gateway_probes_replace_a_cached_mac_without_waiting_for_expiry() {
        let stack = Stack::detached(50000..=50000);
        let socket = stack.bind_udp().unwrap();
        let mut device = Loopback::new(Medium::Ethernet);
        let mut gateway_sockets = SocketSet::new(vec![]);
        let gateway = stack.state.borrow().gateway;
        for id in [2, 3] {
            let mac = EthernetAddress([2, 0, 0, 0, 0, id]);
            let now = Instant::from_secs(id);
            let mut peer = Interface::new(Config::new(mac.into()), &mut device, now);
            peer.update_ip_addrs(|addrs| addrs.push(IpCidr::new(gateway.into(), 24)).unwrap());
            probe(
                &stack.state.borrow().iface,
                device.transmit(now).unwrap(),
                gateway,
            );
            peer.poll_ingress_single(now, &mut device, &mut gateway_sockets);
            let reply = pop(&mut device).into_inner();
            {
                let state = &mut *stack.state.borrow_mut();
                let mut input = Input {
                    frame: Some(Frame(&reply)),
                    device: &mut device,
                };
                state
                    .iface
                    .poll_ingress_single(now, &mut input, &mut state.sockets);
            }
            let target = "198.51.100.2:53".parse().unwrap();
            socket.send_to(b"query", target).await.0.unwrap();
            let state = &mut *stack.state.borrow_mut();
            state
                .iface
                .poll_egress(now, &mut device, &mut state.sockets);
            let data = pop(&mut device);
            assert_eq!(data.ethertype(), EthernetProtocol::Ipv4);
            assert_eq!(data.dst_addr(), mac);
        }
    }
}
