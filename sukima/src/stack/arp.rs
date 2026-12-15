//! Gateway refresh and shared IPv4 ARP. Feed mirrored frames through smoltcp's
//! normal Ethernet input so both address modes use the same neighbor cache.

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

use crate::xsk::ARP_INTERVAL;

pub(super) struct Arp {
    /// Dedicated addresses receive their ARP directly through AF_XDP.
    pub(super) frames: Option<RingBuf<MapData>>,
    /// None requests one initial probe, even on an idle link.
    next_probe: Option<Instant>,
}

impl Arp {
    pub(super) fn new(frames: Option<RingBuf<MapData>>) -> Self {
        Self {
            frames,
            next_probe: None,
        }
    }

    /// Discards events queued before a rebind. Even under continuous input
    /// don't drain more than could fit in the 64 KiB ring at once.
    pub(super) fn reset(&mut self) {
        self.next_probe = None;
        let Some(frames) = &mut self.frames else {
            return;
        };
        for _ in 0..(64 * 1024 / 42) {
            if frames.next().is_none() {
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
        let Some(frames) = &mut self.frames else {
            return;
        };
        for _ in 0..32 {
            let Some(frame) = frames.next() else {
                break;
            };
            let mut input = Input {
                frame: Some(Frame(&frame)),
                device,
            };
            iface.poll_ingress_single(now, &mut input, sockets);
        }
    }

    /// Probes on attachment and during active work, never just for TIME_WAIT.
    pub(super) fn refresh(
        &mut self,
        now: Instant,
        iface: &Interface,
        device: &mut impl Device,
        gateway: Ipv4Addr,
        active: bool,
    ) -> Option<Duration> {
        if self.next_probe.is_none_or(|next| active && now >= next) {
            self.next_probe = Some(now + ARP_INTERVAL);
            if let Some(tx) = device.transmit(now) {
                probe(iface, tx, gateway);
            }
        }
        self.next_probe.filter(|_| active).map(|next| next - now)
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
    async fn probes_once_on_bind_then_only_for_live_requests() {
        let stack = Stack::detached(50000..=50000);
        let mut device = Loopback::new(Medium::Ethernet);
        let mut arp = Arp::new(None);
        let gateway = stack.state.borrow().gateway;
        let refresh = |arp: &mut Arp, device: &mut Loopback, secs| {
            let state = stack.state.borrow();
            arp.refresh(
                Instant::from_secs(secs),
                &state.iface,
                device,
                gateway,
                crate::stack::has_work(&state.sockets, &state.pending_udp),
            )
        };
        assert_eq!(refresh(&mut arp, &mut device, 0), None);
        assert_eq!(pop(&mut device).ethertype(), EthernetProtocol::Arp);
        assert_eq!(refresh(&mut arp, &mut device, 60), None);
        assert!(device.receive(Instant::ZERO).is_none());

        let query = stack.bind_udp().unwrap();
        assert_eq!(refresh(&mut arp, &mut device, 61), None);
        assert!(device.receive(Instant::ZERO).is_none());
        query
            .send_to(b"query", "192.0.2.1:53".parse().unwrap())
            .await
            .0
            .unwrap();
        assert_eq!(refresh(&mut arp, &mut device, 61), Some(ARP_INTERVAL));
        assert_eq!(pop(&mut device).ethertype(), EthernetProtocol::Arp);
        assert_eq!(refresh(&mut arp, &mut device, 61), Some(ARP_INTERVAL));
        assert!(device.receive(Instant::ZERO).is_none());
        assert_eq!(refresh(&mut arp, &mut device, 62), Some(ARP_INTERVAL));
        assert_eq!(pop(&mut device).ethertype(), EthernetProtocol::Arp);
        drop(query);
        assert_eq!(refresh(&mut arp, &mut device, 63), None);
        assert!(device.receive(Instant::ZERO).is_none());

        arp.reset();
        assert_eq!(refresh(&mut arp, &mut device, 63), None);
        assert_eq!(pop(&mut device).ethertype(), EthernetProtocol::Arp);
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
