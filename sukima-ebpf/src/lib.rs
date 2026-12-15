//! Ethernet frame ownership for dedicated and shared IPv4 addresses.

#![no_std]

use core::ops::Range;

const ETH_P_IP: [u8; 2] = 0x0800u16.to_be_bytes();
const ETH_P_ARP: [u8; 2] = 0x0806u16.to_be_bytes();
const ETH_LEN: usize = 14;
const TCP: u8 = 6;
const UDP: u8 = 17;
const MORE_FRAGMENTS: u16 = 0x2000;
const FRAGMENT_OFFSET: u16 = 0x1fff;

/// What to do with an incoming frame before looking up a receive queue.
#[derive(Debug, Eq, PartialEq)]
pub enum Action {
    Pass,
    /// Pass the original to the host and send a copy without link padding.
    MirrorArp([u8; 42]),
    Drop,
    Redirect,
}

/// Classifies a frame for `address`. Without `shared_ports` sukima owns the
/// entire address, including ARP; with them the host keeps the address and
/// sukima owns only that inclusive TCP and UDP port range.
///
/// The frame is a pointer range rather than a slice so that every bounds check
/// compares against XDP's `data_end` itself: the verifier rejects the
/// `data + len` a slice's end may compile to.
///
/// # Safety
///
/// `frame` must be readable from start to end for the duration of the call.
#[inline(always)]
pub unsafe fn classify(
    frame: Range<*const u8>,
    address: [u8; 4],
    shared_ports: Option<[u16; 2]>,
) -> Action {
    let frame = Frame(frame);
    match shared_ports {
        None => frame.dedicated(address),
        Some(ports) => frame.shared(address, ports),
    }
}

/// The linear part of an Ethernet frame.
struct Frame(Range<*const u8>);

impl Frame {
    #[inline(always)]
    fn load<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        let (first, last) = (self.0.start, self.0.end);
        let start = first.wrapping_add(offset);
        let end = start.wrapping_add(N);
        if end > last || end < first {
            return None;
        }
        // SAFETY: `classify` requires the range to be readable. The check
        // covers all N bytes, including address wraparound, and an array of
        // bytes has alignment 1.
        Some(unsafe { *start.cast::<[u8; N]>() })
    }

    #[inline(always)]
    fn dedicated(&self, address: [u8; 4]) -> Action {
        let target = match self.load(12) {
            Some(ETH_P_IP) => self.load(ETH_LEN + 16),
            Some(ETH_P_ARP) => self.load(ETH_LEN + 24),
            _ => None,
        };
        if target == Some(address) {
            Action::Redirect
        } else {
            Action::Pass
        }
    }

    #[inline(always)]
    fn shared(&self, address: [u8; 4], [first, last]: [u16; 2]) -> Action {
        match self.load(12) {
            Some(ETH_P_IP) => {}
            Some(ETH_P_ARP) => {
                // Only Ethernet/IPv4 requests and replies place the target
                // protocol address at this offset with these field lengths.
                return match self.load::<42>(0) {
                    Some(frame)
                        if frame[38..42] == address
                            && matches!(&frame[14..22], [0, 1, 8, 0, 6, 4, 0, 1 | 2]) =>
                    {
                        Action::MirrorArp(frame)
                    }
                    _ => Action::Pass,
                };
            }
            _ => return Action::Pass,
        }
        let Some(ip) = self.load::<20>(ETH_LEN) else {
            return Action::Pass;
        };
        if ip[16..20] != address || !matches!(ip[9], TCP | UDP) {
            return Action::Pass;
        }
        // Later fragments carry no ports. The kernel cannot reassemble a
        // reserved datagram without the first fragment, which we withhold.
        let fragments = u16::from_be_bytes([ip[6], ip[7]]);
        if fragments & FRAGMENT_OFFSET != 0 {
            return Action::Pass;
        }
        let Some(port) = self.destination_port(&ip) else {
            return Action::Drop;
        };
        if port < first || port > last {
            Action::Pass
        } else if fragments & MORE_FRAGMENTS != 0 {
            // smoltcp has no reassembly support.
            Action::Drop
        } else {
            Action::Redirect
        }
    }

    #[inline(always)]
    fn destination_port(&self, ip: &[u8; 20]) -> Option<u16> {
        let header = usize::from(ip[0] & 0x0f) * 4;
        if ip[0] >> 4 != 4 || header < 20 {
            return None;
        }
        // Linux IPv4 BIG TCP uses a zero total length when the GSO packet no
        // longer fits in the 16-bit field. Still bound the port read by the
        // actual frame, never by Ethernet padding.
        let len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        let frame_len = self.0.end.addr() - self.0.start.addr();
        let big_tcp =
            ip[9] == TCP && len == 0 && frame_len.saturating_sub(ETH_LEN) > u16::MAX as usize;
        if len < header + 4 && !big_tcp {
            return None;
        }
        Some(u16::from_be_bytes(self.load(ETH_LEN + header + 2)?))
    }
}

#[cfg(test)]
mod tests;
