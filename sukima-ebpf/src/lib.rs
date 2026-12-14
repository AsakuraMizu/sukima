//! Ethernet frame ownership for dedicated and shared IPv4 addresses.

#![no_std]

const ETH_P_IP: [u8; 2] = 0x0800u16.to_be_bytes();
const ETH_P_ARP: [u8; 2] = 0x0806u16.to_be_bytes();
const ETH_LEN: usize = 14;
const ICMP_LEN: usize = 8;
const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// What to do with an incoming frame before looking up a receive queue.
#[derive(Debug, Eq, PartialEq)]
pub enum Action {
    Pass,
    /// Pass the original to the host and send a copy without link padding.
    MirrorArp([u8; 42]),
    Drop,
    Redirect,
}

/// Classifies a packet for `address`. A zero first port gives sukima the
/// entire address, including ARP; otherwise the host keeps the address and
/// sukima owns only the inclusive TCP and UDP port range.
#[inline(always)]
pub fn classify(bytes: &[u8], address: [u8; 4], ports: [u16; 2]) -> Action {
    Frame(bytes).classify(address, ports)
}

/// The linear part of an Ethernet frame.
struct Frame<'a>(&'a [u8]);

impl Frame<'_> {
    #[inline(always)]
    fn load<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        // The verifier needs to see a comparison against data_end, rather
        // than a comparison of two lengths.
        let bytes = self.0.as_ptr_range();
        let start = bytes.start.wrapping_add(offset);
        let end = start.wrapping_add(N);
        if end > bytes.end || end < bytes.start {
            return None;
        }
        // SAFETY: all offsets are bounded by two IPv4 headers and fixed
        // fields. The check covers all N bytes, including address wraparound,
        // and an array of bytes has alignment 1.
        Some(unsafe { *start.cast::<[u8; N]>() })
    }

    #[inline(always)]
    fn classify(&self, address: [u8; 4], ports: [u16; 2]) -> Action {
        match self.load(12) {
            Some(ETH_P_IP) => {}
            Some(ETH_P_ARP) if self.load(ETH_LEN + 24) == Some(address) => {
                if ports[0] == 0 {
                    return Action::Redirect;
                }
                // Only Ethernet/IPv4 requests and replies place the target
                // protocol address at this offset with these field lengths.
                if let Some(frame) = self.load::<42>(0)
                    && matches!(&frame[14..22], [0, 1, 8, 0, 6, 4, 0, 1 | 2])
                {
                    return Action::MirrorArp(frame);
                }
                return Action::Pass;
            }
            _ => return Action::Pass,
        }
        let Some(ip) = self.load::<20>(ETH_LEN) else {
            return Action::Pass;
        };
        if ip[16..20] != address {
            return Action::Pass;
        }
        if ports[0] == 0 {
            return Action::Redirect;
        }
        if !matches!(ip[9], TCP | UDP | ICMP) {
            return Action::Pass;
        }
        // Fail closed on fragments and malformed headers only for protocols
        // whose ownership depends on ports at this address.
        self.shared(&ip, address, ports).unwrap_or(Action::Drop)
    }

    #[inline(always)]
    fn shared(&self, ip: &[u8; 20], address: [u8; 4], [first, last]: [u16; 2]) -> Option<Action> {
        let header = header_len(ip)?;
        let transport = ETH_LEN + header;
        let port = if ip[9] == ICMP {
            if total_len(ip) < header + ICMP_LEN {
                return None;
            }
            // Destination unreachable, source quench, redirect, time exceeded
            // and parameter problem quote the offending datagram (RFC 792).
            if !matches!(self.load::<1>(transport)?[0], 3 | 4 | 5 | 11 | 12) {
                return Some(Action::Pass);
            }
            let quote = transport + ICMP_LEN;
            if total_len(ip) < header + ICMP_LEN + 20 {
                return None;
            }
            let inner = self.load::<20>(quote)?;
            if inner[12..16] != address || !matches!(inner[9], TCP | UDP) {
                return Some(Action::Pass);
            }
            // The quoted IP length describes the original datagram. Only
            // its first eight payload bytes are guaranteed, not a TCP header.
            let inner_header = header_len(&inner)?;
            if total_len(&inner) < inner_header + 2
                || total_len(ip) < header + ICMP_LEN + inner_header + 2
            {
                return None;
            }
            u16::from_be_bytes(self.load(quote + inner_header)?)
        } else {
            if total_len(ip) < header + 4 {
                return None;
            }
            u16::from_be_bytes(self.load(transport + 2)?)
        };
        Some(if first <= port && port <= last {
            Action::Redirect
        } else {
            Action::Pass
        })
    }
}

/// Returns the header size only for unfragmented IPv4. MF or a nonzero
/// offset disqualifies *every* fragment; DF alone is fine.
#[inline(always)]
fn header_len(ip: &[u8; 20]) -> Option<usize> {
    let len = usize::from(ip[0] & 0x0f) * 4;
    let fragments = u16::from_be_bytes([ip[6], ip[7]]);
    (ip[0] >> 4 == 4 && len >= 20 && fragments & 0x3fff == 0).then_some(len)
}

#[inline(always)]
fn total_len(ip: &[u8; 20]) -> usize {
    usize::from(u16::from_be_bytes([ip[2], ip[3]]))
}

#[cfg(test)]
mod tests;
