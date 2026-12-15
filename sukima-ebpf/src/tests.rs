use super::{Action::*, *};

const LOCAL: [u8; 4] = [192, 0, 2, 2];
const OTHER: [u8; 4] = [192, 0, 2, 1];
const DEDICATED: Option<[u16; 2]> = None;
const PORTS: Option<[u16; 2]> = Some([50000, 50127]);
const ICMP: u8 = 1;

const ETHERTYPE: usize = 12;
const IP: usize = ETH_LEN;
const IP_TOTAL_LEN: usize = IP + 2;
const IP_FRAGMENT: usize = IP + 6;
const IP_PROTOCOL: usize = IP + 9;
const IP_DST: usize = IP + 16;
/// Destination port after an IPv4 header without options.
const DST_PORT: usize = IP + 20 + 2;
const ARP_OPERATION: usize = ETH_LEN + 6;
const ARP_TARGET: usize = ETH_LEN + 24;
/// Payload of every test datagram. As a non-final fragment, it must be a
/// multiple of eight bytes.
const PAYLOAD: usize = 48;

fn action(bytes: &[u8], ports: Option<[u16; 2]>) -> Action {
    // SAFETY: a slice is readable throughout.
    unsafe { classify(bytes.as_ptr_range(), LOCAL, ports) }
}

fn packet(protocol: u8) -> [u8; IP + 20 + PAYLOAD] {
    let mut frame = [0; IP + 20 + PAYLOAD];
    frame[ETHERTYPE..][..2].copy_from_slice(&ETH_P_IP);
    frame[IP] = 0x45;
    frame[IP_TOTAL_LEN..][..2].copy_from_slice(&(20 + PAYLOAD as u16).to_be_bytes());
    frame[IP_PROTOCOL] = protocol;
    frame[IP + 12..][..4].copy_from_slice(&OTHER);
    frame[IP_DST..][..4].copy_from_slice(&LOCAL);
    frame
}

fn set(frame: &mut [u8], offset: usize, value: u16) {
    frame[offset..][..2].copy_from_slice(&value.to_be_bytes());
}

#[test]
fn dedicated_address_owns_ipv4_and_arp_but_shared_icmp_and_arp_stay_with_host() {
    let mut frame = packet(ICMP);
    assert_eq!(action(&frame, DEDICATED), Redirect);
    assert_eq!(action(&frame, PORTS), Pass);
    frame[IP_DST..][..4].copy_from_slice(&OTHER);
    assert_eq!(action(&frame, DEDICATED), Pass);
    frame[ETHERTYPE..][..2].copy_from_slice(&ETH_P_ARP);
    frame[ARP_TARGET..][..4].copy_from_slice(&LOCAL);
    assert_eq!(action(&frame, DEDICATED), Redirect);
    assert_eq!(action(&frame, PORTS), Pass);
    assert_eq!(action(&frame[..ARP_TARGET + 3], DEDICATED), Pass);
}

#[test]
fn mirrors_only_complete_arp_requests_and_replies_for_the_shared_address() {
    let mut frame = [0; 60];
    frame[ETHERTYPE..][..2].copy_from_slice(&ETH_P_ARP);
    frame[ETH_LEN..][..6].copy_from_slice(&[0, 1, 8, 0, 6, 4]);
    frame[ARP_TARGET..][..4].copy_from_slice(&LOCAL);
    frame[ARP_TARGET + 4..].fill(0xff);
    for operation in [1, 2] {
        set(&mut frame, ARP_OPERATION, operation);
        assert_eq!(
            action(&frame, PORTS),
            MirrorArp(frame[..42].try_into().unwrap())
        );
        assert_eq!(action(&frame[..41], PORTS), Pass);
        assert_eq!(action(&frame, DEDICATED), Redirect);
    }
    set(&mut frame, ARP_OPERATION, 3);
    assert_eq!(action(&frame, PORTS), Pass);
    set(&mut frame, ARP_OPERATION, 1);
    frame[ARP_TARGET..][..4].copy_from_slice(&OTHER);
    assert_eq!(action(&frame, PORTS), Pass);
}

#[test]
fn matches_only_destination_ports_after_ip_options() {
    // With 40 bytes of options, the ports start at the end of the header.
    let dst_port = IP + 60 + 2;
    for protocol in [TCP, UDP] {
        let mut frame = packet(protocol);
        frame[IP] = 0x4f;
        set(&mut frame, IP_FRAGMENT, 0x4000); // DF
        set(&mut frame, dst_port - 2, 50000);
        for (port, expected) in [
            (49999, Pass),
            (50000, Redirect),
            (50127, Redirect),
            (50128, Pass),
        ] {
            set(&mut frame, dst_port, port);
            assert_eq!(action(&frame, PORTS), expected, "{protocol}: {port}");
        }
        set(&mut frame, dst_port, 65535);
        assert_eq!(action(&frame, Some([65535, 65535])), Redirect);
        frame[IP_DST..][..4].copy_from_slice(&OTHER);
        assert_eq!(action(&frame, Some([65535, 65535])), Pass);
    }
}

#[test]
fn only_the_first_fragment_can_identify_a_reserved_datagram() {
    for protocol in [TCP, UDP] {
        let mut frame = packet(protocol);
        set(&mut frame, IP_FRAGMENT, MORE_FRAGMENTS);
        set(&mut frame, DST_PORT, 443);
        assert_eq!(action(&frame, PORTS), Pass);
        assert_eq!(action(&frame[..DST_PORT + 1], PORTS), Drop);
        set(&mut frame, DST_PORT, 50000);
        assert_eq!(action(&frame, PORTS), Drop);
        assert_eq!(action(&frame, DEDICATED), Redirect);
        // The next fragment starts right after this one's payload.
        let next = (PAYLOAD / 8) as u16;
        for fragment in [MORE_FRAGMENTS | next, next] {
            set(&mut frame, IP_FRAGMENT, fragment);
            assert_eq!(action(&frame, PORTS), Pass);
        }
        set(&mut frame, IP_FRAGMENT, MORE_FRAGMENTS);
        frame[IP_DST..][..4].copy_from_slice(&OTHER);
        assert_eq!(action(&frame, PORTS), Pass);
    }
}

#[test]
fn zero_total_length_is_only_valid_for_oversized_tcp() {
    let max = ETH_LEN + u16::MAX as usize;
    let mut frame = [0; ETH_LEN + u16::MAX as usize + 1];
    frame[..IP + 20].copy_from_slice(&packet(TCP)[..IP + 20]);
    set(&mut frame, IP_TOTAL_LEN, 0);
    set(&mut frame, DST_PORT, 443);
    assert_eq!(action(&frame, PORTS), Pass);
    assert_eq!(action(&frame[..max], PORTS), Drop);
    assert_eq!(action(&frame[..IP + 40], PORTS), Drop);
    set(&mut frame, DST_PORT, 50000);
    assert_eq!(action(&frame, PORTS), Redirect);
    frame[IP_PROTOCOL] = UDP;
    assert_eq!(action(&frame, PORTS), Drop);
}

#[test]
fn never_reads_ports_from_padding_or_truncated_headers() {
    let mut frame = packet(TCP);
    set(&mut frame, DST_PORT, 50000);
    assert_eq!(action(&frame[..DST_PORT + 1], PORTS), Drop);
    set(&mut frame, IP_TOTAL_LEN, 20);
    assert_eq!(action(&frame, PORTS), Drop);
    frame[IP] = 0x44;
    assert_eq!(action(&frame, PORTS), Drop);
}
