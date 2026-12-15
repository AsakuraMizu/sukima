use super::{Action::*, *};

const LOCAL: [u8; 4] = [192, 0, 2, 2];
const OTHER: [u8; 4] = [192, 0, 2, 1];
const PORTS: [u16; 2] = [50000, 50127];

fn action(bytes: &[u8], ports: [u16; 2]) -> Action {
    classify(bytes, LOCAL, ports)
}

fn packet(protocol: u8) -> [u8; 14 + 60 + 8 + 60 + 8] {
    let mut frame = [0; 14 + 60 + 8 + 60 + 8];
    frame[12..14].copy_from_slice(&ETH_P_IP);
    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&136u16.to_be_bytes());
    ip[9] = protocol;
    ip[12..16].copy_from_slice(&OTHER);
    ip[16..20].copy_from_slice(&LOCAL);
    frame
}

#[test]
fn dedicated_address_owns_ipv4_and_arp_but_shared_arp_stays_with_host() {
    let mut frame = packet(ICMP);
    assert_eq!(action(&frame, [0, 0]), Redirect);
    assert_eq!(action(&frame, PORTS), Pass);
    frame[30..34].copy_from_slice(&OTHER);
    assert_eq!(action(&frame, [0, 0]), Pass);
    frame[12..14].copy_from_slice(&ETH_P_ARP);
    frame[38..42].copy_from_slice(&LOCAL);
    assert_eq!(action(&frame, [0, 0]), Redirect);
    assert_eq!(action(&frame, PORTS), Pass);
    assert_eq!(action(&frame[..41], [0, 0]), Pass);
}

#[test]
fn mirrors_only_complete_arp_requests_and_replies_for_the_shared_address() {
    let mut frame = [0; 60];
    frame[12..14].copy_from_slice(&ETH_P_ARP);
    frame[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    frame[38..42].copy_from_slice(&LOCAL);
    frame[42..].fill(0xff);
    for op in [1, 2] {
        frame[21] = op;
        assert_eq!(
            action(&frame, PORTS),
            MirrorArp(frame[..42].try_into().unwrap())
        );
        assert_eq!(action(&frame[..41], PORTS), Pass);
        assert_eq!(action(&frame, [0, 0]), Redirect);
    }
    frame[21] = 3;
    assert_eq!(action(&frame, PORTS), Pass);
    frame[21] = 1;
    frame[38..42].copy_from_slice(&OTHER);
    assert_eq!(action(&frame, PORTS), Pass);
}

#[test]
fn matches_only_destination_ports_after_ip_options() {
    for protocol in [TCP, UDP] {
        let mut frame = packet(protocol);
        frame[14] = 0x4f;
        frame[20] = 0x40; // DF
        frame[74..76].copy_from_slice(&50000u16.to_be_bytes());
        for (port, expected) in [
            (49999u16, Pass),
            (50000, Redirect),
            (50127, Redirect),
            (50128, Pass),
        ] {
            frame[76..78].copy_from_slice(&port.to_be_bytes());
            assert_eq!(action(&frame, PORTS), expected, "{protocol}: {port}");
        }
        frame[76..78].copy_from_slice(&65535u16.to_be_bytes());
        assert_eq!(action(&frame, [65535, 65535]), Redirect);
        frame[30..34].copy_from_slice(&OTHER);
        assert_eq!(action(&frame, [65535, 65535]), Pass);
    }
}

#[test]
fn errors_match_the_quoted_source_with_independent_header_lengths() {
    for protocol in [TCP, UDP] {
        let mut frame = packet(ICMP);
        frame[14] = 0x46;
        // Outer IHL 24, ICMP 8, quoted IHL 60 and only 8 transport bytes.
        frame[16..18].copy_from_slice(&100u16.to_be_bytes());
        let frame = &mut frame[..114];
        frame[46] = 0x4f;
        frame[48..50].copy_from_slice(&1280u16.to_be_bytes());
        frame[55] = protocol;
        frame[58..62].copy_from_slice(&LOCAL);
        frame[62..66].copy_from_slice(&OTHER);
        frame[106..108].copy_from_slice(&50127u16.to_be_bytes());
        for kind in [3, 4, 5, 11, 12] {
            frame[38] = kind;
            assert_eq!(action(frame, PORTS), Redirect, "{protocol}: {kind}");
        }
        frame[38] = 8;
        assert_eq!(action(frame, PORTS), Pass);
        frame[38] = 3;
        frame[55] = ICMP;
        assert_eq!(action(frame, PORTS), Pass);
        frame[55] = protocol;
        frame[58..62].copy_from_slice(&OTHER);
        assert_eq!(action(frame, PORTS), Pass);
        frame[58..62].copy_from_slice(&LOCAL);
        frame[52] = 0x20; // The first fragment still has the source port.
        assert_eq!(action(frame, PORTS), Redirect);
        frame[53] = 1;
        assert_eq!(action(frame, PORTS), Drop);
        frame[53] = 0;
        frame[106..108].copy_from_slice(&443u16.to_be_bytes());
        frame[108..110].copy_from_slice(&50000u16.to_be_bytes());
        assert_eq!(action(frame, PORTS), Pass);
    }
}

#[test]
fn only_the_first_fragment_can_identify_a_reserved_datagram() {
    for protocol in [TCP, UDP] {
        let mut frame = packet(protocol);
        frame[20] = 0x20;
        frame[36..38].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(action(&frame, PORTS), Pass);
        assert_eq!(action(&frame[..37], PORTS), Drop);
        frame[36..38].copy_from_slice(&50000u16.to_be_bytes());
        assert_eq!(action(&frame, PORTS), Drop);
        assert_eq!(action(&frame, [0, 0]), Redirect);
        for flags in [0x2001u16, 1] {
            frame[20..22].copy_from_slice(&flags.to_be_bytes());
            assert_eq!(action(&frame, PORTS), Pass);
        }
        frame[20..22].copy_from_slice(&0x2000u16.to_be_bytes());
        frame[30..34].copy_from_slice(&OTHER);
        assert_eq!(action(&frame, PORTS), Pass);
    }
}

#[test]
fn fragmented_icmp_passes_echo_and_requires_a_usable_error_quote() {
    let mut frame = packet(ICMP);
    frame[20] = 0x20;
    frame[34] = 8;
    assert_eq!(action(&frame, PORTS), Pass);
    frame[34] = 3;
    frame[42..62].copy_from_slice(&packet(UDP)[14..34]);
    frame[54..58].copy_from_slice(&LOCAL);
    frame[62..64].copy_from_slice(&443u16.to_be_bytes());
    assert_eq!(action(&frame, PORTS), Pass);
    assert_eq!(action(&frame[..63], PORTS), Drop);
    frame[62..64].copy_from_slice(&50000u16.to_be_bytes());
    assert_eq!(action(&frame, PORTS), Drop);
    frame[21] = 1;
    assert_eq!(action(&frame[..35], PORTS), Pass);
}

#[test]
fn zero_total_length_is_only_valid_for_oversized_tcp() {
    let mut frame = [0; u16::MAX as usize + 1];
    frame[..34].copy_from_slice(&packet(TCP)[..34]);
    frame[16..18].fill(0);
    frame[36..38].copy_from_slice(&443u16.to_be_bytes());
    assert_eq!(action(&frame, PORTS), Pass);
    assert_eq!(action(&frame[..u16::MAX as usize], PORTS), Drop);
    assert_eq!(action(&frame[..54], PORTS), Drop);
    frame[36..38].copy_from_slice(&50000u16.to_be_bytes());
    assert_eq!(action(&frame, PORTS), Redirect);
    frame[23] = UDP;
    assert_eq!(action(&frame, PORTS), Drop);
}

#[test]
fn never_reads_ports_from_padding_or_truncated_headers() {
    let mut frame = packet(TCP);
    frame[36..38].copy_from_slice(&50000u16.to_be_bytes());
    assert_eq!(action(&frame[..37], PORTS), Drop);
    frame[16..18].copy_from_slice(&20u16.to_be_bytes());
    assert_eq!(action(&frame, PORTS), Drop);
    frame[14] = 0x44;
    assert_eq!(action(&frame, PORTS), Drop);

    let mut frame = packet(ICMP);
    frame[34] = 3;
    frame[42..62].copy_from_slice(&packet(UDP)[14..34]);
    frame[54..58].copy_from_slice(&LOCAL);
    frame[62..64].copy_from_slice(&50000u16.to_be_bytes());
    assert_eq!(action(&frame[..63], PORTS), Drop);
    frame[16..18].copy_from_slice(&48u16.to_be_bytes());
    assert_eq!(action(&frame, PORTS), Drop);
}
