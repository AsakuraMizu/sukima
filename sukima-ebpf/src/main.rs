//! The XDP program: steals the frames addressed to sukima into its AF_XDP
//! sockets and passes everything else to the kernel.

#![no_std]
#![no_main]

use aya_ebpf::{
    Global,
    bindings::xdp_action,
    macros::{map, xdp},
    maps::XskMap,
    programs::XdpContext,
};

/// sukima's IPv4 address as raw network-order bytes; the loader overrides it.
#[unsafe(no_mangle)]
static ADDRESS: Global<[u8; 4]> = Global::new([0; 4]);

/// AF_XDP sockets indexed by receive queue.
#[map]
static SOCKETS: XskMap = XskMap::with_max_entries(MAX_QUEUES, 0);

/// Receive queues sukima can serve.
const MAX_QUEUES: u32 = 256;
const ETH_P_IP: [u8; 2] = 0x0800u16.to_be_bytes();
const ETH_P_ARP: [u8; 2] = 0x0806u16.to_be_bytes();
/// Offset of the EtherType in the Ethernet header.
const ETH_TYPE: usize = 12;
/// Ethernet header (14) + offset of the IPv4 destination address (16).
const IPV4_DST: usize = 30;
/// Ethernet header (14) + offset of the ARP target protocol address for
/// Ethernet/IPv4 (24).
const ARP_TPA: usize = 38;

/// Steals IPv4 packets and ARP messages addressed to sukima; passes everything
/// else to the kernel.
#[xdp]
pub fn sukima(ctx: XdpContext) -> u32 {
    let target = match load::<2>(&ctx, ETH_TYPE) {
        Some(ETH_P_IP) => load::<4>(&ctx, IPV4_DST),
        Some(ETH_P_ARP) => load::<4>(&ctx, ARP_TPA),
        _ => None,
    };
    if target != Some(ADDRESS.load()) {
        return xdp_action::XDP_PASS;
    }
    // A socket missing for this queue drops the frame: the kernel must never
    // see sukima's traffic.
    SOCKETS
        .redirect(ctx.rx_queue_index(), xdp_action::XDP_DROP.into())
        .unwrap_or(xdp_action::XDP_DROP)
}

#[inline(always)]
fn load<const N: usize>(ctx: &XdpContext, offset: usize) -> Option<[u8; N]> {
    let start = ctx.data() + offset;
    if start + N > ctx.data_end() {
        return None;
    }
    // SAFETY: the verifier-visible bounds check above keeps the read inside the
    // packet.
    Some(unsafe { *(start as *const [u8; N]) })
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
