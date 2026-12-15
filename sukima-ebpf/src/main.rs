//! Splits traffic between the host and sukima's per-queue AF_XDP sockets.

#![no_std]
#![no_main]

use aya_ebpf::{
    Global,
    bindings::xdp_action,
    macros::{map, xdp},
    maps::{RingBuf, XskMap},
    programs::XdpContext,
};
use sukima_ebpf::{Action, classify};

/// sukima's IPv4 address as raw network-order bytes; the loader overrides it.
#[unsafe(no_mangle)]
static ADDRESS: Global<[u8; 4]> = Global::new([0; 4]);

/// Inclusive host-order port bounds of a shared address. A zero first port,
/// never valid in a range, marks a dedicated address; the loader overrides it.
#[unsafe(no_mangle)]
static SHARED_PORTS: Global<[u16; 2]> = Global::new([0; 2]);

/// AF_XDP sockets indexed by receive queue.
#[map]
static SOCKETS: XskMap = XskMap::with_max_entries(MAX_QUEUES, 0);

/// Only shared addresses mirror ARP. The size must be a power-of-two
/// multiple of the page size, even on 64 KiB pages.
#[map]
static ARP: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

/// Receive queues sukima can serve.
const MAX_QUEUES: u32 = 256;

#[xdp]
pub fn sukima(ctx: XdpContext) -> u32 {
    let packet = ctx.data() as *const u8..ctx.data_end() as *const u8;
    let ports = SHARED_PORTS.load();
    // SAFETY: XDP supplies a contiguous, initialized packet region from data
    // to data_end, valid until we return or adjust the packet. No helper
    // mutates it during classification.
    match unsafe { classify(packet, ADDRESS.load(), (ports[0] != 0).then_some(ports)) } {
        Action::Pass => xdp_action::XDP_PASS,
        Action::MirrorArp(frame) => {
            // Losing a copy to a full ring must never block the host's ARP.
            let _ = ARP.output(&frame, 0);
            xdp_action::XDP_PASS
        }
        Action::Drop => xdp_action::XDP_DROP,
        // Missing sockets, including during a queue rebuild, must never
        // expose sukima's connections to the host's TCP stack.
        Action::Redirect => SOCKETS
            .redirect(ctx.rx_queue_index(), xdp_action::XDP_DROP.into())
            .unwrap_or(xdp_action::XDP_DROP),
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
