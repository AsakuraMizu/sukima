//! Shared address: mirror ARP without taking it away from the host.

#![no_std]
#![no_main]

mod program;

use aya_ebpf::{
    Global,
    macros::{map, xdp},
    maps::RingBuf,
    programs::XdpContext,
};

/// Inclusive host-order port bounds supplied by the loader.
#[unsafe(no_mangle)]
static SHARED_PORTS: Global<[u16; 2]> = Global::new([0; 2]);

/// A power-of-two multiple of the page size, even on 64 KiB pages.
#[map]
static ARP: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

#[xdp]
pub fn sukima(ctx: XdpContext) -> u32 {
    program::run(ctx, SHARED_PORTS.load(), |frame| {
        // Losing a copy to a full ring must never block the host's ARP.
        let _ = ARP.output(frame, 0);
    })
}
