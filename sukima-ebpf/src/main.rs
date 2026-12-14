//! Dedicated address: no ring buffer map or helpers required.

#![no_std]
#![no_main]

mod program;

use aya_ebpf::{macros::xdp, programs::XdpContext};

#[xdp]
pub fn sukima(ctx: XdpContext) -> u32 {
    program::run(ctx, [0, 0], |_| {})
}
