//! Splits traffic between the host and sukima's per-queue AF_XDP sockets.

use aya_ebpf::{Global, bindings::xdp_action, macros::map, maps::XskMap, programs::XdpContext};
use sukima_ebpf::{Action, classify};

/// sukima's IPv4 address as raw network-order bytes; the loader overrides it.
#[unsafe(no_mangle)]
static ADDRESS: Global<[u8; 4]> = Global::new([0; 4]);

/// AF_XDP sockets indexed by receive queue.
#[map]
static SOCKETS: XskMap = XskMap::with_max_entries(MAX_QUEUES, 0);

/// Receive queues sukima can serve.
const MAX_QUEUES: u32 = 256;

#[inline(always)]
pub(super) fn run(ctx: XdpContext, ports: [u16; 2], mirror: impl FnOnce(&[u8; 42])) -> u32 {
    let data = ctx.data();
    // SAFETY: XDP supplies a contiguous, initialized packet region from
    // data to data_end, valid until we return or adjust the packet. No
    // helper mutates it during classification.
    let bytes = unsafe { core::slice::from_raw_parts(data as *const u8, ctx.data_end() - data) };
    match classify(bytes, ADDRESS.load(), ports) {
        Action::Pass => xdp_action::XDP_PASS,
        Action::MirrorArp(frame) => {
            mirror(&frame);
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
