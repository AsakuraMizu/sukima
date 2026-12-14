//! Loading the XDP program that steals sukima's frames and attaching it to the
//! interface.

use std::{net::Ipv4Addr, ops::RangeInclusive, os::fd::BorrowedFd};

use anyhow::Context as _;
use aya::{
    Ebpf, EbpfLoader,
    maps::{MapData, RingBuf, XskMap},
    programs::{Xdp, XdpMode},
};

/// The attached program. Dropping it (including on process exit) detaches it
/// from the interface, so no frames are redirected to sockets that no longer
/// exist.
pub struct Program(Ebpf);

impl Program {
    /// Attaches in generic mode, which works on every driver and still runs
    /// before tc and netfilter.
    pub fn attach(
        ifindex: u32,
        address: Ipv4Addr,
        shared_ports: Option<&RangeInclusive<u16>>,
    ) -> anyhow::Result<Self> {
        let octets = address.octets();
        let mut loader = EbpfLoader::new();
        loader.override_global("ADDRESS", &octets, true);
        // Aya creates all maps in an object. Keep the Linux 5.8 ring buffer
        // out of the dedicated object, even on kernels supporting it.
        let mut ebpf = if let Some(range) = shared_ports {
            let ports = [*range.start(), *range.end()];
            loader
                .override_global("SHARED_PORTS", &ports, true)
                .load(aya::include_bytes_aligned!(concat!(
                    env!("OUT_DIR"),
                    "/sukima-shared"
                )))
                .context("load shared XDP program (requires BPF ring buffer support)")?
        } else {
            loader
                .load(aya::include_bytes_aligned!(concat!(
                    env!("OUT_DIR"),
                    "/sukima"
                )))
                .context("load XDP program")?
        };
        let program: &mut Xdp = ebpf
            .program_mut("sukima")
            .context("program sukima")?
            .try_into()?;
        program.load().context("verify XDP program")?;
        program
            .attach(ifindex, XdpMode::Skb)
            .with_context(|| format!("attach XDP program to interface {ifindex}"))?;
        Ok(Self(ebpf))
    }

    /// Takes the shared program's single consumer of mirrored ARP frames.
    pub fn take_arp(&mut self) -> anyhow::Result<RingBuf<MapData>> {
        let map = self.0.take_map("ARP").context("map ARP")?;
        RingBuf::try_from(map).context("open ARP ring buffer")
    }

    /// Directs frames arriving on `queue` to the AF_XDP socket `fd`.
    pub fn register(&mut self, queue: u32, fd: BorrowedFd<'_>) -> anyhow::Result<()> {
        let mut sockets = XskMap::try_from(self.0.map_mut("SOCKETS").context("map SOCKETS")?)?;
        sockets
            .set(queue, fd, 0)
            .with_context(|| format!("register socket for queue {queue}"))?;
        Ok(())
    }
}
