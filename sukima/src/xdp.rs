//! Loading the XDP program that steals sukima's frames and attaching it to the
//! interface.

use std::{ffi::CString, net::Ipv4Addr, os::fd::BorrowedFd};

use anyhow::Context as _;
use aya::{
    Ebpf, EbpfLoader,
    maps::XskMap,
    programs::{Xdp, XdpMode},
};

/// The attached program. Dropping it (including on process exit) detaches it
/// from the interface, so no frames are redirected to sockets that no longer
/// exist.
pub struct Program(Ebpf);

impl Program {
    /// Attaches in generic mode, which works on every driver and still runs
    /// before tc and netfilter.
    pub fn attach(interface: &str, address: Ipv4Addr) -> anyhow::Result<Self> {
        let octets = address.octets();
        let mut ebpf = EbpfLoader::new()
            .override_global("ADDRESS", &octets, true)
            .load(aya::include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/sukima"
            )))
            .context("load XDP program")?;
        let program: &mut Xdp = ebpf
            .program_mut("sukima")
            .context("program sukima")?
            .try_into()?;
        program.load().context("verify XDP program")?;
        program
            .attach(CString::new(interface)?.as_c_str(), XdpMode::Skb)
            .with_context(|| format!("attach XDP program to {interface}"))?;
        Ok(Self(ebpf))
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
