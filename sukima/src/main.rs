//! sukima: a software out-of-band channel on a single Linux host. Requests from
//! the harness reach the upstream through sukima's own stack on AF_XDP,
//! untouched by the host's network configuration.

mod config;
mod proxy;
mod stack;
mod xdp;
mod xsk;

use std::{path::Path, pin::pin};

use anyhow::Context as _;
use futures_util::{FutureExt as _, select};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[compio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let path = std::env::args_os()
        .nth(1)
        .context("usage: sukima <config.toml>")?;
    let config = config::Config::load(Path::new(&path))?;

    // Detaches when dropped at the end of main.
    let mut program = xdp::Program::attach(&config.interface, config.address.address())?;
    let device = xsk::Device::open(&config.interface)
        .with_context(|| format!("open AF_XDP sockets on {}", config.interface))?;
    for (queue, fd) in device.sockets() {
        program.register(queue, fd)?;
    }
    info!(
        "{} on {} ({})",
        config.address,
        config.interface,
        device.mac()
    );

    let net = stack::Net::new(device, &config);
    select! {
        r = pin!(net.drive().fuse()) => r.context("network stack"),
        r = pin!(proxy::serve(&net, config.listen, config.upstream).fuse()) => r,
    }
}
