//! sukima: a software out-of-band channel on a single Linux host. Requests from
//! the harness reach the upstream through sukima's own stack on AF_XDP,
//! untouched by the host's network configuration.

mod config;
mod network;
mod proxy;
mod stack;
mod xdp;
mod xsk;

use std::{path::Path, pin::pin};

use anyhow::Context as _;
use futures_util::{FutureExt as _, future, select};
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::config::{Config, Resolver, Transport};

#[compio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let path = std::env::args_os()
        .nth(1)
        .context("usage: sukima <config.toml>")?;
    let config = Config::load(Path::new(&path))?;

    // The program detaches when dropped at the end of main.
    let stack = if config.transport == Transport::Sukima || config.resolver == Resolver::Sukima {
        Some(start(&config)?)
    } else {
        None
    };
    let net = stack.as_ref().map(|(_, net)| net);
    let network = network::Network::new(&config, net);
    let drive = async {
        match net {
            Some(net) => net.drive().await,
            None => future::pending().await,
        }
    };
    select! {
        r = pin!(drive.fuse()) => r.context("network stack"),
        r = pin!(proxy::serve(config.listen, config.upstream, network).fuse()) => r,
    }
}

/// Attaches the XDP program and opens sukima's stack on the AF_XDP sockets.
fn start(config: &Config) -> anyhow::Result<(xdp::Program, stack::Net)> {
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
    Ok((program, stack::Net::new(device, config)))
}
