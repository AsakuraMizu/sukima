//! sukima: a software out-of-band channel on a single Linux host. Requests from
//! the harness reach the upstream through sukima's own stack on AF_XDP, and
//! forwarded ports let peers reach local services such as sshd through it, both
//! untouched by the host's network configuration.

mod config;
mod dns;
mod forward;
mod ingress;
mod network;
mod relay;
mod stack;
mod xdp;
mod xsk;

use std::{path::Path, pin::pin, rc::Rc};

use anyhow::Context as _;
use futures_util::{FutureExt as _, select};
use tracing_subscriber::EnvFilter;

use crate::{config::Config, network::Network};

#[compio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let path = std::env::args_os()
        .nth(1)
        .context("usage: sukima <config.toml>")?;
    let mut config = Config::load(Path::new(&path))?;
    let upstream = config
        .upstream
        .take()
        .map(|upstream| ingress::Upstream::new(upstream, config.experiment.upstream_ca.as_deref()))
        .transpose()?;

    let network = Rc::new(Network::new(&config)?);
    // Before the stack is first driven, so that no SYN finds a port closed.
    let forwarder = forward::Forwarder::bind(config.forward, &network)?;
    select! {
        r = pin!(network.drive().fuse()) => r.context("network stack"),
        r = pin!(ingress::serve(config.listen, config.socket, upstream, network.clone()).fuse()) => r,
        never = pin!(forwarder.serve().fuse()) => match never {},
    }
}
