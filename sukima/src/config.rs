//! The TOML configuration file.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, bail};
use http::{HeaderValue, Uri};
use serde::Deserialize;
use smoltcp::{config::DNS_MAX_SERVER_COUNT, wire::Ipv4Cidr};

#[derive(Debug)]
pub struct Config {
    /// Interface the XDP program attaches to.
    pub interface: String,
    /// sukima's own address and prefix on that interface.
    pub address: Ipv4Cidr,
    pub gateway: Ipv4Addr,
    /// DNS servers sukima queries itself.
    pub dns: Vec<Ipv4Addr>,
    /// Loopback TCP endpoint for the harness.
    pub listen: Option<SocketAddr>,
    /// Unix socket endpoint for the harness.
    pub socket: Option<PathBuf>,
    /// Where reverse-proxied requests go.
    pub upstream: Option<Upstream>,
    /// Static name resolution, consulted before the resolver.
    pub hosts: HashMap<String, Ipv4Addr>,
    pub experiment: Experiment,
}

impl Config {
    /// Reads and validates the configuration file at `path`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let file: File =
            toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        let address = file
            .address
            .parse()
            .map_err(|()| anyhow::anyhow!("address: expected a.b.c.d/len, got {}", file.address))?;
        if file.dns.len() > DNS_MAX_SERVER_COUNT {
            bail!("dns: at most {DNS_MAX_SERVER_COUNT} servers are supported");
        }
        if file.listen.is_none() && file.socket.is_none() {
            bail!("listen, socket or both must be given");
        }
        Ok(Self {
            interface: file.interface,
            address,
            gateway: file.gateway,
            dns: file.dns,
            listen: file.listen,
            socket: file.socket,
            upstream: file
                .upstream
                .as_deref()
                .map(Upstream::parse)
                .transpose()
                .context("upstream")?,
            hosts: file.hosts,
            experiment: file.experiment,
        })
    }
}

/// The file as written, before validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct File {
    interface: String,
    address: String,
    gateway: Ipv4Addr,
    #[serde(default)]
    dns: Vec<Ipv4Addr>,
    listen: Option<SocketAddr>,
    socket: Option<PathBuf>,
    upstream: Option<String>,
    #[serde(default)]
    hosts: HashMap<String, Ipv4Addr>,
    #[serde(default)]
    experiment: Experiment,
}

/// Switches that replace parts of sukima's channel with the host's own, to
/// measure what the host's configuration does to each part. They are for
/// evaluating sukima, not for running it.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Experiment {
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub resolver: Resolver,
}

/// What carries outbound connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    /// sukima's own stack on AF_XDP.
    #[default]
    Sukima,
    /// The host's network stack, for comparison.
    Kernel,
}

/// What resolves names missing from the static table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Resolver {
    /// The `dns` servers, queried over sukima's own stack.
    #[default]
    Sukima,
    /// The host's resolver, for comparison.
    System,
}

/// Where reverse-proxied requests go.
#[derive(Debug)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
    /// Value for the rewritten `Host` header.
    pub authority: HeaderValue,
}

impl Upstream {
    fn parse(s: &str) -> anyhow::Result<Self> {
        let uri: Uri = s.parse()?;
        if uri.scheme_str() != Some("http") {
            bail!("only http:// upstreams are supported, got {s}");
        }
        if uri.path_and_query().is_some_and(|p| p.as_str() != "/") {
            bail!("must not carry a path, got {s}");
        }
        let authority = uri.authority().context("missing host")?;
        Ok(Self {
            host: authority.host().to_owned(),
            port: authority.port_u16().unwrap_or(80),
            authority: HeaderValue::from_str(authority.as_str())?,
        })
    }
}
