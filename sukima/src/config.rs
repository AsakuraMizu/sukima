//! The TOML configuration file.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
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
    /// Loopback endpoint the harness sends plain HTTP requests to.
    pub listen: SocketAddr,
    pub upstream: Upstream,
    /// Static name resolution, consulted before the resolver.
    pub hosts: HashMap<String, Ipv4Addr>,
    pub transport: Transport,
    pub resolver: Resolver,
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
        Ok(Self {
            interface: file.interface,
            address,
            gateway: file.gateway,
            dns: file.dns,
            listen: file.listen,
            upstream: Upstream::parse(&file.upstream).context("upstream")?,
            hosts: file.hosts,
            transport: file.transport,
            resolver: file.resolver,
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
    listen: SocketAddr,
    upstream: String,
    #[serde(default)]
    hosts: HashMap<String, Ipv4Addr>,
    #[serde(default)]
    transport: Transport,
    #[serde(default)]
    resolver: Resolver,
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
