//! The TOML configuration file.

use std::{
    collections::HashMap,
    fs, io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, bail};
use http::{HeaderValue, Uri};
use serde::Deserialize;
use smoltcp::wire::Ipv4Cidr;
use tracing::info;

/// Host resolver configurations that supply the DNS servers when the file
/// names none, tried in turn. systemd-resolved's list of upstream servers comes
/// first: `/etc/resolv.conf` then usually names only its loopback stub.
const HOST_RESOLV_CONFS: [&str; 2] = ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"];

#[derive(Debug)]
pub struct Config {
    /// Interface the XDP program attaches to.
    pub interface: String,
    /// sukima's own address and prefix on that interface.
    pub address: Ipv4Cidr,
    pub gateway: Ipv4Addr,
    /// DNS servers sukima queries itself: those in the file, or else, if the
    /// resolver uses them, the host's, read once at startup.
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
        let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let file = toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        Self::validate(file, &HOST_RESOLV_CONFS.map(Path::new))
    }

    /// Validates `file`, taking the DNS servers it omits from the first of
    /// `resolv_confs` that names any.
    fn validate(file: File, resolv_confs: &[&Path]) -> anyhow::Result<Self> {
        let address = file
            .address
            .parse()
            .map_err(|()| anyhow::anyhow!("address: expected a.b.c.d/len, got {}", file.address))?;
        if file.listen.is_none() && file.socket.is_none() {
            bail!("listen, socket or both must be given");
        }
        let dns = match file.dns {
            Some(dns) => dns,
            None if file.experiment.resolver == Resolver::System => vec![],
            None => host_dns(resolv_confs)?,
        };
        Ok(Self {
            interface: file.interface,
            address,
            gateway: file.gateway,
            dns,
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
    dns: Option<Vec<Ipv4Addr>>,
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

/// Reads the nameservers of the first of `paths` that names any usable one.
fn host_dns(paths: &[&Path]) -> anyhow::Result<Vec<Ipv4Addr>> {
    for path in paths {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
        };
        let servers = nameservers(&text);
        if !servers.is_empty() {
            info!("dns: using {servers:?} from {}", path.display());
            return Ok(servers);
        }
    }
    let paths: Vec<_> = paths
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    bail!(
        "dns is not given, and none of {} names a non-loopback IPv4 nameserver",
        paths.join(", ")
    )
}

/// Collects the distinct IPv4 nameservers of a resolv.conf, in order.
///
/// Loopback servers are skipped: sukima's packets bypass the kernel, so they
/// cannot reach a local stub resolver such as systemd-resolved's 127.0.0.53.
fn nameservers(text: &str) -> Vec<Ipv4Addr> {
    let mut servers = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(Ok(addr)) = words.next().map(str::parse::<Ipv4Addr>) else {
            continue;
        };
        if !addr.is_loopback() && !addr.is_unspecified() && !servers.contains(&addr) {
            servers.push(addr);
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use std::process;

    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
    const B: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 53);

    /// A directory of its own under the system's temporary one, removed on
    /// drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("sukima-{name}-{}", process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// Writes `text` to the file `name` in the directory, and returns its
        /// path.
        fn file(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, text).unwrap();
            path
        }

        fn missing(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn file(extra: &str) -> File {
        let text = format!(
            "interface = \"eth0\"\naddress = \"192.0.2.10/24\"\ngateway = \"192.0.2.1\"\nlisten = \
             \"127.0.0.1:7890\"\n{extra}"
        );
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn reads_distinct_non_loopback_ipv4_nameservers() {
        let text = "\
# Generated by NetworkManager
; nameserver 192.0.2.1
#nameserver 192.0.2.2
search example.com

nameserver 127.0.0.53
  nameserver\t192.0.2.53   # primary
nameserver 2001:db8::53
nameserver fe80::1%eth0
nameserver 0.0.0.0
nameserver 127.1.2.3
nameserver
nameserver not-an-address
nameservers 192.0.2.3
nameserver 198.51.100.53
nameserver 192.0.2.53
options edns0 trust-ad
";
        assert_eq!(nameservers(text), [A, B]);
    }

    #[test]
    fn prefers_systemd_resolved_and_falls_back_to_etc() {
        let dir = TempDir::new("prefers-resolved");
        let resolved = dir.file("resolved", "nameserver 192.0.2.53\n");
        let stub = dir.file("stub", "nameserver 127.0.0.53\noptions edns0\n");
        let etc = dir.file("etc", "nameserver 127.0.0.53\nnameserver 198.51.100.53\n");
        let missing = dir.missing("missing");

        assert_eq!(host_dns(&[&resolved, &etc]).unwrap(), [A]);
        assert_eq!(host_dns(&[&missing, &etc]).unwrap(), [B]);
        assert_eq!(host_dns(&[&stub, &etc]).unwrap(), [B]);
    }

    #[test]
    fn omitted_dns_without_usable_host_servers_fails_startup() {
        let dir = TempDir::new("no-host-dns");
        let stub = dir.file("stub", "nameserver 127.0.0.53\n");
        let missing = dir.missing("missing");

        let error = Config::validate(file(""), &[&missing, &stub]).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("non-loopback IPv4 nameserver"),
            "{message}"
        );
        assert!(message.contains(&*stub.to_string_lossy()), "{message}");
    }

    #[test]
    fn omitted_dns_is_read_from_the_host() {
        let dir = TempDir::new("host-dns");
        let etc = dir.file("etc", "nameserver 127.0.0.53\nnameserver 198.51.100.53\n");
        let missing = dir.missing("missing");

        let config = Config::validate(file(""), &[&missing, &etc]).unwrap();
        assert_eq!(config.dns, [B]);
    }

    #[test]
    fn explicit_dns_skips_the_host() {
        let dir = TempDir::new("explicit-dns");
        let etc = dir.file("etc", "nameserver 198.51.100.53\n");

        let config = Config::validate(file("dns = [\"192.0.2.53\"]"), &[&etc]).unwrap();
        assert_eq!(config.dns, [A]);
        let config = Config::validate(file("dns = []"), &[&etc]).unwrap();
        assert!(config.dns.is_empty());
    }

    #[test]
    fn the_system_resolver_needs_no_dns() {
        let dir = TempDir::new("system-resolver");
        let missing = dir.missing("missing");

        let config = Config::validate(file("[experiment]\nresolver = \"system\""), &[&missing]);
        assert!(config.unwrap().dns.is_empty());
    }
}
