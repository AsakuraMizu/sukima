//! The TOML configuration file.

use std::{
    collections::{HashMap, HashSet},
    fmt, fs, io,
    net::{Ipv4Addr, SocketAddr},
    ops::RangeInclusive,
    os::unix,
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
    /// sukima's address and prefix on that interface.
    pub address: Ipv4Cidr,
    /// TCP and UDP ports reserved for sukima when sharing the host's address.
    /// Without a range the address belongs exclusively to sukima.
    pub shared_ports: Option<RangeInclusive<u16>>,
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
    /// Ports on sukima's own address whose connections go to local services.
    pub forward: Vec<Forward>,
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
        let address: Ipv4Cidr = file
            .address
            .parse()
            .map_err(|()| anyhow::anyhow!("address: expected a.b.c.d/len, got {}", file.address))?;
        let shared_ports = match file.shared_ports.as_deref() {
            Some(&[first, last]) if first != 0 && first <= last => Some(first..=last),
            Some(_) => {
                bail!("shared-ports: expected [first, last] with 1 <= first <= last <= 65535")
            }
            None => None,
        };
        // smoltcp ignores ARP replies from outside its configured prefix.
        if shared_ports.is_some() && !address.contains_addr(&file.gateway) {
            bail!(
                "gateway {} must be inside address prefix {address} when sharing IPv4",
                file.gateway
            );
        }
        let has_ingress = file.listen.is_some() || file.socket.is_some();
        if !has_ingress && file.forward.is_empty() {
            bail!("at least one of listen, socket and forward must be given");
        }
        let forward = forwards(file.forward, shared_ports.as_ref())?;
        let mut experiment = file.experiment;
        if experiment.netns.is_some() != (experiment.transport == Transport::Netns) {
            bail!("experiment.netns must be set exactly when transport is 'netns'");
        }
        if experiment.vrf.is_some() != (experiment.transport == Transport::Vrf) {
            bail!("experiment.vrf must be set exactly when transport is 'vrf'");
        }
        if let Some(path) = &mut experiment.netns {
            if path.as_os_str().as_encoded_bytes().contains(&0)
                || (!path.is_absolute() && path.file_name() != Some(path.as_os_str()))
            {
                bail!("experiment.netns: expected a namespace name or absolute path, got {path:?}");
            }
            if !path.is_absolute() {
                *path = Path::new("/run/netns").join(path.as_path());
            }
        }
        if let Some(name) = &experiment.vrf
            && (matches!(name.as_str(), "" | "." | "..")
                || name.len() >= libc::IFNAMSIZ
                || name.contains(['\0', '/', ':'])
                || name.bytes().any(|b| b.is_ascii_whitespace()))
        {
            bail!("experiment.vrf: invalid VRF device name {name:?}");
        }
        let dns = match file.dns {
            Some(dns) => dns,
            // Only the harness's connections resolve names.
            None if !has_ingress || experiment.resolver == Resolver::System => vec![],
            None => host_dns(resolv_confs)?,
        };
        Ok(Self {
            interface: file.interface,
            address,
            shared_ports,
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
            forward,
            hosts: file.hosts,
            experiment,
        })
    }
}

/// The file as written, before validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct File {
    interface: String,
    address: String,
    // TOML can silently truncate a sequence when decoding a fixed-size array.
    shared_ports: Option<Vec<u16>>,
    gateway: Ipv4Addr,
    dns: Option<Vec<Ipv4Addr>>,
    listen: Option<SocketAddr>,
    socket: Option<PathBuf>,
    upstream: Option<String>,
    #[serde(default)]
    forward: Vec<ForwardFile>,
    #[serde(default)]
    hosts: HashMap<String, Ipv4Addr>,
    #[serde(default)]
    experiment: Experiment,
}

/// A `[[forward]]` table as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForwardFile {
    port: u16,
    to: String,
}

/// Settings for evaluating sukima, not for running it: switches that replace
/// parts of sukima's channel with the host's own, to measure what the host's
/// configuration does to each part, and the CA of the lab's offline upstream.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Experiment {
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub resolver: Resolver,
    /// PEM file of the CA certificates an https upstream is verified against,
    /// instead of the built-in roots.
    pub upstream_ca: Option<PathBuf>,
    /// Network namespace name or absolute path for [`Transport::Netns`].
    pub netns: Option<PathBuf>,
    /// VRF master device name for [`Transport::Vrf`].
    pub vrf: Option<String>,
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
    /// Kernel sockets created in [`Experiment::netns`].
    Netns,
    /// Kernel sockets bound to [`Experiment::vrf`].
    Vrf,
}

/// What resolves names missing from the static table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Resolver {
    /// Queries the configured DNS servers through the selected namespace or
    /// VRF. Both [`Transport::Sukima`] and [`Transport::Kernel`] use sukima's
    /// own stack for these queries.
    #[default]
    Sukima,
    /// The host's resolver, for comparison.
    System,
}

/// A port on sukima's own address whose TCP connections are relayed to a
/// local service.
#[derive(Debug)]
pub struct Forward {
    pub port: u16,
    pub to: Target,
}

/// The local service a forwarded port leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A TCP address on loopback.
    Tcp(SocketAddr),
    /// A unix socket, by absolute path.
    Unix(PathBuf),
}

impl Target {
    fn parse(s: &str) -> anyhow::Result<Self> {
        match s.parse::<SocketAddr>() {
            Ok(addr) if addr.ip().is_loopback() => {
                if addr.port() == 0 {
                    bail!("target port must not be 0, got {s}");
                }
                Ok(Self::Tcp(addr))
            }
            Err(_) if Path::new(s).is_absolute() => {
                // Checks what fits a socket address, without the socket having
                // to exist yet.
                unix::net::SocketAddr::from_pathname(s)
                    .with_context(|| format!("invalid unix socket path {s:?}"))?;
                Ok(Self::Unix(s.into()))
            }
            _ => bail!("expected a loopback ip:port or an absolute unix socket path, got {s}"),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(addr) => addr.fmt(f),
            Self::Unix(path) => path.display().fmt(f),
        }
    }
}

/// Validates the `[[forward]]` tables. On an address shared with the host,
/// sukima receives only `shared_ports`, so the forwarded ports must be among
/// them.
fn forwards(
    tables: Vec<ForwardFile>,
    shared_ports: Option<&RangeInclusive<u16>>,
) -> anyhow::Result<Vec<Forward>> {
    let mut ports = HashSet::new();
    tables
        .into_iter()
        .map(|table| {
            if table.port == 0 {
                bail!("forward: port must not be 0");
            }
            if !ports.insert(table.port) {
                bail!("forward: port {} is given twice", table.port);
            }
            if let Some(shared) = shared_ports
                && !shared.contains(&table.port)
            {
                bail!(
                    "forward port {}: must be inside shared-ports [{}, {}] when sharing the \
                     host's address",
                    table.port,
                    shared.start(),
                    shared.end()
                );
            }
            let to =
                Target::parse(&table.to).with_context(|| format!("forward port {}", table.port))?;
            Ok(Forward {
                port: table.port,
                to,
            })
        })
        .collect()
}

/// Where reverse-proxied requests go.
#[derive(Debug)]
pub struct Upstream {
    /// Name or address to connect to; for https, also the name the
    /// certificate is verified for.
    pub host: String,
    pub port: u16,
    /// Value for the rewritten `Host` header.
    pub authority: HeaderValue,
    /// Whether the upstream is https.
    pub is_tls: bool,
}

impl Upstream {
    fn parse(s: &str) -> anyhow::Result<Self> {
        let uri: Uri = s.parse()?;
        // Rejected before any message echoes the URL, which would leak the
        // credentials into the logs.
        if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
            bail!("must not carry userinfo");
        }
        let (is_tls, default_port) = match uri.scheme_str() {
            Some("http") => (false, 80),
            Some("https") => (true, 443),
            _ => bail!("expected an http:// or https:// URL, got {s}"),
        };
        if uri.path_and_query().is_some_and(|p| p.as_str() != "/") {
            bail!("must not carry a path, got {s}");
        }
        let authority = uri.authority().context("missing host")?;
        // Without userinfo, the host is followed by nothing or by the port,
        // which the authority's own parser lets be signed, zero, out of range
        // or not a number at all.
        let port = match &authority.as_str()[authority.host().len()..] {
            "" => default_port,
            rest => rest
                .strip_prefix(':')
                .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|p| p.parse().ok())
                .filter(|&p| p != 0)
                .with_context(|| format!("invalid port, got {s}"))?,
        };
        Ok(Self {
            host: authority.host().to_owned(),
            port,
            authority: HeaderValue::from_str(authority.as_str())?,
            is_tls,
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
    fn comparison_transports_require_exactly_their_own_target() {
        for (transport, target) in [
            ("sukima", ""),
            ("kernel", ""),
            ("netns", "netns = 'lab'"),
            ("vrf", "vrf = 'vrf7'"),
        ] {
            for fields in [
                "",
                "netns = 'lab'",
                "vrf = 'vrf7'",
                "netns = 'lab'\nvrf = 'vrf7'",
            ] {
                let text = format!("dns = []\n[experiment]\ntransport = '{transport}'\n{fields}");
                let result = Config::validate(file(&text), &[]);
                assert_eq!(result.is_ok(), fields == target, "{text}: {result:?}");
            }
        }
    }

    #[test]
    fn netns_accepts_names_and_absolute_paths_only() {
        let config = |name: &str| {
            let text = format!("dns = []\n[experiment]\ntransport = 'netns'\nnetns = '{name}'");
            Config::validate(file(&text), &[])
        };
        for (name, path) in [
            ("lab", "/run/netns/lab"),
            ("/proc/1/ns/net", "/proc/1/ns/net"),
        ] {
            assert_eq!(
                config(name).unwrap().experiment.netns.as_deref(),
                Some(Path::new(path))
            );
        }
        for name in ["", ".", "..", "a/b", "../x"] {
            assert!(config(name).is_err(), "{name}");
        }
    }

    #[test]
    fn the_system_resolver_needs_no_dns() {
        let dir = TempDir::new("system-resolver");
        let missing = dir.missing("missing");

        let config = Config::validate(file("[experiment]\nresolver = \"system\""), &[&missing]);
        assert!(config.unwrap().dns.is_empty());
    }

    #[test]
    fn forwards_lead_to_loopback_addresses_or_unix_sockets() {
        let dir = TempDir::new("forwards");
        let config = Config::validate(
            file(
                "dns = []\n[[forward]]\nport = 22\nto = \"127.0.0.1:22\"\n[[forward]]\nport = \
                 2222\nto = \"[::1]:2222\"\n[[forward]]\nport = 23\nto = \"/run/sshd.sock\"",
            ),
            &[&dir.missing("missing")],
        )
        .unwrap();
        let forwards: Vec<_> = config.forward.iter().map(|f| (f.port, &f.to)).collect();
        assert_eq!(
            forwards,
            [
                (22, &Target::Tcp("127.0.0.1:22".parse().unwrap())),
                (2222, &Target::Tcp("[::1]:2222".parse().unwrap())),
                (23, &Target::Unix("/run/sshd.sock".into())),
            ]
        );
        assert_eq!(config.forward[1].to.to_string(), "[::1]:2222");
        assert_eq!(config.forward[2].to.to_string(), "/run/sshd.sock");
    }

    #[test]
    fn forward_rejects_other_targets_port_zero_and_repeated_ports() {
        let dir = TempDir::new("bad-forwards");
        let missing = dir.missing("missing");
        let validate = |tables: &str| {
            let error = Config::validate(file(&format!("dns = []\n{tables}")), &[&missing])
                .expect_err(tables);
            format!("{error:#}")
        };

        for to in [
            "192.0.2.1:22",
            "0.0.0.0:22",
            "localhost:22",
            "127.0.0.1",
            "run/sshd.sock",
            "",
        ] {
            let message = validate(&format!("[[forward]]\nport = 22\nto = \"{to}\""));
            assert!(
                message.starts_with(
                    "forward port 22: expected a loopback ip:port or an absolute unix socket path"
                ),
                "{to}: {message}"
            );
        }
        for to in ["127.0.0.1:0", "[::1]:0"] {
            let message = validate(&format!("[[forward]]\nport = 22\nto = \"{to}\""));
            assert!(
                message.starts_with("forward port 22: target port must not be 0"),
                "{to}: {message}"
            );
        }
        let long = format!("/{}", "a".repeat(108));
        for to in ["/run/ssh\\u0000d.sock", &long] {
            let message = validate(&format!("[[forward]]\nport = 22\nto = \"{to}\""));
            assert!(
                message.starts_with("forward port 22: invalid unix socket path"),
                "{to}: {message}"
            );
        }
        let message = validate("[[forward]]\nport = 0\nto = \"127.0.0.1:22\"");
        assert!(message.contains("port must not be 0"), "{message}");
        let message = validate(
            "[[forward]]\nport = 22\nto = \"127.0.0.1:22\"\n[[forward]]\nport = 22\nto = \
             \"/run/sshd.sock\"",
        );
        assert!(message.contains("port 22 is given twice"), "{message}");
    }

    #[test]
    fn forward_ports_must_be_shared_ports_on_a_shared_address() {
        let forward = |port: u16| format!("[[forward]]\nport = {port}\nto = \"127.0.0.1:22\"");
        let shared = |port| {
            let text = format!("shared-ports = [50000, 50127]\ndns = []\n{}", forward(port));
            Config::validate(file(&text), &[])
        };
        for port in [50000, 50127] {
            assert_eq!(shared(port).unwrap().forward[0].port, port);
        }
        for port in [22, 49999, 50128] {
            let error = format!("{:#}", shared(port).unwrap_err());
            assert_eq!(
                error,
                format!(
                    "forward port {port}: must be inside shared-ports [50000, 50127] when sharing \
                     the host's address"
                )
            );
        }

        // A dedicated address takes any port, the outbound range included.
        for port in [1, 22, 49152, 65535] {
            let config = Config::validate(file(&format!("dns = []\n{}", forward(port))), &[]);
            assert_eq!(config.unwrap().forward[0].port, port);
        }
    }

    #[test]
    fn forwards_alone_need_no_ingress_endpoint_nor_dns() {
        let dir = TempDir::new("forwards-alone");
        let missing = dir.missing("missing");
        let base = "interface = \"eth0\"\naddress = \"192.0.2.10/24\"\ngateway = \"192.0.2.1\"\n";

        let file: File = toml::from_str(&format!(
            "{base}[[forward]]\nport = 22\nto = \"127.0.0.1:22\""
        ))
        .unwrap();
        let config = Config::validate(file, &[&missing]).unwrap();
        assert!(config.listen.is_none() && config.socket.is_none());
        assert!(config.dns.is_empty());
        assert_eq!(config.forward.len(), 1);

        let error = Config::validate(toml::from_str(base).unwrap(), &[&missing]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "at least one of listen, socket and forward must be given"
        );
    }

    #[test]
    fn upstream_port_defaults_by_scheme_and_an_explicit_one_is_kept() {
        let cases = [
            ("https://api.test", 443, "api.test", true),
            ("https://api.test:8443/", 8443, "api.test:8443", true),
            ("http://api.test", 80, "api.test", false),
            ("http://api.test:8080", 8080, "api.test:8080", false),
            ("https://api.test:00443", 443, "api.test:00443", true),
        ];
        for (s, port, authority, is_tls) in cases {
            let upstream = Upstream::parse(s).unwrap();
            assert_eq!(upstream.host, "api.test", "{s}");
            assert_eq!(upstream.port, port, "{s}");
            assert_eq!(upstream.authority, authority, "{s}");
            assert_eq!(upstream.is_tls, is_tls, "{s}");
        }

        let upstream = Upstream::parse("https://[::1]:8443").unwrap();
        assert_eq!(upstream.host, "[::1]");
        assert_eq!(upstream.port, 8443);
        assert_eq!(upstream.authority, "[::1]:8443");
    }

    #[test]
    fn upstream_rejects_other_schemes_paths_userinfo_and_bad_ports() {
        for s in [
            "ftp://example.com",
            "example.com:443",
            "/v1",
            "https://example.com/v1",
            "http://example.com/?q",
            "https://user@example.com:443",
            "https://example.com:65536",
            "https://example.com:abc",
            "https://example.com:",
            "https://example.com:+443",
            "https://[::1]:+443",
            "https://example.com:0",
            "https://example.com:000",
        ] {
            assert!(Upstream::parse(s).is_err(), "{s}");
        }
    }

    #[test]
    fn upstream_userinfo_is_rejected_without_echoing_it() {
        let e = Upstream::parse("ftp://user:secret@example.com/v1").unwrap_err();
        assert!(!format!("{e:#}").contains("secret"), "{e:#}");
    }

    #[test]
    fn shared_ports_are_an_inclusive_range_of_nonzero_ports() {
        let validate =
            |ports: &str| Config::validate(file(&format!("shared-ports = {ports}\ndns = []")), &[]);
        for (first, last) in [(1, 65535), (50000, 50000)] {
            let config = validate(&format!("[{first}, {last}]")).unwrap();
            assert_eq!(config.shared_ports, Some(first..=last));
        }
        for ports in ["[0, 1]", "[2, 1]", "[1, 2, 3]"] {
            let error = validate(ports).unwrap_err();
            assert!(
                error.to_string().contains("shared-ports"),
                "{ports}: {error}"
            );
        }
    }

    #[test]
    fn shared_gateway_must_be_inside_the_configured_prefix() {
        for address in ["192.0.2.10/32", "192.0.2.10/29", "198.51.100.2/24"] {
            let mut config = file("shared-ports = [50000, 50127]\ndns = []");
            config.address = address.into();
            let error = Config::validate(config, &[]).unwrap_err();
            assert!(error.to_string().contains("gateway"), "{address}: {error}");
        }
        let mut config = file("shared-ports = [50000, 50127]\ndns = []");
        config.address = "192.0.2.10/28".into();
        Config::validate(config, &[]).unwrap();
    }
}
