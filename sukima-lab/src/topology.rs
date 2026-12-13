//! A case's network, each node in its own network namespace:
//!
//! ```text
//! host (sukima, curl) --eth0-- gw (router, DNS) --eth1-- origin (model API mock, example.com)
//!  192.0.2.2 (+ .10 if dedicated)  192.0.2.1 / 198.51.100.1    198.51.100.2 :80 http or :443 https
//!  [local service]                                              [curl, inbound]
//! ```
//!
//! An https origin serves the mock with a certificate from a CA made for the
//! run, which sukima and curl trust; the mock itself then listens only on the
//! origin's loopback. For inbound runs, the host also runs a local service, a
//! second mock on port 8080, which sukima forwards a port of its own address
//! to: 2222 on 192.0.2.10, or on a shared address the top of the shared ports
//! on 192.0.2.2. The origin is then the client.

use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::FileTypeExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, anyhow, bail};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};

use crate::case::{BODY_SIZE, Scenario, Upstream, shell_path, shell_quote};

/// The certificate of the CA that issued the origin's, in the case directory.
const ORIGIN_CA: &str = "ca.pem";
/// The origin's certificate, in the case directory.
const ORIGIN_CERT: &str = "origin.pem";
/// The origin's private key, in the case directory.
const ORIGIN_KEY: &str = "origin.key";
/// The origin's TLS terminator, which serves the mock over https, in the case
/// directory.
const TLS_TERMINATOR: &str = "tls-terminator.js";
/// The inclusive TCP/UDP reservation in shared-address scenarios.
const SHARED_PORTS: (u16, u16) = (50000, 50127);
/// The host's own address.
pub const HOST_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
/// sukima's own address in the host's subnet, unless it shares the host's.
const SUKIMA_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
/// sukima's forwarded port on its own address, for inbound runs.
const FORWARD_PORT: u16 = 2222;
/// sukima's forwarded port on the shared address, for inbound runs: it must
/// lie in the shared ports, which alone reach sukima.
const SHARED_FORWARD_PORT: u16 = SHARED_PORTS.1;
/// The host's local service that sukima forwards to, for inbound runs. It
/// listens on every address, so the direct request reaches it at its port on
/// the host's address.
pub const LOCAL_SERVICE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
// On a shared address, the shared ports reach sukima; the direct request must
// reach the host's kernel.
const _: () =
    assert!(LOCAL_SERVICE.port() < SHARED_PORTS.0 || LOCAL_SERVICE.port() > SHARED_PORTS.1);
/// sukima's TCP endpoint in the host.
const SUKIMA_LISTEN: &str = "127.0.0.1:7890";
/// sukima's log in the case directory.
pub const SUKIMA_LOG: &str = "sukima.log";
/// How long services may take to come up.
const READY_TIMEOUT: Duration = Duration::from_secs(5);
/// Proxy settings the container may inherit, as Docker passes on the client's.
/// The lab's network is closed, and every request names its own proxy if it
/// uses one.
const PROXY_VARIABLES: [&str; 8] = [
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
];

pub struct Topology {
    dir: PathBuf,
    pub upstream: Upstream,
    /// sukima's unix socket endpoint, kept in `/tmp` by default so deep
    /// repository paths do not exceed `SUN_LEN`.
    socket: Option<PathBuf>,
    /// The certificate of the CA that issued the origin's, for an https
    /// origin.
    ca: Option<PathBuf>,
    /// Whether sukima shares the host's address.
    shared: bool,
    /// Whether the host runs [`LOCAL_SERVICE`] and sukima forwards to it.
    inbound: bool,
    /// Killed before the namespaces are deleted, so none keeps a namespace
    /// alive.
    children: Vec<Child>,
    sukima: Option<Child>,
    listen: Option<std::net::SocketAddr>,
    pub host: Node,
    netns: Option<Node>,
    gw: Node,
    pub origin: Node,
}

/// A network namespace. Nodes with their own kernel (microVMs) will offer the
/// same `sh` and `spawn`.
pub struct Node {
    ns: String,
    sukima_pid: Option<u32>,
}

impl Topology {
    /// Builds the namespaces, links and services, and waits until the host
    /// reaches the origin by name at its URL, and for `inbound`
    /// runs its [`LOCAL_SERVICE`]. `fixtures` holds the replies of both model
    /// API mocks; `dir`, which must exist, receives configs, certificates and
    /// logs.
    pub fn build(
        prefix: &str,
        dir: PathBuf,
        fixtures: &Path,
        scenario: &Scenario,
    ) -> anyhow::Result<Self> {
        let mut topology = Self {
            dir,
            upstream: scenario.upstream(prefix)?,
            socket: None,
            ca: None,
            shared: scenario.shared,
            inbound: scenario.inbound,
            children: vec![],
            sukima: None,
            listen: None,
            host: Node::create(format!("{prefix}-host"))?,
            netns: scenario
                .needs_netns()
                .then(|| Node::create(format!("{prefix}-net")))
                .transpose()?,
            gw: Node::create(format!("{prefix}-gw"))?,
            origin: Node::create(format!("{prefix}-origin"))?,
        };
        let t = &mut topology;
        link(&format!("{prefix}l0"), (&t.host, "eth0"), (&t.gw, "eth0"))?;
        link(&format!("{prefix}l1"), (&t.gw, "eth1"), (&t.origin, "eth0"))?;

        t.host.run(&format!(
            "ip link set lo up && ip link set eth0 up && ip addr add {HOST_IP}/24 dev eth0 && ip \
             route add default via 192.0.2.1"
        ))?;
        if t.shared {
            // Reserve before even the readiness check can allocate a port.
            let (first, last) = SHARED_PORTS;
            t.host.run(&format!(
                "sysctl -qw net.ipv4.ip_local_reserved_ports={first}-{last}"
            ))?;
        }
        let etc = t.host.etc();
        fs::create_dir_all(&etc)?;
        fs::write(etc.join("resolv.conf"), "nameserver 192.0.2.1\n")?;

        t.gw.run(
            "ip link set lo up && ip link set eth0 up && ip link set eth1 up && ip addr add \
             192.0.2.1/24 dev eth0 && ip addr add 198.51.100.1/24 dev eth1 && sysctl -qw \
             net.ipv4.ip_forward=1",
        )?;
        let pid_file = format!("--pid-file={}", t.dir.join("dnsmasq.pid").display());
        let mut dns_args = vec![
            "dnsmasq",
            "--keep-in-foreground",
            "--conf-file=/dev/null",
            "--no-resolv",
            "--no-hosts",
            "--bind-interfaces",
            "--listen-address=192.0.2.1",
            "--log-queries",
            "--log-facility=-",
            &pid_file,
        ];
        let dns_record = format!("--address=/{}/198.51.100.2", t.upstream.host);
        if let Some(args) = &scenario.dnsmasq {
            dns_args.extend(args.iter().map(String::as_str));
        } else {
            dns_args.push(&dns_record);
        }
        let dnsmasq = t.gw.spawn(&dns_args, &t.dir.join("dnsmasq.log"))?;
        t.children.push(dnsmasq);

        t.origin.run(
            "ip link set lo up && ip link set eth0 up && ip addr add 198.51.100.2/24 dev eth0 && \
             ip route add default via 198.51.100.1",
        )?;
        // Behind the TLS terminator, the mock listens only on the origin's
        // loopback, so no request reaches it over plaintext.
        let (mock_address, mock_port) = if t.upstream.tls {
            ("127.0.0.1", 80)
        } else {
            ("198.51.100.2", t.upstream.port)
        };
        let mock_port = mock_port.to_string();
        let fixtures = fixtures.to_str().context("fixtures path is not UTF-8")?;
        if let Some(prepare) = &scenario.prepare {
            t.host
                .run(&t.expand(prepare, prefix)?)
                .context("prepare host topology")?;
        }
        let origin_script = t.dir.join("stream-origin.mjs");
        let release = t.dir.join("release");
        let body_size = BODY_SIZE.to_string();
        let args = if scenario.in_flight {
            fs::write(&origin_script, include_str!("stream-origin.mjs"))?;
            vec![
                "node",
                origin_script.to_str().context("origin path")?,
                release.to_str().context("release path")?,
                mock_address,
                &body_size,
                &mock_port,
            ]
        } else {
            vec![
                "llmock",
                "--host",
                mock_address,
                "--port",
                &mock_port,
                "--fixtures",
                fixtures,
                "--validate-on-load",
                "--log-level",
                "warn",
            ]
        };
        let mock = t.origin.spawn(&args, &t.dir.join("origin.log"))?;
        t.children.push(mock);

        if t.upstream.tls {
            t.serve_https()?;
        }
        let ca = t
            .ca()
            .map(|path| format!(" --cacert {}", shell_path(path)))
            .unwrap_or_default();
        let health = format!(
            "curl -sSf -o /dev/null -m 1{ca} {}/health",
            shell_quote(&t.upstream.url)
        );
        // The certificate may be wrong as well as the terminator late, so the
        // last attempt's error, the first line of curl's, says which.
        let mut error = String::new();
        wait("the origin to answer by name", || {
            let output = t.host.sh(&health)?;
            error = String::from_utf8_lossy(&output.stderr)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            Ok(output.status.success())
        })
        .map_err(|e| anyhow!("{e:#}: {error}"))?;
        if t.inbound {
            t.serve_locally(fixtures)?;
        }
        Ok(topology)
    }

    /// Returns sukima's forwarded endpoint, for inbound runs.
    fn forward(&self) -> SocketAddrV4 {
        if self.shared {
            SocketAddrV4::new(HOST_IP, SHARED_FORWARD_PORT)
        } else {
            SocketAddrV4::new(SUKIMA_IP, FORWARD_PORT)
        }
    }

    /// Returns the certificate of the CA that issued the origin's, for an
    /// https origin.
    pub fn ca(&self) -> Option<&Path> {
        self.ca.as_deref()
    }

    /// Serves the origin's mock through a TLS terminator.
    fn serve_https(&mut self) -> anyhow::Result<()> {
        // Waiting for the mock first keeps the terminator's log free of
        // refused connections.
        wait("the mock to answer on the origin's loopback", || {
            Ok(self
                .origin
                .sh("curl -sf -o /dev/null -m 1 http://127.0.0.1/health")?
                .status
                .success())
        })?;
        issue_origin_certificate(&self.dir, &self.upstream.host)?;
        fs::write(
            self.dir.join(TLS_TERMINATOR),
            include_str!("tls-terminator.js"),
        )?;
        let path = |name: &str| {
            let path = self.dir.join(name);
            path.to_str()
                .map(str::to_owned)
                .with_context(|| format!("{} is not UTF-8", path.display()))
        };
        let (script, cert, key) = (path(TLS_TERMINATOR)?, path(ORIGIN_CERT)?, path(ORIGIN_KEY)?);
        let terminator = self.origin.spawn(
            &[
                "node",
                &script,
                "198.51.100.2",
                &self.upstream.port.to_string(),
                &cert,
                &key,
                "127.0.0.1",
                "80",
            ],
            &self.dir.join("tls-terminator.log"),
        )?;
        self.children.push(terminator);

        self.ca = Some(self.dir.join(ORIGIN_CA));
        Ok(())
    }

    /// Runs [`LOCAL_SERVICE`], a model API mock, and waits until it answers.
    fn serve_locally(&mut self, fixtures: &str) -> anyhow::Result<()> {
        let mock = self.host.spawn(
            &[
                "llmock",
                "--host",
                "0.0.0.0",
                "--port",
                &LOCAL_SERVICE.port().to_string(),
                "--fixtures",
                fixtures,
                "--validate-on-load",
                "--log-level",
                "warn",
            ],
            &self.dir.join("local.log"),
        )?;
        self.children.push(mock);
        wait("the host's local service to answer", || {
            Ok(self
                .host
                .sh(&format!(
                    "curl -sf -o /dev/null -m 1 http://{LOCAL_SERVICE}/health"
                ))?
                .status
                .success())
        })
    }

    fn expand(&self, text: &str, prefix: &str) -> anyhow::Result<String> {
        let text = text.replace("{prefix}", prefix);
        if !text.contains("{netns}") {
            return Ok(text);
        }
        let node = self
            .netns
            .as_ref()
            .context("{netns} requires experiment.netns = \"{netns}\"")?;
        Ok(text.replace("{netns}", &node.ns))
    }

    /// Starts sukima in the host, proxying to the scenario's upstream, trusting
    /// the origin's CA if it has one and, for inbound runs, forwarding
    /// [`Topology::forward`] to [`LOCAL_SERVICE`]. Waits for the configured
    /// listeners and returns the probe with their addresses filled in.
    pub fn start_sukima(
        &mut self,
        binary: &Path,
        scenario: &Scenario,
        prefix: &str,
    ) -> anyhow::Result<String> {
        let config = self.dir.join("sukima.toml");
        let mut effective = toml::toml! {
            interface = "eth0"
            gateway = "192.0.2.1"
            dns = ["192.0.2.1"]
        };
        let address = if self.shared { HOST_IP } else { SUKIMA_IP };
        effective.insert("address".into(), format!("{address}/24").into());
        if self.shared {
            let (first, last) = SHARED_PORTS;
            effective.insert(
                "shared-ports".into(),
                vec![i64::from(first), i64::from(last)].into(),
            );
        }
        let port = self.forward().port();
        let forwarding = format!("forwarding port {port} to {LOCAL_SERVICE}");
        if self.inbound {
            let target = LOCAL_SERVICE.to_string();
            let forward = toml::toml! {
                port = port
                to = target
            };
            effective.insert("forward".into(), vec![forward].into());
        }
        effective.insert("listen".into(), SUKIMA_LISTEN.into());
        effective.insert("socket".into(), "/tmp/sukima.sock".into());
        for (key, value) in &scenario.config {
            if matches!(key.as_str(), "listen" | "socket" | "dns") && value.as_bool() == Some(false)
            {
                effective.remove(key);
            } else {
                effective.insert(key.clone(), value.clone());
            }
        }
        effective.insert("upstream".into(), self.upstream.url.clone().into());
        // Unix paths are shared across network namespaces. Give every run
        // its own basename, including when a scenario overrides the path.
        if let Some(socket) = effective.get_mut("socket") {
            let path = PathBuf::from(
                socket
                    .as_str()
                    .context("socket must be a path or false")?
                    .replace("{prefix}", prefix),
            );
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .context("invalid socket filename")?;
            let path = path.with_file_name(format!("{}-{prefix}-{name}", std::process::id()));
            *socket = path.to_str().context("socket path")?.into();
            self.socket = Some(path);
        }
        if let Some(ca) = &self.ca {
            effective
                .entry("experiment")
                .or_insert_with(|| toml::Table::new().into())
                .as_table_mut()
                .context("experiment must be a table")?
                .entry("upstream-ca")
                .or_insert(ca.to_str().context("CA path")?.into());
        }
        self.listen = effective
            .get("listen")
            .and_then(toml::Value::as_str)
            .map(str::parse)
            .transpose()
            .context("invalid listen address")?;
        let mut probe = scenario
            .probe
            .replace("{forward}", &self.forward().to_string());
        let mut endpoints = 0;
        for key in ["listen", "socket"] {
            let placeholder = format!("{{{key}}}");
            if let Some(value) = effective.get(key).and_then(toml::Value::as_str) {
                endpoints += 1;
                probe = probe.replace(&placeholder, value);
            } else if probe.contains(&placeholder) {
                bail!("probe references disabled {key}");
            }
        }
        fs::write(
            &config,
            self.expand(&toml::to_string_pretty(&effective)?, prefix)?,
        )?;
        let probe = self.expand(&probe, prefix)?;
        let log = self.dir.join(SUKIMA_LOG);
        let binary = binary.to_str().context("sukima path is not UTF-8")?;
        let config = config.to_str().context("config path is not UTF-8")?;
        let mut child = self.host.spawn(&[binary, config], &log)?;
        self.host.sukima_pid = Some(child.id());
        let ready = wait("sukima to listen", || {
            if let Some(status) = child.try_wait()? {
                bail!("sukima exited with {status}");
            }
            let text = fs::read_to_string(&log)?;
            Ok((endpoints > 0 || self.inbound)
                && text.matches("listening on").count() >= endpoints
                && (!self.inbound || text.contains(&forwarding)))
        });
        self.sukima = Some(child);
        ready.map(|()| probe)
    }

    /// Preserve the preflight log and discard its process-local DNS cache.
    pub fn stop_preflight(&mut self) -> anyhow::Result<()> {
        let child = self.sukima.as_mut().context("no preflight process")?;
        child.kill()?;
        child.wait()?;
        self.sukima = None;
        self.host.sukima_pid = None;
        // io_uring may still hold the listener after waitpid returns.
        if let Some(addr) = self.listen {
            let script = format!("ss -Hltn 'sport = :{}'", addr.port());
            wait("preflight listener to close", || {
                let output = self.host.sh(&script)?;
                let closed = output.stdout.is_empty();
                check(output, "check preflight listener")?;
                Ok(closed)
            })?;
        }
        fs::rename(self.dir.join(SUKIMA_LOG), self.dir.join("preflight.log"))?;
        Ok(())
    }

    /// Runs a shell script in the gateway, failing on a non-zero exit.
    pub fn run_gw(&self, script: &str) -> anyhow::Result<()> {
        self.gw.run(script)
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        for child in self.sukima.iter_mut().chain(&mut self.children) {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(path) = &self.socket
            && fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
        {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir_all(self.host.etc());
    }
}

impl Node {
    fn create(ns: String) -> anyhow::Result<Self> {
        check(
            Command::new("ip").args(["netns", "add", &ns]).output()?,
            "ip netns add",
        )?;
        Ok(Self {
            ns,
            sukima_pid: None,
        })
    }

    /// Returns the directory of per-namespace files that `ip netns exec`
    /// mounts over /etc.
    fn etc(&self) -> PathBuf {
        Path::new("/etc/netns").join(&self.ns)
    }

    /// Runs a shell script in the namespace. `ip netns exec` also gives it the
    /// namespace's /sys and /etc/netns/<ns>/resolv.conf.
    pub fn sh(&self, script: &str) -> anyhow::Result<Output> {
        self.exec()
            .args(["sh", "-c", script])
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("run in {}: {script}", self.ns))
    }

    /// Runs a shell script like [`Node::sh`], failing on a non-zero exit.
    pub fn run(&self, script: &str) -> anyhow::Result<()> {
        check(self.sh(script)?, &format!("{}: {script}", self.ns))
    }

    /// Starts `args` in the namespace with its output going to `log`.
    fn spawn(&self, args: &[&str], log: &Path) -> anyhow::Result<Child> {
        let log = fs::File::create(log)?;
        self.exec()
            .args(args)
            .env("RUST_LOG", "info,sukima::dns=debug,sukima::network=debug")
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .with_context(|| format!("spawn in {}: {}", self.ns, args.join(" ")))
    }

    /// Returns a command that runs what is added to it in the namespace,
    /// without proxy settings.
    fn exec(&self) -> Command {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", &self.ns]);
        if let Some(pid) = self.sukima_pid {
            command.env("SUKIMA_PID", pid.to_string());
        }
        for variable in PROXY_VARIABLES {
            command.env_remove(variable);
        }
        command
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", &self.ns]).output();
    }
}

/// Connects two nodes with a veth pair. The pair is created under names unique
/// to `id`, so cases running at once never collide, then moved and renamed.
fn link(id: &str, (a, a_name): (&Node, &str), (b, b_name): (&Node, &str)) -> anyhow::Result<()> {
    let (a_tmp, b_tmp) = (format!("{id}a"), format!("{id}b"));
    let output = Command::new("ip")
        .args([
            "link", "add", &a_tmp, "type", "veth", "peer", "name", &b_tmp,
        ])
        .output()?;
    check(output, &format!("ip link add {a_tmp}"))?;
    for (tmp, node, name) in [(&a_tmp, a, a_name), (&b_tmp, b, b_name)] {
        let output = Command::new("ip")
            .args(["link", "set", tmp, "netns", &node.ns, "name", name])
            .output()?;
        check(output, &format!("move {tmp} to {}:{name}", node.ns))?;
    }
    Ok(())
}

/// Writes a CA's certificate and one it issued for the upstream, with that
/// one's key, into `dir`, shaped like those of a public CA and a web server.
fn issue_origin_certificate(dir: &Path, host: &str) -> anyhow::Result<()> {
    let mut ca = CertificateParams::default();
    ca.distinguished_name
        .push(DnType::CommonName, "sukima-lab CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;

    let mut origin = CertificateParams::new([host.to_owned()])?;
    origin.distinguished_name.push(DnType::CommonName, host);
    origin.is_ca = IsCa::ExplicitNoCa;
    origin.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    origin.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    origin.use_authority_key_identifier_extension = true;
    let key = KeyPair::generate()?;
    let cert = origin.signed_by(&key, &ca)?;

    fs::write(dir.join(ORIGIN_CA), ca.pem())?;
    fs::write(dir.join(ORIGIN_CERT), cert.pem())?;
    fs::write(dir.join(ORIGIN_KEY), key.serialize_pem())?;
    Ok(())
}

/// Fails with the command's stderr if `output` reports a failure.
fn check(output: Output, what: &str) -> anyhow::Result<()> {
    if !output.status.success() {
        bail!(
            "{what}: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// Polls `ready` until it holds, failing after [`READY_TIMEOUT`].
fn wait(what: &str, mut ready: impl FnMut() -> anyhow::Result<bool>) -> anyhow::Result<()> {
    let deadline = Instant::now() + READY_TIMEOUT;
    while !ready()? {
        if Instant::now() > deadline {
            bail!("timed out waiting for {what}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// Returns the last `lines` lines of a log, for reporting a failed case.
pub fn tail(path: &Path, lines: usize) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}
