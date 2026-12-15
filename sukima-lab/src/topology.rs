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
pub const SUKIMA_LISTEN: &str = "127.0.0.1:7890";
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

/// What the origin serves the model API mock over.
#[derive(Clone, Copy)]
pub enum Origin {
    /// Plain http on port 80.
    Http,
    /// https on port 443, with a certificate from a CA made for the run.
    Https,
}

pub struct Topology {
    dir: PathBuf,
    /// sukima's unix socket endpoint, kept in `/tmp` so deep repository paths
    /// do not exceed `SUN_LEN`.
    socket: PathBuf,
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
    pub host: Node,
    gw: Node,
    pub origin: Node,
}

/// A network namespace. Nodes with their own kernel (microVMs) will offer the
/// same `sh` and `spawn`.
pub struct Node {
    ns: String,
}

impl Topology {
    /// Builds the namespaces, links and services, and waits until the host
    /// reaches the origin by name over what `origin` says, and for `inbound`
    /// runs its [`LOCAL_SERVICE`]. `fixtures` holds the replies of both model
    /// API mocks; `dir`, which must exist, receives configs, certificates and
    /// logs.
    pub fn build(
        prefix: &str,
        dir: PathBuf,
        fixtures: &Path,
        origin: Origin,
        shared: bool,
        inbound: bool,
    ) -> anyhow::Result<Self> {
        let mut topology = Self {
            dir,
            socket: PathBuf::from(format!("/tmp/sukima-{}-{prefix}.sock", std::process::id())),
            ca: None,
            shared,
            inbound,
            children: vec![],
            host: Node::create(format!("{prefix}-host"))?,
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
        if shared {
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
        let dnsmasq = t.gw.spawn(
            &[
                "dnsmasq",
                "--keep-in-foreground",
                "--conf-file=/dev/null",
                "--no-resolv",
                "--no-hosts",
                "--bind-interfaces",
                "--listen-address=192.0.2.1",
                "--address=/example.com/198.51.100.2",
                &pid_file,
            ],
            &t.dir.join("dnsmasq.log"),
        )?;
        t.children.push(dnsmasq);

        t.origin.run(
            "ip link set lo up && ip link set eth0 up && ip addr add 198.51.100.2/24 dev eth0 && \
             ip route add default via 198.51.100.1",
        )?;
        // Behind the TLS terminator, the mock listens only on the origin's
        // loopback, so no request reaches it over plaintext.
        let mock_address = match origin {
            Origin::Http => "198.51.100.2",
            Origin::Https => "127.0.0.1",
        };
        let fixtures = fixtures.to_str().context("fixtures path is not UTF-8")?;
        let mock = t.origin.spawn(
            &[
                "llmock",
                "--host",
                mock_address,
                "--port",
                "80",
                "--fixtures",
                fixtures,
                "--validate-on-load",
                "--log-level",
                "warn",
            ],
            &t.dir.join("origin.log"),
        )?;
        t.children.push(mock);

        match origin {
            Origin::Http => wait("the origin to answer by name over http", || {
                Ok(t.host
                    .sh("curl -sf -o /dev/null -m 1 http://example.com/health")?
                    .status
                    .success())
            })?,
            Origin::Https => t.serve_https()?,
        }
        if inbound {
            t.serve_locally(fixtures)?;
        }
        Ok(topology)
    }

    /// Returns the path of sukima's unix socket endpoint.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Returns sukima's forwarded endpoint, for inbound runs.
    pub fn forward(&self) -> SocketAddrV4 {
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

    /// Serves the origin's mock over https on port 443 through a TLS
    /// terminator, and waits until the host reaches it by name.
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
        issue_origin_certificate(&self.dir)?;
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
        let ca = path(ORIGIN_CA)?;
        let terminator = self.origin.spawn(
            &[
                "node",
                &script,
                "198.51.100.2",
                "443",
                &cert,
                &key,
                "127.0.0.1",
                "80",
            ],
            &self.dir.join("tls-terminator.log"),
        )?;
        self.children.push(terminator);

        // The certificate may be wrong as well as the terminator late, so the
        // last attempt's error, the first line of curl's, says which.
        let mut error = String::new();
        wait("the origin to answer by name over https", || {
            let output = self.host.sh(&format!(
                "curl -sSf -o /dev/null -m 1 --cacert {ca} https://example.com/health"
            ))?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            error = stderr.lines().next().unwrap_or_default().to_owned();
            Ok(output.status.success())
        })
        .map_err(|e| anyhow!("{e:#}: {error}"))?;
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

    /// Starts sukima in the host, proxying to `upstream`, trusting the origin's
    /// CA if it has one and, for inbound runs, forwarding
    /// [`Topology::forward`] to [`LOCAL_SERVICE`], and waits until all its
    /// endpoints accept requests.
    pub fn start_sukima(&mut self, binary: &Path, upstream: &str) -> anyhow::Result<()> {
        let config = self.dir.join("sukima.toml");
        let addressing = if self.shared {
            let (first, last) = SHARED_PORTS;
            format!("address = \"{HOST_IP}/24\"\nshared-ports = [{first}, {last}]")
        } else {
            format!("address = \"{SUKIMA_IP}/24\"")
        };
        let mut text = format!(
            r#"interface = "eth0"
{addressing}
gateway = "192.0.2.1"
dns = ["192.0.2.1"]
listen = "{SUKIMA_LISTEN}"
socket = "{}"
upstream = "{upstream}"
"#,
            self.socket.display()
        );
        let forwarding = format!(
            "forwarding port {} to {LOCAL_SERVICE}",
            self.forward().port()
        );
        if self.inbound {
            let port = self.forward().port();
            text += &format!("\n[[forward]]\nport = {port}\nto = \"{LOCAL_SERVICE}\"\n");
        }
        if let Some(ca) = &self.ca {
            text += &format!("\n[experiment]\nupstream-ca = \"{}\"\n", ca.display());
        }
        fs::write(&config, text)?;
        let log = self.dir.join(SUKIMA_LOG);
        let binary = binary.to_str().context("sukima path is not UTF-8")?;
        let config = config.to_str().context("config path is not UTF-8")?;
        let mut child = self.host.spawn(&[binary, config], &log)?;
        let ready = wait("sukima to listen", || {
            if let Some(status) = child.try_wait()? {
                bail!("sukima exited with {status}");
            }
            let text = fs::read_to_string(&log)?;
            Ok(text.matches("listening on").count() == 2
                && (!self.inbound || text.contains(&forwarding)))
        });
        self.children.push(child);
        ready
    }

    /// Runs a shell script in the gateway, failing on a non-zero exit.
    pub fn run_gw(&self, script: &str) -> anyhow::Result<()> {
        self.gw.run(script)
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_file(&self.socket);
        let _ = fs::remove_dir_all(self.host.etc());
    }
}

impl Node {
    fn create(ns: String) -> anyhow::Result<Self> {
        check(
            Command::new("ip").args(["netns", "add", &ns]).output()?,
            "ip netns add",
        )?;
        Ok(Self { ns })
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
            .env("RUST_LOG", "info")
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

/// Writes a CA's certificate and one it issued for example.com, with that
/// one's key, into `dir`, shaped like those of a public CA and a web server.
fn issue_origin_certificate(dir: &Path) -> anyhow::Result<()> {
    let mut ca = CertificateParams::default();
    ca.distinguished_name
        .push(DnType::CommonName, "sukima-lab CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;

    let mut origin = CertificateParams::new(["example.com".to_owned()])?;
    origin
        .distinguished_name
        .push(DnType::CommonName, "example.com");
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
