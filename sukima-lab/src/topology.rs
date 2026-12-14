//! A case's network, each node in its own network namespace:
//!
//! ```text
//! host (sukima, curl) --eth0-- gw (router, DNS) --eth1-- origin (model API mock, example.com)
//!  192.0.2.2, .10              192.0.2.1 / 198.51.100.1    198.51.100.2 :80 http, :443 https
//! ```
//!
//! The origin serves the mock over https with a certificate from a CA made for
//! the run, which sukima and curl trust.

use std::{
    fs,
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
pub const ORIGIN_CA: &str = "ca.pem";
/// The origin's certificate, in the case directory.
const ORIGIN_CERT: &str = "origin.pem";
/// The origin's private key, in the case directory.
const ORIGIN_KEY: &str = "origin.key";
/// The origin's TLS terminator, which serves the mock over https, in the case
/// directory.
const TLS_TERMINATOR: &str = "tls-terminator.js";
/// sukima's own address in the host's subnet.
const SUKIMA_ADDRESS: &str = "192.0.2.10/24";
/// sukima's TCP endpoint in the host.
pub const SUKIMA_LISTEN: &str = "127.0.0.1:7890";
/// sukima's unix socket endpoint, in the case directory.
pub const SUKIMA_SOCKET: &str = "sukima.sock";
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
    /// Killed before the namespaces are deleted, so none keeps a namespace
    /// alive.
    children: Vec<Child>,
    pub host: Node,
    gw: Node,
    origin: Node,
}

/// A network namespace. Nodes with their own kernel (microVMs) will offer the
/// same `sh` and `spawn`.
pub struct Node {
    ns: String,
}

impl Topology {
    /// Builds the namespaces, links and services, and waits until the host
    /// reaches the origin by name over http and https. `fixtures` holds the
    /// replies of the origin's model API mock; `dir`, which must exist,
    /// receives configs, certificates and logs.
    pub fn build(prefix: &str, dir: PathBuf, fixtures: &Path) -> anyhow::Result<Self> {
        let mut topology = Self {
            dir,
            children: vec![],
            host: Node::create(format!("{prefix}-host"))?,
            gw: Node::create(format!("{prefix}-gw"))?,
            origin: Node::create(format!("{prefix}-origin"))?,
        };
        let t = &mut topology;
        link(&format!("{prefix}l0"), (&t.host, "eth0"), (&t.gw, "eth0"))?;
        link(&format!("{prefix}l1"), (&t.gw, "eth1"), (&t.origin, "eth0"))?;

        t.host.run(
            "ip link set lo up && ip link set eth0 up && ip addr add 192.0.2.2/24 dev eth0 && ip \
             route add default via 192.0.2.1",
        )?;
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
        let fixtures = fixtures.to_str().context("fixtures path is not UTF-8")?;
        let mock = t.origin.spawn(
            &[
                "llmock",
                "--host",
                "198.51.100.2",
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

        issue_origin_certificate(&t.dir)?;
        fs::write(
            t.dir.join(TLS_TERMINATOR),
            include_str!("../tls-terminator.js"),
        )?;
        let path = |name: &str| {
            let path = t.dir.join(name);
            path.to_str()
                .map(str::to_owned)
                .with_context(|| format!("{} is not UTF-8", path.display()))
        };
        let (script, cert, key) = (path(TLS_TERMINATOR)?, path(ORIGIN_CERT)?, path(ORIGIN_KEY)?);
        let ca = path(ORIGIN_CA)?;
        let terminator = t.origin.spawn(
            &[
                "node",
                &script,
                "198.51.100.2",
                "443",
                &cert,
                &key,
                "198.51.100.2",
                "80",
            ],
            &t.dir.join("tls-terminator.log"),
        )?;
        t.children.push(terminator);

        wait("the origin to answer by name over http", || {
            Ok(t.host
                .sh("curl -sf -o /dev/null -m 1 http://example.com/health")?
                .status
                .success())
        })?;
        // The certificate may be wrong as well as the terminator late, so the
        // last attempt's error, the first line of curl's, says which.
        let mut error = String::new();
        wait("the origin to answer by name over https", || {
            let output = t.host.sh(&format!(
                "curl -sSf -o /dev/null -m 1 --cacert {ca} https://example.com/health"
            ))?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            error = stderr.lines().next().unwrap_or_default().to_owned();
            Ok(output.status.success())
        })
        .map_err(|e| anyhow!("{e:#}: {error}"))?;
        Ok(topology)
    }

    /// Starts sukima in the host, proxying to `upstream`, and waits until both
    /// its endpoints accept requests.
    pub fn start_sukima(&mut self, binary: &Path, upstream: &str) -> anyhow::Result<()> {
        let config = self.dir.join("sukima.toml");
        let socket = self.dir.join(SUKIMA_SOCKET);
        fs::write(
            &config,
            format!(
                r#"interface = "eth0"
address = "{SUKIMA_ADDRESS}"
gateway = "192.0.2.1"
dns = ["192.0.2.1"]
listen = "{SUKIMA_LISTEN}"
socket = "{}"
upstream = "{upstream}"

[experiment]
upstream-ca = "{}"
"#,
                socket.display(),
                self.dir.join(ORIGIN_CA).display(),
            ),
        )?;
        let log = self.dir.join(SUKIMA_LOG);
        let binary = binary.to_str().context("sukima path is not UTF-8")?;
        let config = config.to_str().context("config path is not UTF-8")?;
        let mut child = self.host.spawn(&[binary, config], &log)?;
        let ready = wait("sukima to listen", || {
            if let Some(status) = child.try_wait()? {
                bail!("sukima exited with {status}");
            }
            Ok(fs::read_to_string(&log)?.matches("listening on").count() == 2)
        });
        self.children.push(child);
        ready
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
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
