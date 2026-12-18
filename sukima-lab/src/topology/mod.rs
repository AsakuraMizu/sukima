//! Each node has its own network namespace or, for VM hosts, its own kernel.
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
//!
//! A comparison transport through a namespace or VRF gets its own interface,
//! `cmp0` at 192.0.2.11 on the host's link: an ipvlan moved into a namespace
//! of the run, or a macvlan enslaved to [`VRF`], so the direct request keeps
//! the host's routes.

mod config;

use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::{fs::FileTypeExt as _, process::ExitStatusExt as _},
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

use self::config::Isolation;
pub use self::config::RunConfig;
use crate::{
    case::{BODY_SIZE, Scenario, shell_path, shell_quote},
    vm::{Guest, Nic},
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
/// Receive and transmit queues each end of the host's link can have. The host
/// starts with one; the gateway spreads the flows it sends over all of its
/// own, which reach the host's queues once a case turns them on. Guest NICs
/// other than virtio take one queue from the TAP.
const HOST_QUEUES: u8 = 4;
/// The host's own address.
pub const HOST_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
/// sukima's own address in the host's subnet, unless it shares the host's.
const SUKIMA_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
/// The address of the comparison interface.
const COMPARISON_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
/// The VRF master of the comparison interface, and its routing table.
const VRF: &str = "vrf7";
const VRF_TABLE: u32 = 107;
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
const LOG_FILTER: &str = "info,sukima::dns=debug,sukima::network=debug";
/// How long services may take to come up.
const READY_TIMEOUT: Duration = Duration::from_secs(5);
/// Limit process starts if a preflight queue stays busy.
const MAX_XDP_RETRIES: usize = 8;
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
    pub config: RunConfig,
    /// The certificate of the CA that issued the origin's, for an https
    /// origin.
    pub ca: Option<PathBuf>,
    /// Killed before the namespaces are deleted, so none keeps a namespace
    /// alive.
    children: Vec<Child>,
    sukima: Option<Child>,
    pub host: Node,
    // Keep the optional namespace alive for the entire run.
    _netns: Option<Node>,
    pub gw: Node,
    pub origin: Node,
}

/// A network namespace or the guest at the host end of the link.
pub struct Node {
    ns: String,
    guest: Option<Guest>,
    sukima_pid: Option<u32>,
}

impl Topology {
    /// Builds the nodes, links and services, and waits until the host
    /// reaches the origin by name at its URL, and for `inbound`
    /// runs its [`LOCAL_SERVICE`]. `fixtures` holds the replies of both model
    /// API mocks; `dir`, which must exist, receives configs, certificates and
    /// logs.
    pub fn build(
        prefix: &str,
        dir: PathBuf,
        fixtures: &Path,
        scenario: &Scenario,
        vm: bool,
        probe_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let config = RunConfig::new(scenario, prefix, &dir)?;
        let netns = match &config.isolation {
            Some(Isolation::Netns(name)) => Some(Node::create(name.clone())?),
            _ => None,
        };
        let gw = Node::create(format!("{prefix}-gw"))?;
        let nic = scenario.nic.unwrap_or_default();
        let host = if vm {
            let queues = match nic {
                Nic::Virtio => HOST_QUEUES,
                Nic::Igb | Nic::E1000e => 1,
            };
            // QEMU opens a single-queue TAP without IFF_MULTI_QUEUE, which an
            // existing multiqueue TAP rejects.
            let mode = if queues > 1 { " multi_queue" } else { "" };
            gw.run(&format!("ip tuntap add name eth0 mode tap{mode}"))?;
            Node {
                ns: format!("{prefix}-guest"),
                guest: Some(Guest::boot(&dir, &gw.ns, nic, queues, probe_timeout)?),
                sukima_pid: None,
            }
        } else {
            let host = Node::create(format!("{prefix}-host"))?;
            link(
                &format!("{prefix}l0"),
                (&host, "eth0"),
                (&gw, "eth0"),
                HOST_QUEUES,
            )?;
            host
        };
        let mut topology = Self {
            dir,
            config,
            ca: None,
            children: vec![],
            sukima: None,
            host,
            _netns: netns,
            gw,
            origin: Node::create(format!("{prefix}-origin"))?,
        };
        let t = &mut topology;
        link(
            &format!("{prefix}l1"),
            (&t.gw, "eth1"),
            (&t.origin, "eth0"),
            1,
        )?;

        // igb starts with one queue per vCPU, and e1000e has no channels.
        let channels = match (vm, nic) {
            (false, _) => " && ethtool -L eth0 rx 1 tx 1",
            (true, Nic::Virtio) => " && ethtool -L eth0 combined 1",
            (true, Nic::Igb | Nic::E1000e) => "",
        };
        t.host.run(&format!(
            "ip link set lo up && ip link set eth0 up{channels} && ip addr add {HOST_IP}/24 dev \
             eth0 && ip route add default via 192.0.2.1"
        ))?;
        if scenario.shared {
            // Reserve before even the readiness check can allocate a port.
            let (first, last) = SHARED_PORTS;
            t.host.run(&format!(
                "sysctl -qw net.ipv4.ip_local_reserved_ports={first}-{last}"
            ))?;
        }

        if !vm {
            let etc = t.host.etc();
            fs::create_dir_all(&etc)?;
            fs::write(etc.join("resolv.conf"), "nameserver 192.0.2.1\n")?;
        }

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
        let dns_record = format!("--address=/{}/198.51.100.2", t.config.upstream.host);
        if let Some(args) = &t.config.dnsmasq {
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
        let (mock_address, mock_port) = if t.config.upstream.tls {
            ("127.0.0.1", 80)
        } else {
            ("198.51.100.2", t.config.upstream.port)
        };
        let mock_port = mock_port.to_string();
        let fixtures = fixtures.to_str().context("fixtures path is not UTF-8")?;
        match &t.config.isolation {
            Some(Isolation::Netns(ns)) => t.host.run(&format!(
                "ip link add link eth0 name cmp0 type ipvlan mode l2 && ip link set cmp0 netns \
                 {ns} && ip -n {ns} link set lo up && ip -n {ns} link set cmp0 up && ip -n {ns} \
                 addr add {COMPARISON_IP}/24 dev cmp0 && ip -n {ns} route add default via \
                 192.0.2.1"
            )),
            Some(Isolation::Vrf) => t.host.run(&format!(
                "ip link add {VRF} type vrf table {VRF_TABLE} && ip link set {VRF} up && ip link \
                 add link eth0 name cmp0 type macvlan mode bridge && ip link set cmp0 master \
                 {VRF} && ip link set cmp0 up && ip addr add {COMPARISON_IP}/24 dev cmp0 && ip \
                 route add table {VRF_TABLE} default via 192.0.2.1 dev cmp0"
            )),
            None => Ok(()),
        }
        .context("create the comparison interface")?;
        if let Some(prepare) = &t.config.prepare {
            t.host.run(prepare).context("prepare host topology")?;
        }
        let origin_script = t.dir.join("stream-origin.mjs");
        let release = t.dir.join("release");
        let body_size = BODY_SIZE.to_string();
        let args = if scenario.in_flight {
            fs::write(&origin_script, include_str!("../stream-origin.mjs"))?;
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

        if t.config.upstream.tls {
            t.serve_https()?;
        }
        let ca =
            t.ca.as_deref()
                .map(|path| format!(" --cacert {}", shell_path(path)))
                .unwrap_or_default();
        let health = format!(
            "curl -sSf -o /dev/null -m 1{ca} {}/health",
            shell_quote(&t.config.upstream.url)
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
        if scenario.inbound {
            t.serve_locally(fixtures)?;
        }
        Ok(topology)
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
        issue_origin_certificate(&self.dir, &self.config.upstream.host)?;
        fs::write(
            self.dir.join(TLS_TERMINATOR),
            include_str!("../tls-terminator.js"),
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
                &self.config.upstream.port.to_string(),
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

    /// Starts sukima on the host and waits for the configured listeners.
    /// A second start replaces the preflight process to clear its DNS cache.
    pub fn start_sukima(&mut self, binary: &Path) -> anyhow::Result<()> {
        let restarting = self.sukima.is_some();
        if restarting {
            self.stop_preflight()?;
        }
        let config = self.dir.join("sukima.toml");
        fs::write(&config, &self.config.toml)?;
        let endpoints =
            usize::from(self.config.listen.is_some()) + usize::from(self.config.socket.is_some());
        let forwarding = self
            .config
            .forward
            .map(|addr| format!("forwarding port {} to {LOCAL_SERVICE}", addr.port()));
        let log = self.dir.join(SUKIMA_LOG);
        let listening = || {
            let text = fs::read_to_string(&log)?;
            Ok(text.matches("listening on").count() >= endpoints
                && forwarding.as_ref().is_none_or(|line| text.contains(line)))
        };
        if let Some(guest) = &self.host.guest {
            guest.start_sukima(&config, &log, LOG_FILTER)?;
            wait("sukima to listen", || {
                guest.check_sukima()?;
                listening()
            })?;
            self.host.sukima_pid = Some(guest.sukima_pid()?);
            return Ok(());
        }
        let binary = binary.to_str().context("sukima path is not UTF-8")?;
        let config = config.to_str().context("config path is not UTF-8")?;
        let mut child = self.host.spawn(&[binary, config], &log)?;
        let mut retries = 0;
        let ready = wait("sukima to listen", || {
            if let Some(status) = child.try_wait()? {
                // AF_XDP queues can remain busy after waitpid. Retry only
                // EBUSY from opening those sockets, within the same deadline.
                let error = fs::read_to_string(&log)?;
                if restarting
                    && retries < MAX_XDP_RETRIES
                    && error.contains("open AF_XDP sockets on ")
                    && error.contains("(os error 16)")
                {
                    retries += 1;
                    fs::rename(&log, self.dir.join(format!("xdp-busy-{retries}.log")))?;
                    child = self.host.spawn(&[binary, config], &log)?;
                    return Ok(false);
                }
                bail!("sukima exited with {status}");
            }
            listening()
        });
        self.host.sukima_pid = Some(child.id());
        self.sukima = Some(child);
        ready
    }

    /// Fails if sukima has exited since it started.
    pub fn check_sukima(&mut self) -> anyhow::Result<()> {
        if let Some(guest) = &self.host.guest {
            guest.check_sukima()?;
        }
        if let Some(child) = &mut self.sukima
            && let Some(status) = child.try_wait()?
        {
            bail!("sukima exited with {status}");
        }
        Ok(())
    }

    /// Returns sukima's exit status once it has exited, 128 plus the signal
    /// if a signal ended it, as a shell reports it.
    pub fn sukima_exit(&mut self) -> anyhow::Result<Option<i32>> {
        if let Some(guest) = &self.host.guest {
            return guest.sukima_exit();
        }
        let Some(child) = &mut self.sukima else {
            return Ok(None);
        };
        Ok(child.try_wait()?.map(|status| {
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or_default())
        }))
    }

    /// Preserve the preflight log and discard its process-local DNS cache.
    /// Fails if the preflight process exited on its own.
    fn stop_preflight(&mut self) -> anyhow::Result<()> {
        self.check_sukima().context("preflight")?;
        let child = self.sukima.as_mut().context("no preflight process")?;
        child.kill()?;
        child.wait()?;
        self.sukima = None;
        self.host.sukima_pid = None;
        // io_uring may still hold the listener after waitpid returns.
        if let Some(addr) = self.config.listen {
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
}

impl Drop for Topology {
    fn drop(&mut self) {
        for child in self.sukima.iter_mut().chain(&mut self.children) {
            let _ = child.kill();
            let _ = child.wait();
        }
        if self.host.guest.is_some() {
            return;
        }
        let _ = fs::remove_dir_all(self.host.etc());
        if let Some(path) = &self.config.socket
            && fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
        {
            let _ = fs::remove_file(path);
        }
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
            guest: None,
            sukima_pid: None,
        })
    }

    /// Returns the directory of per-namespace files that `ip netns exec`
    /// mounts over /etc.
    fn etc(&self) -> PathBuf {
        Path::new("/etc/netns").join(&self.ns)
    }

    /// Runs a shell script on this node. For namespaces, `ip netns exec`
    /// supplies the namespace's `/sys` and `/etc/netns/<ns>/resolv.conf`.
    pub fn sh(&self, script: &str) -> anyhow::Result<Output> {
        if let Some(guest) = &self.guest {
            return match self.sukima_pid {
                Some(pid) => guest.sh(&format!("export SUKIMA_PID={pid}\n{script}")),
                None => guest.sh(script),
            };
        }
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
        if self.guest.is_some() {
            bail!("cannot spawn a namespace process on a guest");
        }
        let log = fs::File::create(log)?;
        self.exec()
            .args(args)
            .env("RUST_LOG", LOG_FILTER)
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
        if self.guest.is_none() {
            let _ = Command::new("ip").args(["netns", "del", &self.ns]).output();
        }
    }
}

/// Connects two nodes with a veth pair, each end with `queues` receive and
/// transmit queues. The pair is created under names unique to `id`, so cases
/// running at once never collide, then moved and renamed.
fn link(
    id: &str,
    (a, a_name): (&Node, &str),
    (b, b_name): (&Node, &str),
    queues: u8,
) -> anyhow::Result<()> {
    let (a_tmp, b_tmp) = (format!("{id}a"), format!("{id}b"));
    let queues = queues.to_string();
    let output = Command::new("ip")
        .args([
            "link",
            "add",
            &a_tmp,
            "numrxqueues",
            &queues,
            "numtxqueues",
            &queues,
            "type",
            "veth",
            "peer",
            "name",
            &b_tmp,
            "numrxqueues",
            &queues,
            "numtxqueues",
            &queues,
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
