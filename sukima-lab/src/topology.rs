//! A case's network, each node in its own network namespace:
//!
//! ```text
//! host (sukima, curl) --eth0-- gw (router, DNS) --eth1-- origin (model API mock, example.com)
//!  192.0.2.2, .10              192.0.2.1 / 198.51.100.1    198.51.100.2
//! ```

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail};

/// sukima's own address in the host's subnet.
const SUKIMA_ADDRESS: &str = "192.0.2.10/24";
const SUKIMA_LISTEN: &str = "127.0.0.1:7890";
/// sukima's log in the case directory.
pub const SUKIMA_LOG: &str = "sukima.log";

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
    /// reaches the origin by name. `fixtures` holds the replies of the origin's
    /// model API mock; `dir`, which must exist, receives configs and logs.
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

        wait("the origin to answer by name", || {
            Ok(t.host
                .sh("curl -sf --noproxy '*' -o /dev/null -m 1 http://example.com/health")?
                .status
                .success())
        })?;
        Ok(topology)
    }

    /// Starts sukima in the host and waits until it accepts requests.
    pub fn start_sukima(&mut self, binary: &Path) -> anyhow::Result<()> {
        let config = self.dir.join("sukima.toml");
        fs::write(
            &config,
            format!(
                "interface = \"eth0\"\naddress = \"{SUKIMA_ADDRESS}\"\ngateway = \"192.0.2.1\"\n\
                 dns = [\"192.0.2.1\"]\nlisten = \"{SUKIMA_LISTEN}\"\nupstream = \"http://example.com\"\n"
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
            Ok(fs::read_to_string(&log)?.contains("listening on"))
        });
        self.children.push(child);
        ready
    }

    /// URL of the origin through sukima.
    pub fn sukima_url(path: &str) -> String {
        format!("http://{SUKIMA_LISTEN}{path}")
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

    /// Per-namespace files that `ip netns exec` mounts over /etc.
    fn etc(&self) -> PathBuf {
        Path::new("/etc/netns").join(&self.ns)
    }

    /// Runs a shell script in the namespace. `ip netns exec` also gives it the
    /// namespace's /sys and /etc/netns/<ns>/resolv.conf.
    pub fn sh(&self, script: &str) -> anyhow::Result<Output> {
        Command::new("ip")
            .args(["netns", "exec", &self.ns, "sh", "-c", script])
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("run in {}: {script}", self.ns))
    }

    /// Like [`Node::sh`], failing on a non-zero exit.
    pub fn run(&self, script: &str) -> anyhow::Result<()> {
        check(self.sh(script)?, &format!("{}: {script}", self.ns))
    }

    fn spawn(&self, args: &[&str], log: &Path) -> anyhow::Result<Child> {
        let log = fs::File::create(log)?;
        Command::new("ip")
            .args(["netns", "exec", &self.ns])
            .args(args)
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .with_context(|| format!("spawn in {}: {}", self.ns, args.join(" ")))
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

fn wait(what: &str, mut ready: impl FnMut() -> anyhow::Result<bool>) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready()? {
        if Instant::now() > deadline {
            bail!("timed out waiting for {what}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// The last lines of a log, for reporting a failed case.
pub fn tail(path: &Path, lines: usize) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}
