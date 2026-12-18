//! Resolve a scenario before creating namespaces or starting any processes.

use std::{
    net::{SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, bail};

use super::{
    FORWARD_PORT, HOST_IP, LOCAL_SERVICE, ORIGIN_CA, SHARED_FORWARD_PORT, SHARED_PORTS, SUKIMA_IP,
    SUKIMA_LISTEN, VRF,
};
use crate::case::{Scenario, Upstream};

pub struct RunConfig {
    pub upstream: Upstream,
    pub probe: String,
    pub(super) prepare: Option<String>,
    pub(super) dnsmasq: Option<Vec<String>>,
    /// Namespace or VRF the lab creates for a comparison transport.
    pub isolation: Option<Isolation>,
    pub(super) listen: Option<SocketAddr>,
    /// sukima's unix socket endpoint, kept in `/tmp` so deep
    /// repository paths do not exceed `SUN_LEN`.
    pub(super) socket: Option<PathBuf>,
    /// Inbound endpoint that sukima forwards to [`LOCAL_SERVICE`].
    pub(super) forward: Option<SocketAddrV4>,
    pub(super) toml: String,
}

/// What a comparison transport sends through, which the lab creates.
pub enum Isolation {
    /// A network namespace with this name.
    Netns(String),
    /// The VRF [`VRF`].
    Vrf,
}

impl RunConfig {
    /// Resolves the scenario's endpoints and probe for one run. For HTTPS
    /// origins, the generated config trusts the lab's CA unless overridden.
    pub fn new(scenario: &Scenario, prefix: &str, dir: &Path) -> anyhow::Result<Self> {
        let forward = scenario.inbound.then(|| {
            if scenario.shared {
                SocketAddrV4::new(HOST_IP, SHARED_FORWARD_PORT)
            } else {
                SocketAddrV4::new(SUKIMA_IP, FORWARD_PORT)
            }
        });
        let mut config = merge(scenario, prefix, forward);
        let isolation = isolate(&mut config, prefix)?;
        let listen_text = config
            .get("listen")
            .map(|v| v.as_str().context("listen must be an address or false"))
            .transpose()?;
        let listen = listen_text
            .map(str::parse)
            .transpose()
            .context("invalid listen address")?;
        let socket = config
            .get("socket")
            .and_then(toml::Value::as_str)
            .map(str::to_owned);
        if listen.is_none() && socket.is_none() && forward.is_none() {
            bail!("no enabled endpoint");
        }

        let listen_text = listen.map(|addr: SocketAddr| addr.to_string());
        let forward_text = forward.map(|addr| addr.to_string());
        let expand = |text: &str| -> anyhow::Result<String> {
            let mut text = text.replace("{prefix}", prefix);
            for (key, value) in [
                ("{listen}", listen_text.as_deref()),
                ("{socket}", socket.as_deref()),
                ("{forward}", forward_text.as_deref()),
            ] {
                if text.contains(key) {
                    let value =
                        value.with_context(|| format!("{key} requires an enabled endpoint"))?;
                    text = text.replace(key, value);
                }
            }
            Ok(text)
        };
        let upstream = scenario.upstream(expand)?;
        let probe = match (scenario.agent, scenario.probe.as_deref()) {
            (Some(_), None | Some("http://{listen}")) => expand("http://{listen}")?,
            (Some(_), _) => bail!("agent requires the reverse proxy base URL http://{{listen}}"),
            (None, Some(args)) => expand(args)?,
            (None, None) => bail!("missing curl probe"),
        };
        let prepare = scenario.prepare.as_deref().map(expand).transpose()?;
        let dnsmasq = scenario
            .dnsmasq
            .as_ref()
            .map(|args| {
                args.iter()
                    .map(|arg| expand(arg))
                    .collect::<anyhow::Result<_>>()
            })
            .transpose()?;
        config.insert("upstream".into(), upstream.url.clone().into());
        if upstream.tls {
            let ca = dir.join(ORIGIN_CA);
            config
                .entry("experiment")
                .or_insert_with(|| toml::Table::new().into())
                .as_table_mut()
                .context("experiment must be a table")?
                .entry("upstream-ca")
                .or_insert(ca.to_str().context("CA path")?.into());
        }
        let toml = expand(&toml::to_string_pretty(&config)?)?;
        Ok(Self {
            upstream,
            probe,
            prepare,
            dnsmasq,
            isolation,
            listen,
            socket: socket.map(PathBuf::from),
            forward,
            toml,
        })
    }
}

/// Names the namespace or VRF that `experiment.transport` sends through, as
/// sukima expects it, and returns what the lab must create for it.
fn isolate(config: &mut toml::Table, prefix: &str) -> anyhow::Result<Option<Isolation>> {
    let Some(transport) = config
        .get_mut("experiment")
        .and_then(|experiment| experiment.get_mut("transport"))
    else {
        return Ok(None);
    };
    let (isolation, target) = match transport.as_str() {
        Some("sukima" | "kernel") => return Ok(None),
        Some("netns") => {
            let name = format!("{prefix}-net");
            (Isolation::Netns(name.clone()), toml::toml! { netns = name })
        }
        Some("vrf") => (Isolation::Vrf, toml::toml! { vrf = VRF }),
        _ => bail!(
            "experiment.transport: expected \"sukima\", \"kernel\", \"netns\" or \"vrf\"; the lab \
             creates and names the namespace or VRF"
        ),
    };
    *transport = target.into();
    Ok(Some(isolation))
}

fn merge(scenario: &Scenario, prefix: &str, forward: Option<SocketAddrV4>) -> toml::Table {
    let mut config = toml::toml! {
        interface = "eth0"
        gateway = "192.0.2.1"
        dns = ["192.0.2.1"]
    };
    let address = if scenario.shared { HOST_IP } else { SUKIMA_IP };
    config.insert("address".into(), format!("{address}/24").into());
    if scenario.shared {
        let (first, last) = SHARED_PORTS;
        config.insert(
            "shared-ports".into(),
            vec![i64::from(first), i64::from(last)].into(),
        );
    }
    if let Some(addr) = forward {
        let port = addr.port();
        let target = LOCAL_SERVICE.to_string();
        let rule = toml::toml! {
            port = port
            to = target
        };
        config.insert("forward".into(), vec![rule].into());
    }
    config.insert("listen".into(), SUKIMA_LISTEN.into());
    // Unix socket paths are shared across network namespaces.
    let socket = format!("/tmp/{}-{prefix}-sukima.sock", std::process::id());
    config.insert("socket".into(), socket.into());
    for (key, value) in &scenario.config {
        if matches!(key.as_str(), "listen" | "socket" | "dns") && value.as_bool() == Some(false) {
            config.remove(key);
        } else {
            config.insert(key.clone(), value.clone());
        }
    }
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_overrides_and_expands_the_same_endpoints() {
        let scenario: Scenario = toml::from_str(
            r#"
            name = "tls"
            upstream = "https://{prefix}.test"
            probe = "http://{listen}/v1/messages"
            prepare = "ip -n {prefix}-net link set lo up"
            dnsmasq = ["--host-record={prefix}.test,198.51.100.2"]
            [config]
            listen = "127.0.0.1:7900"
            socket = false
            dns = false
            [config.experiment]
            transport = "netns"
            "#,
        )
        .unwrap();
        let run = RunConfig::new(&scenario, "c7", Path::new("/run/c7")).unwrap();
        let config: toml::Table = toml::from_str(&run.toml).unwrap();
        assert_eq!(config["interface"].as_str(), Some("eth0"));
        assert!(!config.contains_key("socket"));
        assert!(!config.contains_key("dns"));
        assert_eq!(config["listen"].as_str(), Some("127.0.0.1:7900"));
        assert_eq!(run.probe, "http://127.0.0.1:7900/v1/messages");
        assert_eq!(config["upstream"].as_str(), Some("https://c7.test"));
        assert_eq!(run.dnsmasq.unwrap(), ["--host-record=c7.test,198.51.100.2"]);
        assert_eq!(run.prepare.unwrap(), "ip -n c7-net link set lo up");
        assert!(matches!(run.isolation, Some(Isolation::Netns(ns)) if ns == "c7-net"));
        let experiment = &config["experiment"];
        assert_eq!(experiment["transport"]["netns"].as_str(), Some("c7-net"));
        assert_eq!(experiment["upstream-ca"].as_str(), Some("/run/c7/ca.pem"));
    }
}
