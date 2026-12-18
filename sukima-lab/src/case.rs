//! Cases and scenarios. A case breaks something in the host's network after
//! sukima is up, and says where sukima is expected to lose the origin; a
//! scenario is how the client reaches sukima, or for an inbound scenario, how
//! an outside client reaches the host's local service through sukima. The lab
//! runs every case in each scenario it is given.

use std::{
    collections::HashSet,
    fs, io,
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    process::Output,
    thread,
    time::Duration,
};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};

use crate::{
    agent::Agent,
    topology::{HOST_IP, LOCAL_SERVICE, Node, RunConfig, SUKIMA_LOG, Topology},
    vm::Nic,
};

/// The origin when a scenario names none.
const DEFAULT_UPSTREAM: &str = "http://example.com";
/// Claude Messages endpoint of the origin's model API mock.
const MESSAGES: &str = "/v1/messages";
/// Size of the prompt sent and of the reply streamed back, about that of a long
/// conversation, so both directions carry full-sized segments.
pub const BODY_SIZE: usize = 256 << 10;

/// The scenarios and cases of a plan file.
pub struct Plan {
    /// The file's stem, such as `matrix`.
    pub name: String,
    pub requires_vm: bool,
    pub scenarios: Vec<Scenario>,
    pub cases: Vec<Case>,
}

impl Plan {
    /// Reads and checks the plan file at `path`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .with_context(|| format!("plan name of {}", path.display()))?;
        Self::parse(name, &text).with_context(|| format!("load {}", path.display()))
    }

    /// Parses and checks the plan `name` from its file's `text`.
    fn parse(name: &str, text: &str) -> anyhow::Result<Self> {
        let File {
            requires_vm,
            scenarios,
            cases,
        } = toml::from_str(text).context("parse")?;
        let plan = Self {
            name: name.to_owned(),
            requires_vm,
            scenarios,
            cases,
        };
        plan.check().context("check")?;
        Ok(plan)
    }

    fn check(&self) -> anyhow::Result<()> {
        let mut names = HashSet::new();
        for scenario in &self.scenarios {
            if !names.insert(scenario.name.as_str()) {
                bail!("scenario {} is defined twice", scenario.name);
            }
            scenario
                .check()
                .with_context(|| format!("scenario {}", scenario.name))?;
            if !self.requires_vm && scenario.nic.is_some() {
                bail!(
                    "scenario {}: nic requires requires_vm = true",
                    scenario.name
                );
            }
        }
        if self.scenarios.is_empty() {
            bail!("plan has no scenarios");
        }
        let has_agent = self.scenarios.iter().any(|s| s.agent.is_some());
        let has_refused = self.scenarios.iter().any(|s| s.refused.is_some());
        for case in &self.cases {
            if has_agent && case.repair.is_none() {
                bail!("case {}: agent recovery requires repair", case.name);
            }
            if case.repair.is_some()
                && (case.apply.is_none()
                    || case.gw.is_some()
                    || case.origin.is_some()
                    || case.warmup)
            {
                bail!("case {}: repair requires apply alone", case.name);
            }
            // sukima never runs, so nothing can be applied to it or expected of
            // it.
            if has_refused && (!case.is_baseline() || case.warmup || case.known.is_some()) {
                bail!(
                    "case {}: a refused scenario allows baseline cases only",
                    case.name
                );
            }
            let known = case.known.as_ref().and_then(|k| k.scenarios.as_deref());
            let direct_reachable = match &case.direct_reachable {
                DirectReachable::Everywhere(_) => None,
                DirectReachable::In(scope) => Some(scope.scenarios.as_slice()),
            };
            if let Some(name) = [known, direct_reachable]
                .into_iter()
                .flatten()
                .flatten()
                .find(|name| !names.contains(name.as_str()))
            {
                bail!("case {}: no scenario {name}", case.name);
            }
        }
        Ok(())
    }

    /// Selects the defaults, or the scenarios that any of `names` selects.
    pub fn select(&self, names: &[String]) -> Vec<&Scenario> {
        self.scenarios
            .iter()
            .filter(|s| {
                if names.is_empty() {
                    s.is_default
                } else {
                    names.iter().any(|name| s.selected_by(name))
                }
            })
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    requires_vm: bool,
    scenarios: Vec<Scenario>,
    cases: Vec<Case>,
}

/// How the client reaches sukima.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    /// Share the host's IPv4 address and reserve a port range for sukima.
    #[serde(default)]
    pub shared: bool,
    /// Whether this is a default scenario of the plan.
    #[serde(default, rename = "default")]
    is_default: bool,
    /// The origin as sukima's `upstream`, [`DEFAULT_UPSTREAM`] if none, whose
    /// scheme says what the origin serves the mock over. The direct request
    /// goes to the same endpoint.
    upstream: Option<String>,
    /// Whether the origin reaches the host's local service both through
    /// sukima's forwarded port and directly on the host's address.
    #[serde(default)]
    pub inbound: bool,
    /// curl arguments. Agents default to `http://{listen}`. `{listen}` and
    /// `{socket}` stand for sukima's TCP and unix socket endpoints,
    /// `{forward}` for its forwarded endpoint.
    pub probe: Option<String>,
    /// Requests sent at once on each path. All must complete.
    #[serde(default = "one")]
    concurrency: NonZeroUsize,
    #[serde(default)]
    pub config: toml::Table,
    pub prepare: Option<String>,
    /// DNS records and options in place of the default origin address record.
    pub dnsmasq: Option<Vec<String>>,
    timeout_secs: Option<NonZeroU64>,
    #[serde(default)]
    pub comparison: bool,
    #[serde(default)]
    pub in_flight: bool,
    /// Client that runs the recovery conversation instead of a curl probe.
    pub agent: Option<Agent>,
    /// The VM host's NIC model, virtio by default.
    pub nic: Option<Nic>,
    /// Expect sukima to exit during startup with this text in its log, and
    /// the direct request to still complete.
    pub refused: Option<String>,
}

/// One endpoint for the origin server, its certificate and both request paths.
pub struct Upstream {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

fn one() -> NonZeroUsize {
    NonZeroUsize::MIN
}

impl Scenario {
    fn check(&self) -> anyhow::Result<()> {
        if matches!(self.name.as_str(), "all" | "comparison" | "agent") {
            bail!("name reserved for a scenario group");
        }
        if self.in_flight && self.inbound {
            bail!("in_flight requires an outbound model request");
        }
        if self.inbound && self.upstream.is_some() {
            bail!("inbound and upstream both set what the direct request goes to");
        }
        if self.config.contains_key("upstream") {
            bail!("use the scenario upstream field instead of config.upstream");
        }
        for key in ["address", "shared-ports", "forward"] {
            if self.config.contains_key(key) {
                bail!("config.{key} is managed by the lab topology");
            }
        }
        if let Some(socket) = self.config.get("socket")
            && socket.as_bool() != Some(false)
        {
            bail!("omit config.socket for a per-run path or set it to false");
        }
        if self.comparison && self.in_flight {
            bail!("comparison cannot be combined with in_flight");
        }
        if self.refused.is_some()
            && (self.inbound || self.in_flight || self.comparison || self.agent.is_some())
        {
            bail!("refused requires an outbound curl scenario without comparison or in_flight");
        }
        if self.refused.as_deref() == Some("") {
            bail!("refused needs the text sukima's startup error contains");
        }
        // Catch invalid placeholders before creating any nodes.
        let config = RunConfig::new(self, "c0", Path::new("."))?;
        if self.agent.is_some()
            && (self.inbound
                || self.in_flight
                || self.comparison
                || self.concurrency.get() != 1
                || config.upstream.tls)
        {
            bail!("agent requires an outbound HTTP scenario with a single client");
        }
        Ok(())
    }

    /// Whether `name`, a scenario name or group, selects this scenario.
    pub fn selected_by(&self, name: &str) -> bool {
        match name {
            "all" => !self.comparison,
            "comparison" => self.comparison,
            "agent" => self.agent.is_some(),
            _ => self.name == name,
        }
    }

    /// Check only the selected scenarios for guest support. Other scenarios
    /// in the same file may require a namespace or VRF on the host.
    pub fn check_vm(&self) -> anyhow::Result<()> {
        let config = RunConfig::new(self, "c0", Path::new("."))?;
        if self.inbound || self.agent.is_some() || self.comparison || config.isolation.is_some() {
            bail!(
                "VM hosts require outbound curl probes without comparison or an \
                 experiment.transport through a namespace or VRF"
            );
        }
        Ok(())
    }

    pub fn upstream(
        &self,
        expand: impl FnOnce(&str) -> anyhow::Result<String>,
    ) -> anyhow::Result<Upstream> {
        let url = expand(self.upstream.as_deref().unwrap_or(DEFAULT_UPSTREAM))?;
        let uri: http::Uri = url.parse().context("invalid upstream URL")?;
        let tls = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => bail!("expected an http:// or https:// upstream"),
        };
        let authority = uri.authority().context("missing upstream host")?;
        if authority.as_str().contains('@') || uri.path() != "/" || uri.query().is_some() {
            bail!("upstream must have no credentials, path or query");
        }
        let host = authority.host();
        let port = match &authority.as_str()[host.len()..] {
            "" if tls => 443,
            "" => 80,
            _ => authority
                .port_u16()
                .filter(|&port| port != 0)
                .context("invalid upstream port")?,
        };
        Ok(Upstream {
            url: url.trim_end_matches('/').to_owned(),
            host: host.to_owned(),
            port,
            tls,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    /// Host script run by the lab or by the agent on its first turn.
    pub apply: Option<String>,
    /// Command the mock gives the agent after it reports the fault.
    pub repair: Option<String>,
    /// Shell script run on the gateway after any host script.
    gw: Option<String>,
    /// Shell script run on the origin after any gateway script.
    origin: Option<String>,
    /// Warm the channel and keep its DNS and neighbor caches across the fault.
    #[serde(default)]
    warmup: bool,
    /// Where the direct request still completes after the scripts. Most
    /// cases are meant to break the host. A mismatch invalidates the run.
    #[serde(default)]
    direct_reachable: DirectReachable,
    /// Why the channel is expected to fail in the affected scenarios.
    pub known: Option<Known>,
}

/// Where a case leaves the direct request reachable.
#[derive(Deserialize)]
#[serde(untagged)]
enum DirectReachable {
    /// In every scenario, or in none.
    Everywhere(bool),
    /// Only in some scenarios.
    In(Scope),
}

impl Default for DirectReachable {
    fn default() -> Self {
        Self::Everywhere(false)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    scenarios: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Known {
    pub reason: String,
    /// Affected scenarios, or all if omitted.
    scenarios: Option<Vec<String>>,
}

impl Case {
    /// Returns why sukima is expected to lose the origin in `scenario`, if it
    /// is.
    pub fn known_in(&self, scenario: &Scenario) -> Option<&str> {
        let known = self.known.as_ref()?;
        match &known.scenarios {
            Some(list) if !list.contains(&scenario.name) => None,
            _ => Some(&known.reason),
        }
    }

    /// Whether the case changes nothing, so the direct request must complete.
    fn is_baseline(&self) -> bool {
        self.apply.is_none() && self.gw.is_none() && self.origin.is_none()
    }

    /// Returns whether the direct request should complete in `scenario`.
    pub fn expects_direct(&self, scenario: &Scenario) -> bool {
        self.is_baseline()
            || match &self.direct_reachable {
                DirectReachable::Everywhere(reachable) => *reachable,
                DirectReachable::In(scope) => scope.scenarios.contains(&scenario.name),
            }
    }

    /// Builds a fresh topology under `prefix`, starts sukima, applies the case
    /// and sends model API requests directly and as `scenario` says. In a
    /// refused scenario, the sukima probe instead says whether sukima refused
    /// to start as expected.
    pub fn run(
        &self,
        scenario: &Scenario,
        prefix: &str,
        env: &Env,
    ) -> anyhow::Result<Paths<Probe>> {
        let dir = env.dir(prefix);
        fs::create_dir_all(&dir)?;
        let timeout = env.timeout.unwrap_or_else(|| {
            Duration::from_secs(scenario.timeout_secs.map_or(3, NonZeroU64::get))
        });
        if let Some(agent) = scenario.agent {
            return agent.run(self, scenario, prefix, env, timeout);
        }
        let fixtures = dir.join("fixtures.json");
        fs::write(&fixtures, fixtures_json())?;
        let request = dir.join("request.json");
        fs::write(&request, request_json())?;
        let mut topology =
            Topology::build(prefix, dir.clone(), &fixtures, scenario, env.vm, timeout)?;
        let cacert = topology
            .ca
            .as_deref()
            .map(|ca| format!(" --cacert {}", shell_path(ca)))
            .unwrap_or_default();
        let command = format!(
            "curl -sSf{cacert} -H 'content-type: application/json' -H 'anthropic-version: \
             2023-06-01' --data-binary @{}",
            shell_path(&request)
        );
        // Last, so that no probe argument can override it.
        let max_time = format!(" -m {}", timeout.as_secs_f64());
        let concurrency = scenario.concurrency.get();
        let probe = |client: &Node, name: &str, target: &str| -> anyhow::Result<Probe> {
            // One curl process opens every connection at once, so they arrive
            // together rather than spread over the startup of many processes.
            let outputs: Vec<PathBuf> = (0..concurrency)
                .map(|i| dir.join(format!("{name}-{i}.sse")))
                .collect();
            let transfers: String = outputs
                .iter()
                .map(|output| format!(" -o {} {target}", shell_path(output)))
                .collect();
            let output = client.sh(&format!(
                "{command} --parallel --parallel-immediate --parallel-max {concurrency} -w \
                 '%{{urlnum}} %{{exitcode}} %{{errormsg}}\\n'{transfers}{max_time}",
            ))?;
            let failures = failures(&output, &outputs);
            for output in &outputs {
                let _ = fs::remove_file(output);
            }
            let failures = failures?;
            Ok(match failures.as_slice() {
                [] => Ok(()),
                [reason] if concurrency == 1 => Err(reason.clone()),
                [reason, ..] => Err(format!(
                    "{} of {concurrency} requests failed, the first: {reason}",
                    failures.len()
                )),
            })
        };
        let direct_target = if scenario.inbound {
            format!("http://{HOST_IP}:{}{MESSAGES}", LOCAL_SERVICE.port())
        } else {
            shell_quote(&format!("{}{MESSAGES}", topology.config.upstream.url))
        };
        if let Some(expected) = &scenario.refused {
            let sukima = refusal(&mut topology, &env.sukima, expected, &dir.join(SUKIMA_LOG))?;
            return Ok(Paths {
                direct: probe(&topology.host, "direct", &direct_target)?,
                sukima,
                in_flight: None,
            });
        }
        topology.start_sukima(&env.sukima)?;
        if !scenario.in_flight && (scenario.comparison || self.warmup) {
            let client = if scenario.inbound {
                &topology.origin
            } else {
                &topology.host
            };
            probe(client, "preflight", &topology.config.probe)?
                .map_err(anyhow::Error::msg)
                .context("channel before apply")?;
            if scenario.comparison && !self.warmup {
                // A cached answer from the preflight would hide a DNS failure.
                topology.start_sukima(&env.sukima)?;
            }
        }
        let apply = || -> anyhow::Result<()> {
            if let Some(script) = &self.apply {
                topology.host.run(script).context("apply on host")?;
            }
            if let Some(script) = &self.gw {
                topology.gw.run(script).context("apply on gateway")?;
            }
            if let Some(script) = &self.origin {
                topology.origin.run(script).context("apply on origin")?;
            }
            Ok(())
        };
        let in_flight = if scenario.in_flight {
            Some(crate::stream::during(
                &topology.host,
                &dir,
                &format!("{command} {}", topology.config.probe),
                timeout,
                apply,
            )?)
        } else {
            apply()?;
            None
        };
        let client = if scenario.inbound {
            &topology.origin
        } else {
            &topology.host
        };
        let paths = thread::scope(|s| {
            let direct = s.spawn(|| probe(client, "direct", &direct_target));
            let sukima = probe(client, "sukima", &topology.config.probe)?;
            anyhow::Ok(Paths {
                direct: direct.join().expect("probe thread")?,
                sukima,
                in_flight,
            })
        })?;
        // A sukima that died during the case would pass for an outage.
        topology.check_sukima()?;
        Ok(paths)
    }
}

/// Starts sukima expecting it to exit during startup with `expected` in its
/// `log`, and says whether it did.
fn refusal(
    topology: &mut Topology,
    binary: &Path,
    expected: &str,
    log: &Path,
) -> anyhow::Result<Probe> {
    if topology.start_sukima(binary).is_ok() {
        return Ok(Err("sukima started instead of refusing".to_owned()));
    }
    Ok(match topology.sukima_exit()? {
        None => Err("sukima neither listened nor exited".to_owned()),
        Some(0) => Err("sukima exited with status 0".to_owned()),
        Some(_) if !fs::read_to_string(log)?.contains(expected) => {
            Err(format!("sukima exited without logging {expected:?}"))
        }
        Some(_) => Ok(()),
    })
}

/// Returns why each failed request of a parallel curl failed, in request
/// order, judged from its write-out lines (`urlnum exitcode errormsg`) and
/// from `outputs`, the files it wrote the responses to. Fails when curl did
/// not report on every request, or a response cannot be read: the lab's
/// fault, such as wrong arguments, rather than the network's.
fn failures(output: &Output, outputs: &[PathBuf]) -> anyhow::Result<Vec<String>> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut results: Vec<Option<(&str, &str)>> = vec![None; outputs.len()];
    for line in stdout.lines() {
        let mut fields = line.splitn(3, ' ');
        let (Some(urlnum), Some(code)) = (fields.next(), fields.next()) else {
            continue;
        };
        if let Some(result) = urlnum.parse().ok().and_then(|i: usize| results.get_mut(i)) {
            *result = Some((code, fields.next().unwrap_or_default()));
        }
    }
    let mut failures = vec![];
    for (result, path) in results.into_iter().zip(outputs) {
        let Some((code, message)) = result else {
            bail!(
                "curl reported nothing on {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        };
        if code != "0" {
            failures.push(format!("curl: ({code}) {message}"));
            continue;
        }
        // Any complete HTTP response satisfies curl; the stream itself is
        // complete only once its last event has arrived. curl writes no file
        // for an empty body.
        let text = match fs::read_to_string(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            text => text.with_context(|| format!("read {}", path.display()))?,
        };
        if !crate::stream::ends_with_stop(&text) {
            failures.push("the stream ended before message_stop".to_owned());
        }
    }
    Ok(failures)
}

/// One value per path a request can take.
#[derive(Clone, Serialize)]
pub struct Paths<T> {
    /// The host's own network stack, as any other program on the host uses it.
    pub direct: T,
    /// Through sukima.
    pub sukima: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_flight: Option<T>,
}

pub(crate) fn shell_path(path: &Path) -> String {
    shell_quote(&path.to_string_lossy())
}

pub(crate) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Whether a request completed, or why it did not.
pub type Probe = Result<(), String>;

/// What a run needs besides the case.
pub struct Env {
    pub vm: bool,
    pub sukima: PathBuf,
    /// Parent of each case's config and log directory.
    pub work: PathBuf,
    /// How long a request may take before it counts as failed.
    pub timeout: Option<Duration>,
}

impl Env {
    /// Returns the config and log directory of the run under `prefix`, kept
    /// after the run.
    pub fn dir(&self, prefix: &str) -> PathBuf {
        self.work.join(prefix)
    }
}

/// Returns the mocks' fixtures: the same reply to every request.
fn fixtures_json() -> String {
    serde_json::json!({
        "fixtures": [{
            "match": {},
            "response": { "content": "x".repeat(BODY_SIZE) },
            "chunkSize": 1024,
        }],
    })
    .to_string()
}

/// Returns the request body sent over both paths.
fn request_json() -> String {
    serde_json::json!({
        "model": "mock",
        "max_tokens": 1024,
        "stream": true,
        "messages": [{ "role": "user", "content": "x".repeat(BODY_SIZE) }],
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_origins() {
        let parse = |url: &str| {
            let scenario: Scenario =
                toml::from_str(&format!("name = 's'\nprobe = 'p'\nupstream = '{url}'")).unwrap();
            scenario.upstream(|text| Ok(text.to_owned()))
        };
        for (url, port, tls) in [
            ("http://api.test", 80, false),
            ("https://api.test/", 443, true),
            ("https://api.test:8443", 8443, true),
        ] {
            let origin = parse(url).unwrap();
            assert_eq!(origin.host, "api.test");
            assert_eq!(origin.url, url.trim_end_matches('/'));
            assert_eq!((origin.port, origin.tls), (port, tls));
        }
        for url in [
            "ftp://api.test",
            "http://user@api.test",
            "http://api.test/path",
            "http://api.test/?query",
            "http://api.test:0",
            "http://api.test:65536",
        ] {
            assert!(parse(url).is_err(), "{url}");
        }
    }

    /// Parses a VM plan with one scenario and one case, each extended by the
    /// given TOML lines.
    fn plan(scenario: &str, case: &str) -> anyhow::Result<Plan> {
        Plan::parse(
            "test",
            &format!(
                "requires_vm = true\n[[scenarios]]\nname = 's'\nprobe = 'http://{{listen}}'\n\
                 {scenario}\n[[cases]]\nname = 'c'\n{case}\n"
            ),
        )
    }

    #[test]
    fn refused_scenarios_take_baseline_cases_only() {
        let refused = "refused = 'in native mode'";
        plan(refused, "").unwrap();
        // Any log would contain an empty text.
        assert!(plan("refused = ''", "").is_err());
        for case in [
            "apply = 'true'",
            "gw = 'true'",
            "origin = 'true'",
            "warmup = true",
            "known = { reason = 'r' }",
        ] {
            plan("", case).unwrap();
            assert!(plan(refused, case).is_err(), "{case}");
        }
        for scenario in ["inbound = true", "in_flight = true", "comparison = true"] {
            plan(scenario, "").unwrap();
            assert!(
                plan(&format!("{refused}\n{scenario}"), "").is_err(),
                "{scenario}"
            );
        }
    }

    #[test]
    fn origin_scripts_are_faults() {
        let one = plan("", "origin = 'true'").unwrap();
        assert!(!one.cases[0].expects_direct(&one.scenarios[0]));
        // Agent recovery repairs what the host script alone broke.
        plan("", "apply = 'true'\nrepair = 'true'").unwrap();
        assert!(plan("", "apply = 'true'\nrepair = 'true'\norigin = 'true'").is_err());
    }
}
