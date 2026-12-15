//! Cases and scenarios. A case breaks something in the host's network after
//! sukima is up, and says where sukima is expected to lose the origin; a
//! scenario is how the client reaches sukima. The lab runs every case in each
//! scenario it is given.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};

use crate::topology::{Origin, SUKIMA_LISTEN, Topology};

/// Claude Messages endpoint of the origin's model API mock.
const MESSAGES: &str = "/v1/messages";
/// Size of the prompt sent and of the reply streamed back, about that of a long
/// conversation, so both directions carry full-sized segments.
const BODY_SIZE: usize = 256 << 10;

/// The scenarios and cases of a lab file.
pub struct Plan {
    pub scenarios: Vec<Scenario>,
    pub cases: Vec<Case>,
}

impl Plan {
    /// Reads and checks the lab file at `path`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let File { scenarios, cases } =
            toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        let plan = Self { scenarios, cases };
        plan.check()
            .with_context(|| format!("check {}", path.display()))?;
        Ok(plan)
    }

    fn check(&self) -> anyhow::Result<()> {
        let mut names = HashSet::new();
        for scenario in &self.scenarios {
            if !names.insert(scenario.name.as_str()) {
                bail!("scenario {} is defined twice", scenario.name);
            }
            scenario
                .origin()
                .with_context(|| format!("scenario {}", scenario.name))?;
        }
        if !self.scenarios.iter().any(|s| s.is_default) {
            bail!("no scenario is a default");
        }
        for case in &self.cases {
            if matches!(&case.apply, Some(Apply::Steps(steps)) if steps.is_empty()) {
                bail!("case {}: apply needs at least one step", case.name);
            }
            let known = case.known.as_ref().and_then(|k| k.scenarios.as_deref());
            if let Some(name) = known
                .unwrap_or_default()
                .iter()
                .find(|name| !names.contains(name.as_str()))
            {
                bail!("case {}: no scenario {name}", case.name);
            }
        }
        Ok(())
    }

    /// Returns the scenarios `names` asks for: the default ones if none, every
    /// one for `all`.
    pub fn select(&self, names: &[String]) -> anyhow::Result<Vec<&Scenario>> {
        if names.is_empty() {
            return Ok(self.scenarios.iter().filter(|s| s.is_default).collect());
        }
        if names.iter().any(|name| name == "all") {
            return Ok(self.scenarios.iter().collect());
        }
        names
            .iter()
            .map(|name| {
                self.scenarios
                    .iter()
                    .find(|s| &s.name == name)
                    .ok_or_else(|| anyhow::anyhow!("no scenario {name}"))
            })
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    scenarios: Vec<Scenario>,
    cases: Vec<Case>,
}

fn default_upstream() -> String {
    "http://example.com".to_owned()
}

/// How the client reaches sukima.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    /// Share the host's IPv4 address and reserve a port range for sukima.
    #[serde(default)]
    shared: bool,
    /// Whether the lab runs in this scenario when given none.
    #[serde(default, rename = "default")]
    is_default: bool,
    /// The origin as sukima's `upstream`, whose scheme says what the origin
    /// serves the mock over; the direct request goes to the same endpoint.
    #[serde(default = "default_upstream")]
    upstream: String,
    /// curl arguments that send the request to the origin through sukima.
    /// `{listen}` and `{socket}` stand for sukima's TCP and unix socket
    /// endpoints.
    probe: String,
}

impl Scenario {
    /// Returns what the origin serves the mock over: the scheme of `upstream`.
    fn origin(&self) -> anyhow::Result<Origin> {
        match self.upstream.split_once("://") {
            Some((scheme, _)) if scheme.eq_ignore_ascii_case("http") => Ok(Origin::Http),
            Some((scheme, _)) if scheme.eq_ignore_ascii_case("https") => Ok(Origin::Https),
            _ => bail!(
                "upstream must be an http:// or https:// URL, got {}",
                self.upstream
            ),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    /// Perturbation after sukima is up; none for a baseline.
    apply: Option<Apply>,
    /// Whether the direct request still completes after `apply`. Most cases
    /// are meant to break the host; one that does not is not the case it
    /// means to be.
    #[serde(default)]
    pub direct_reachable: bool,
    /// Why sukima is expected to lose the origin: a dependency it still shares
    /// with the host.
    pub known: Option<Known>,
}

/// A plain script runs on the host. Multi-node cases list steps in order;
/// the controller dispatches each step to its own node.
#[derive(Deserialize)]
#[serde(untagged)]
enum Apply {
    Host(String),
    Steps(Vec<Step>),
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Step {
    Host(String),
    Gw(String),
}

impl Apply {
    fn run(&self, topology: &Topology) -> anyhow::Result<()> {
        match self {
            Self::Host(script) => topology.host.run(script),
            Self::Steps(steps) => {
                for step in steps {
                    match step {
                        Step::Host(script) => topology.host.run(script)?,
                        Step::Gw(script) => topology.gw.run(script)?,
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Known {
    pub reason: String,
    /// Scenarios the dependency affects; all if none.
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

    /// Returns whether the direct request should complete.
    pub fn expects_direct(&self) -> bool {
        self.apply.is_none() || self.direct_reachable
    }

    /// Builds a fresh topology under `prefix`, starts sukima, applies the case
    /// and sends a model API request directly and as `scenario` says.
    pub fn run(
        &self,
        scenario: &Scenario,
        prefix: &str,
        env: &Env,
    ) -> anyhow::Result<Paths<Probe>> {
        let dir = env.dir(prefix);
        fs::create_dir_all(&dir)?;
        let fixtures = dir.join("fixtures.json");
        fs::write(&fixtures, fixtures_json())?;
        let request = dir.join("request.json");
        fs::write(&request, request_json())?;
        let mut topology =
            Topology::build(prefix, dir, &fixtures, scenario.origin()?, scenario.shared)?;
        let sukima_probe = scenario
            .probe
            .replace("{listen}", SUKIMA_LISTEN)
            .replace("{socket}", &topology.socket().display().to_string());
        topology.start_sukima(&env.sukima, &scenario.upstream)?;
        if let Some(apply) = &self.apply {
            apply.run(&topology).context("apply")?;
        }
        let cacert = topology
            .ca()
            .map(|ca| format!(" --cacert {}", ca.display()))
            .unwrap_or_default();
        let probe = |target: &str| -> anyhow::Result<Probe> {
            let script = format!(
                "curl -sSf -m {}{cacert} -H 'content-type: application/json' -H \
                 'anthropic-version: 2023-06-01' --data-binary @{} {target}",
                env.timeout.as_secs_f64(),
                request.display()
            );
            let output = topology.host.sh(&script)?;
            Ok(if !output.status.success() {
                Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
            } else if !String::from_utf8_lossy(&output.stdout).contains("event: message_stop") {
                // Any complete HTTP response satisfies curl; the stream itself
                // is complete only once its last event has arrived.
                Err("the stream ended before message_stop".to_owned())
            } else {
                Ok(())
            })
        };
        let direct_target = format!("{}{MESSAGES}", scenario.upstream.trim_end_matches('/'));
        thread::scope(|s| {
            let direct = s.spawn(|| probe(&direct_target));
            let sukima = probe(&sukima_probe)?;
            Ok(Paths {
                direct: direct.join().expect("probe thread")?,
                sukima,
            })
        })
    }
}

/// One value per path a request can take from the host.
#[derive(Clone, Serialize)]
pub struct Paths<T> {
    /// The host's own network stack, as any program on the host would use it.
    pub direct: T,
    /// Through sukima.
    pub sukima: T,
}

/// Whether a request completed, or why it did not.
pub type Probe = Result<(), String>;

/// What a run needs besides the case.
pub struct Env {
    pub sukima: PathBuf,
    /// Parent of each case's config and log directory.
    pub work: PathBuf,
    /// How long a request may take before it counts as failed.
    pub timeout: Duration,
}

impl Env {
    /// Returns the config and log directory of the run under `prefix`, kept
    /// after the run.
    pub fn dir(&self, prefix: &str) -> PathBuf {
        self.work.join(prefix)
    }
}

/// Returns the mock's fixtures: the same reply to every request.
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
