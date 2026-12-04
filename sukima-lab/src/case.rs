//! Cases: a perturbation applied to the host, and whether sukima is expected to
//! survive it.

use std::{
    fs,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use crate::topology::Topology;

/// Claude Messages endpoint of the origin's model API mock.
const MESSAGES: &str = "/v1/messages";
/// Size of the prompt sent and of the reply streamed back, about that of a long
/// conversation, so both directions carry full-sized segments.
const BODY_SIZE: usize = 256 << 10;

/// Reads the cases in the file at `path`.
pub fn load(path: &Path) -> anyhow::Result<Vec<Case>> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let file: File = toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    Ok(file.case)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    case: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    /// Shell script run in the host after sukima is up; none for a baseline.
    pub apply: Option<String>,
    /// Whether the direct request still completes after `apply`. Most
    /// perturbations are meant to break the host; one that does not is not
    /// the perturbation the case means to test.
    #[serde(default)]
    pub direct_reachable: bool,
    /// Why sukima is expected to lose the origin: a dependency it still shares
    /// with the host.
    pub known: Option<String>,
}

impl Case {
    /// Builds a fresh topology under `prefix`, starts sukima, applies the
    /// perturbation and sends a model API request over both paths.
    pub fn run(&self, prefix: &str, env: &Env) -> anyhow::Result<Paths<Probe>> {
        let dir = env.dir(prefix);
        fs::create_dir_all(&dir)?;
        let fixtures = dir.join("fixtures.json");
        fs::write(&fixtures, fixtures_json())?;
        let request = dir.join("request.json");
        fs::write(&request, request_json())?;

        let mut topology = Topology::build(prefix, dir, &fixtures)?;
        topology.start_sukima(&env.sukima)?;
        if let Some(script) = &self.apply {
            topology.host.run(script).context("apply")?;
        }
        let probe = |url: String| -> anyhow::Result<Probe> {
            let script = format!(
                "curl -sSf --noproxy '*' -m {} -H 'content-type: application/json' -H \
                 'anthropic-version: 2023-06-01' --data-binary @{} {url}",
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
        thread::scope(|s| {
            let direct = s.spawn(|| probe(format!("http://example.com{MESSAGES}")));
            let sukima = probe(Topology::sukima_url(MESSAGES))?;
            Ok(Paths {
                direct: direct.join().expect("probe thread")?,
                sukima,
            })
        })
    }

    /// Returns whether the direct request should complete.
    pub fn expects_direct(&self) -> bool {
        self.apply.is_none() || self.direct_reachable
    }
}

/// One value per path a request can take from the host.
#[derive(Clone, Serialize)]
pub struct Paths<T> {
    /// The host's own network stack, as any program on the host would use it.
    pub direct: T,
    /// Through sukima's loopback endpoint.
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
    /// Returns the config and log directory of the case run under `prefix`,
    /// kept after the run.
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
