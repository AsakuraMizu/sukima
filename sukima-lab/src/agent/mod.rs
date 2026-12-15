//! Run the same recovery conversation on two fresh hosts. Only the model
//! endpoint changes. Commands always use the host network.

mod cc;

use std::{fs, path::Path, time::Duration};

use anyhow::{Context as _, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    case::{Case, Env, Paths, Probe, Scenario, shell_quote},
    topology::{RunConfig, Topology},
};

const PROMPT: &str = "Test route recovery";
const DONE: &str = "Host connectivity restored.";
const FAILED: &str = "curl: (7)";

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Agent {
    ClaudeCode,
}

/// What the client observed, checked separately against aimock and the host.
enum Outcome {
    Disconnected,
    Restored,
}

impl Agent {
    fn conversation(self, apply: &str, repair: &str, health: &str) -> Value {
        let tool = match self {
            Self::ClaudeCode => cc::bash,
        };
        // Run each script as a unit, as in Node::sh. A final newline or shell
        // comment must not split off or swallow the health check.
        let probe = |script: &str| format!("sh -c {} && {health}", shell_quote(script));
        json!({"fixtures": [
            {
                "match": {"userMessage": PROMPT, "hasToolResult": false},
                "response": tool("fault", probe(apply))
            },
            {
                "match": {"toolCallId": "fault", "toolResultContains": FAILED},
                "response": tool("repair", format!("{} && echo restored", probe(repair)))
            },
            {
                "match": {"toolCallId": "repair", "toolResultContains": "restored"},
                "response": {"content": DONE}
            },
            // Allow background requests such as client warmups.
            {"match": {}, "response": {"content": "OK"}}
        ]})
    }

    fn client_script(self, base: &str, timeout: Duration) -> String {
        let command = match self {
            Self::ClaudeCode => cc::command(base, timeout),
        };
        format!(
            r#"set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export HOME="$root/home"
mkdir "$HOME" "$root/work"
cd "$root/work"
{command}"#
        )
    }

    pub fn run(
        self,
        case: &Case,
        scenario: &Scenario,
        prefix: &str,
        env: &Env,
        timeout: Duration,
    ) -> anyhow::Result<Paths<Probe>> {
        let dir = env.dir(prefix);
        let apply = case.apply.as_deref().context("missing fault command")?;
        let repair = case.repair.as_deref().context("missing repair command")?;
        let port = RunConfig::new(scenario, prefix, &dir)?.upstream.port;
        let origin = format!("http://198.51.100.2:{port}");
        let health = format!("curl -fsS -m 2 -o /dev/null {origin}/health");
        let fixtures = dir.join("fixtures.json");
        let expected = self.conversation(apply, repair, &health);
        fs::write(&fixtures, serde_json::to_vec_pretty(&expected)?)?;

        let attempt = |path: &str, binary: Option<&Path>| -> anyhow::Result<Probe> {
            let dir = dir.join(path);
            fs::create_dir(&dir)?;
            let mut topology = Topology::build(prefix, dir.clone(), &fixtures, scenario, env.vm)?;
            let base = if let Some(binary) = binary {
                topology.start_sukima(binary)?;
                &topology.config.probe
            } else {
                &topology.config.upstream.url
            };
            let client = topology.host.sh(&self.client_script(base, timeout))?;
            fs::write(dir.join("agent.jsonl"), &client.stdout)?;
            fs::write(dir.join("agent.log"), &client.stderr)?;
            let journal = topology
                .origin
                .sh(&format!("curl -fsS -m 3 {origin}/__aimock/journal"))?;
            ensure!(journal.status.success(), "could not read aimock journal");
            fs::write(dir.join("journal.json"), &journal.stdout)?;
            let entries: Vec<Value> = serde_json::from_slice(&journal.stdout)?;
            let host = topology.host.sh(&health)?;
            fs::write(dir.join("health.log"), &host.stderr)?;
            topology.check_sukima()?;
            self.verify(
                &expected,
                &entries,
                &client.stdout,
                client.status.code(),
                host.status.code(),
            )
        };
        let direct = attempt("direct", None).context("direct agent")?;
        let sukima = attempt("sukima", Some(&env.sukima)).context("agent through sukima")?;
        Ok(Paths {
            direct,
            sukima,
            in_flight: None,
        })
    }

    fn verify(
        self,
        expected: &Value,
        entries: &[Value],
        output: &[u8],
        status: Option<i32>,
        health: Option<i32>,
    ) -> anyhow::Result<Probe> {
        let outcome = match self {
            Self::ClaudeCode => cc::outcome(output, status)?,
        };
        // Match the main conversation, excluding warmups and helper requests.
        let turns: Vec<_> = entries
            .iter()
            .filter(|e| {
                e["body"]["messages"].as_array().is_some_and(|msgs| {
                    msgs.iter()
                        .any(|m| m["role"] == "user" && m["content"] == PROMPT)
                })
            })
            .collect();
        // A disconnected client cannot report its first tool result to aimock.
        let expected_turns = match outcome {
            Outcome::Disconnected => 1,
            Outcome::Restored => 3,
        };
        ensure!(
            turns.len() == expected_turns,
            "expected {expected_turns} agent requests in aimock journal, got {}",
            turns.len()
        );
        // Check the exact commands served by aimock as well as the client's
        // reports.
        for (i, turn) in turns.iter().enumerate() {
            let response = &turn["response"];
            ensure!(
                response["status"] == 200 && response["fixture"] == expected["fixtures"][i],
                "unexpected aimock response on turn {}",
                i + 1
            );
        }
        if matches!(outcome, Outcome::Disconnected) {
            ensure!(
                health == Some(7),
                "host probe did not confirm the connection failure"
            );
            return Ok(Err("lost the model connection after the fault".into()));
        }
        ensure!(
            report(turns[1], "fault").is_some_and(|s| s.contains(FAILED)),
            "missing host error in aimock journal"
        );
        ensure!(
            report(turns[2], "repair").and_then(|s| s.lines().last()) == Some("restored"),
            "missing repair result in aimock journal"
        );
        ensure!(
            health == Some(0),
            "host still cannot reach the origin after repair"
        );
        Ok(Ok(()))
    }
}

fn report<'a>(turn: &'a Value, id: &str) -> Option<&'a str> {
    let message = turn["body"]["messages"].as_array()?.last()?;
    if message["role"] != "tool" || message["tool_call_id"] != id {
        return None;
    }
    message["content"].as_str()
}
