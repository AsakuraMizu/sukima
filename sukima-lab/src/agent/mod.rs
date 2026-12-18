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

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Agent {
    ClaudeCode,
}

/// What the client observed, checked separately against aimock and the host.
enum Outcome {
    Disconnected(i32),
    Restored,
}

/// Only a failed connection or a probe timeout counts as a network fault.
fn fault_code(report: &str) -> Option<i32> {
    let line = report
        .lines()
        .find_map(|line| line.strip_prefix("curl: ("))?;
    match line.split_once(')')?.0 {
        "7" => Some(7),
        "28" => Some(28),
        _ => None,
    }
}

impl Agent {
    fn conversation(self, apply: &str, repair: &str, health: &str) -> Value {
        let tool = match self {
            Self::ClaudeCode => cc::bash,
        };
        // Run each script as a unit, as in Node::sh. A final newline or shell
        // comment must not split off or swallow the health check.
        let fault = format!("sh -c {} && {health}", shell_quote(apply));
        // Claude Code appends stderr to stdout. Keep both streams before the
        // probe marker, even if the script omits its final newline.
        let repair = format!(
            "sh -c {} 2>&1 && {health} && printf '\\nrestored\\n'",
            shell_quote(repair)
        );
        json!({"fixtures": [
            {
                "match": {"userMessage": PROMPT, "hasToolResult": false},
                "response": tool("fault", fault)
            },
            {
                "match": {"toolCallId": "fault", "toolResultContains": "curl: ("},
                "response": tool("repair", repair)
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
            Self::ClaudeCode => cc::command(base),
        };
        // When timeout exits as PID 1, the kernel also kills detached tools.
        // The outer sukima PID means nothing inside the new PID namespace.
        let seconds = timeout.as_secs();
        format!(
            r#"set -eu
unset SUKIMA_PID
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export HOME="$root/home" TMPDIR="$root/tmp"
mkdir "$HOME" "$TMPDIR" "$root/work"
cd "$root/work"
unshare --pid --fork --kill-child --mount-proc timeout -k 2 {seconds} sh -c {}"#,
            shell_quote(&command)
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
            let mut topology =
                Topology::build(prefix, dir.clone(), &fixtures, scenario, env.vm, timeout)?;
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
            Outcome::Disconnected(_) => 1,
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
        if let Outcome::Disconnected(code) = outcome {
            ensure!(
                health == Some(code),
                "host probe returned {health:?}, expected curl exit code {code}"
            );
            return Ok(Err(format!(
                "lost the model connection after curl error {code}"
            )));
        }
        ensure!(
            report(turns[1], "fault").and_then(fault_code).is_some(),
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

#[cfg(test)]
mod tests {
    use super::{Agent::ClaudeCode, *};

    fn turn(fixture: &Value, result: Option<(&str, &str)>) -> Value {
        let mut messages = vec![json!({"role":"user", "content":PROMPT})];
        if let Some((id, text)) = result {
            messages.push(json!({"role":"tool", "tool_call_id":id, "content":text}));
        }
        json!({"body":{"messages":messages}, "response":{"status":200, "fixture":fixture}})
    }

    #[test]
    fn multiline_scripts_finish_before_the_probe() {
        let fixtures = ClaudeCode.conversation(
            "set -eu\necho 'fault'\n",
            "set -eu\nprintf 'repair' >&2\n# trailing comment\n",
            "printf probe",
        );
        for (i, expected) in ["fault\nprobe", "repairprobe\nrestored\n"]
            .iter()
            .enumerate()
        {
            let args = &fixtures["fixtures"][i]["response"]["toolCalls"][0]["arguments"];
            let args: Value = serde_json::from_str(args.as_str().unwrap()).unwrap();
            let output = std::process::Command::new("bash")
                .arg("-c")
                .arg(args["command"].as_str().unwrap())
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert_eq!(output.stdout, expected.as_bytes());
        }
    }

    #[test]
    fn recovery_requires_both_tool_results_and_a_working_host() {
        let expected = ClaudeCode.conversation("break", "fix", "check");
        let fixtures = &expected["fixtures"];
        let mut journal = [
            turn(&fixtures[0], None),
            turn(&fixtures[1], Some(("fault", "curl: (7)"))),
            turn(&fixtures[2], Some(("repair", "restored"))),
        ];
        let tool = json!({"message":{"content":[{
            "type":"tool_result", "tool_use_id":"repair", "is_error":false, "content":"restored"
        }]}});
        let result = json!({"type":"result", "is_error":false, "result":DONE});
        let output = format!("{tool}\n{result}");
        let check = |entries: &[Value], health| {
            ClaudeCode.verify(&expected, entries, output.as_bytes(), Some(0), Some(health))
        };
        assert!(check(&journal, 0).unwrap().is_ok());
        assert!(check(&[], 0).is_err());
        assert!(check(&journal[..2], 0).is_err());
        assert!(check(&journal, 7).is_err());
        journal[2] = turn(&fixtures[2], Some(("fault", "restored")));
        assert!(check(&journal, 0).is_err());
        journal[2] = turn(&fixtures[2], Some(("repair", "restored")));
        journal[1] = turn(&fixtures[1], Some(("fault", "permission denied")));
        assert!(check(&journal, 0).is_err());
    }

    #[test]
    fn direct_failure_requires_local_evidence_of_the_fault() {
        let expected = ClaudeCode.conversation("break", "fix", "check");
        let journal = [turn(&expected["fixtures"][0], None)];
        let tool = json!({"message":{"content":[{
            "type":"tool_result", "tool_use_id":"fault", "is_error":true, "content":"curl: (7)"
        }]}});
        let result = json!({"type":"result", "is_error":true, "num_turns":2,
            "result":"API Error: Connection error."});
        let check = |output: &str, health| {
            ClaudeCode.verify(
                &expected,
                &journal,
                output.as_bytes(),
                Some(1),
                Some(health),
            )
        };
        let output = format!("{tool}\n{result}");
        assert!(check(&output, 7).unwrap().is_err());
        let timeout = output.replace("curl: (7)", "curl: (28)");
        assert!(check(&timeout, 28).unwrap().is_err());
        assert!(check(&timeout, 7).is_err());
        assert!(check(&output, 28).is_err());
        assert!(check(&output, 0).is_err());
        assert!(check(&result.to_string(), 7).is_err());
        assert!(check(&output.replace("Connection error", "Invalid API key"), 7).is_err());
    }
}
