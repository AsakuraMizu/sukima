//! Claude Code's Bash tool, CLI and stream-json output.

use std::time::Duration;

use anyhow::{Context as _, ensure};
use serde_json::{Value, json};

use super::{DONE, FAILED, Outcome, PROMPT};
use crate::case::shell_quote;

pub(super) fn bash(id: &str, command: String) -> Value {
    json!({"toolCalls": [{
        "name": "Bash", "id": id, "arguments": json!({"command": command}).to_string()
    }]})
}

pub(super) fn command(base: &str, timeout: Duration) -> String {
    format!(
        r#"export SHELL=/bin/bash
export ANTHROPIC_BASE_URL={} ANTHROPIC_API_KEY=lab
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 CLAUDE_CODE_MAX_RETRIES=0 API_TIMEOUT_MS=3000
timeout -k 2 {} claude -p '{}' --model claude-sonnet-4-5 --tools Bash --allowedTools Bash \
    --no-session-persistence --max-turns 3 --verbose --output-format stream-json"#,
        shell_quote(base),
        timeout.as_secs(),
        PROMPT
    )
}

pub(super) fn outcome(output: &[u8], status: Option<i32>) -> anyhow::Result<Outcome> {
    ensure!(
        status == Some(0) || status == Some(1),
        "Claude Code failed to run or timed out ({status:?})"
    );
    let events: Vec<Value> = serde_json::Deserializer::from_slice(output)
        .into_iter()
        .collect::<Result<_, _>>()?;
    let result = events.last().context("no Claude Code output")?;
    ensure!(
        result["type"] == "result",
        "agent did not finish ({status:?})"
    );
    if status == Some(1) {
        ensure!(
            events.iter().any(|e| {
                let tool = &e["message"]["content"][0];
                tool["type"] == "tool_result"
                    && tool["tool_use_id"] == "fault"
                    && tool["is_error"] == true
                    && tool["content"].as_str().is_some_and(|s| s.contains(FAILED))
            }) && result["is_error"] == true
                && result["num_turns"] == 2
                && matches!(
                    result["result"].as_str(),
                    Some("API Error: Connection error." | "Request timed out")
                ),
            "agent stopped without evidence of a host network failure"
        );
        return Ok(Outcome::Disconnected);
    }
    ensure!(
        result["is_error"] == false && result["result"] == DONE,
        "agent did not finish the recovery conversation"
    );
    Ok(Outcome::Restored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::Agent::ClaudeCode;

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
            "set -eu\necho 'repair'\n# trailing comment\n",
            "echo probe",
        );
        for (i, expected) in ["fault\nprobe\n", "repair\nprobe\nrestored\n"]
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
            turn(&fixtures[1], Some(("fault", FAILED))),
            turn(&fixtures[2], Some(("repair", "restored"))),
        ];
        let result = json!({"type":"result", "is_error":false, "result":DONE}).to_string();
        let check = |entries: &[Value], health| {
            ClaudeCode.verify(&expected, entries, result.as_bytes(), Some(0), Some(health))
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
            "type":"tool_result", "tool_use_id":"fault", "is_error":true, "content":FAILED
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
        assert!(check(&output, 0).is_err());
        assert!(check(&result.to_string(), 7).is_err());
        assert!(check(&output.replace("Connection error", "Invalid API key"), 7).is_err());
    }
}
