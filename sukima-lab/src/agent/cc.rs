//! Claude Code's Bash tool, CLI and stream-json output.

use anyhow::{Context as _, ensure};
use serde_json::{Value, json};

use super::{DONE, Outcome, PROMPT, fault_code};
use crate::case::shell_quote;

pub(super) fn bash(id: &str, command: String) -> Value {
    json!({"toolCalls": [{
        "name": "Bash", "id": id, "arguments": json!({"command": command}).to_string()
    }]})
}

pub(super) fn command(base: &str) -> String {
    format!(
        r#"export SHELL=/bin/bash
export ANTHROPIC_BASE_URL={} ANTHROPIC_API_KEY=lab
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 CLAUDE_CODE_MAX_RETRIES=0 API_TIMEOUT_MS=3000
exec claude -p '{}' --model claude-sonnet-4-5 --tools Bash --allowedTools Bash \
    --no-session-persistence --max-turns 3 --verbose --output-format stream-json"#,
        shell_quote(base),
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
    let tool_result = |id: &str| {
        events
            .iter()
            .map(|e| &e["message"]["content"][0])
            .find(|tool| tool["type"] == "tool_result" && tool["tool_use_id"] == id)
    };
    if status == Some(1) {
        let code = tool_result("fault")
            .filter(|tool| tool["is_error"] == true)
            .and_then(|tool| tool["content"].as_str())
            .and_then(fault_code)
            .context("missing host probe failure in Claude Code output")?;
        ensure!(
            result["is_error"] == true
                && result["num_turns"] == 2
                && matches!(
                    result["result"].as_str(),
                    Some("API Error: Connection error." | "Request timed out")
                ),
            "agent stopped without evidence of a host network failure"
        );
        return Ok(Outcome::Disconnected(code));
    }
    // aimock's normalized journal drops the tool's error flag.
    ensure!(
        tool_result("repair").is_some_and(|tool| tool["is_error"] == false),
        "missing or failed repair tool result"
    );
    ensure!(
        result["is_error"] == false && result["result"] == DONE,
        "agent did not finish the recovery conversation"
    );
    Ok(Outcome::Restored)
}
