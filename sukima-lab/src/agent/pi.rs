//! Pi's bash tool, CLI and JSON event stream.

use anyhow::{Context as _, bail, ensure};
use serde_json::{Value, json};

use super::{DONE, Outcome, PROMPT, fault_code};
use crate::case::shell_quote;

/// Model ID sent to aimock, which ignores it.
const MODEL: &str = "claude-sonnet-4-5";

pub(super) fn bash(id: &str, command: String) -> Value {
    json!({"toolCalls": [{
        "name": "bash", "id": id, "arguments": json!({"command": command}).to_string()
    }]})
}

pub(super) fn command(base: &str) -> String {
    // A custom provider's model has no thinking, and the SDK appends
    // /v1/messages to its base URL.
    let models = json!({"providers": {"aimock": {
        "baseUrl": base, "api": "anthropic-messages", "apiKey": "lab",
        "models": [{"id": MODEL}]
    }}});
    // Report the first lost model request instead of retrying it.
    let settings = json!({"retry": {"enabled": false, "provider": {"timeoutMs": 3000}}});
    format!(
        r#"export PI_CODING_AGENT_DIR="$HOME/pi"
mkdir "$PI_CODING_AGENT_DIR"
printf %s {} >"$PI_CODING_AGENT_DIR/models.json"
printf %s {} >"$PI_CODING_AGENT_DIR/settings.json"
exec pi --offline --mode json --no-session --tools bash --model aimock/{MODEL} --thinking off {}"#,
        shell_quote(&models.to_string()),
        shell_quote(&settings.to_string()),
        shell_quote(PROMPT)
    )
}

pub(super) fn outcome(output: &[u8], status: Option<i32>) -> anyhow::Result<Outcome> {
    // JSON mode exits with 0 even when a model request fails.
    ensure!(
        status == Some(0),
        "pi failed to run or timed out ({status:?})"
    );
    let events: Vec<Value> = serde_json::Deserializer::from_slice(output)
        .into_iter()
        .collect::<Result<_, _>>()?;
    let [.., end, settled] = events.as_slice() else {
        bail!("no pi output");
    };
    ensure!(
        end["type"] == "agent_end"
            && end["willRetry"] == false
            && settled["type"] == "agent_settled"
            && settled["aborted"] == false,
        "agent did not finish ({status:?})"
    );
    let messages = end["messages"]
        .as_array()
        .context("missing agent messages")?;
    // Whether the tool failed, and its combined output.
    let tool = |id: &str| {
        let result = messages
            .iter()
            .find(|m| m["role"] == "toolResult" && m["toolCallId"] == id)?;
        Some((
            result["isError"] == true,
            result["content"][0]["text"].as_str()?,
        ))
    };
    let replies: Vec<_> = messages
        .iter()
        .filter(|m| m["role"] == "assistant")
        .collect();
    let last = replies.last().context("no agent reply")?;
    if last["stopReason"] == "error" {
        let code = tool("fault")
            .filter(|&(error, _)| error)
            .and_then(|(_, text)| fault_code(text))
            .context("missing host probe failure in pi output")?;
        ensure!(
            replies.len() == 2
                && last["errorMessage"].as_str().is_some_and(|message| {
                    message.starts_with("Connection error.")
                        || message.starts_with("Request timed out.")
                }),
            "agent stopped without evidence of a host network failure"
        );
        return Ok(Outcome::Disconnected(code));
    }
    // aimock's normalized journal drops the tool's error flag.
    ensure!(
        tool("repair").is_some_and(|(error, _)| !error),
        "missing or failed repair tool result"
    );
    ensure!(
        last["stopReason"] == "stop" && last["content"][0]["text"] == DONE,
        "agent did not finish the recovery conversation"
    );
    Ok(Outcome::Restored)
}
