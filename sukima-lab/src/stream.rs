//! Checks SSE responses and coordinates one with a perturbation using the
//! origin's release file.

use std::{
    fs,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use anyhow::anyhow;

use crate::{
    case::{BODY_SIZE, Probe, shell_path},
    topology::Node,
};

pub fn during(
    host: &Node,
    dir: &Path,
    command: &str,
    timeout: Duration,
    apply: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<Probe> {
    let body = dir.join("in-flight.sse");
    let start = Instant::now();
    thread::scope(|s| {
        let client = s.spawn(|| {
            // The timeout comes last, so that no probe argument can override
            // it.
            host.sh(&format!(
                "{command} --retry 0 --no-buffer --output {} -m {}",
                shell_path(&body),
                timeout.as_secs_f64()
            ))
        });
        // Keep the first response ID so a proxy reconnect cannot substitute
        // a complete new reply for the interrupted one.
        let response_id = loop {
            match fs::read_to_string(&body) {
                Ok(sse) => {
                    if let Some((event, data)) = sse_events(&sse).first()
                        && is_delta(event, data, "before")
                        && let Some(id) = data["response_id"].as_str()
                        && !id.is_empty()
                    {
                        break apply().map(|()| id.to_owned());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => break Err(e.into()),
            }
            if client.is_finished() || start.elapsed() >= timeout {
                break Err(anyhow!(
                    "in-flight request did not receive first delta before apply"
                ));
            }
            thread::sleep(Duration::from_millis(10));
        };
        // Release the origin before propagating errors: leaving the scope
        // waits for the client, which may still be waiting for the origin.
        let release = fs::write(dir.join("release"), b"");
        let response_id = response_id?;
        release?;
        let output = client.join().expect("in-flight probe thread")?;
        Ok(if output.status.success() {
            verify_stream(&fs::read_to_string(&body)?, &response_id)
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
        })
    })
}

/// Returns whether an SSE body ends with a complete `message_stop` event.
pub fn ends_with_stop(body: &str) -> bool {
    body.strip_suffix("\n\n")
        .and_then(|records| sse_event(records.rsplit("\n\n").next().unwrap_or(records)))
        .is_some_and(|(event, data)| event == "message_stop" && data["type"] == "message_stop")
}

// Both origins emit complete LF-delimited SSE records with one JSON data line.
fn sse_events(body: &str) -> Vec<(&str, serde_json::Value)> {
    let mut records = body.split("\n\n").collect::<Vec<_>>();
    records.pop(); // an incomplete final record has not been dispatched
    records.into_iter().filter_map(sse_event).collect()
}

fn sse_event(record: &str) -> Option<(&str, serde_json::Value)> {
    let (event, data) = record.split_once("\ndata: ")?;
    Some((
        event.strip_prefix("event: ")?,
        serde_json::from_str(data).ok()?,
    ))
}

fn is_delta(event: &str, data: &serde_json::Value, text: &str) -> bool {
    event == "content_block_delta"
        && data["type"] == event
        && data["delta"]["type"] == "text_delta"
        && data["delta"]["text"] == text
}

fn verify_stream(body: &str, response_id: &str) -> Probe {
    match sse_events(body).as_slice() {
        [(first, a), (second, b), ("message_stop", stop)]
            if a["response_id"] == response_id
                && b["response_id"] == response_id
                && stop["response_id"] == response_id
                && is_delta(first, a, "before")
                && is_delta(second, b, &"x".repeat(BODY_SIZE))
                && stop["type"] == "message_stop" =>
        {
            Ok(())
        }
        _ => Err("incomplete, reordered or replaced in-flight response".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_complete_replacement_response() {
        let delta = |text: &str| {
            let data = serde_json::json!({
                "type": "content_block_delta", "response_id": "second",
                "delta": {"type": "text_delta", "text": text},
            });
            format!("event: content_block_delta\ndata: {data}\n\n")
        };
        let body = delta("before")
            + &delta(&"x".repeat(BODY_SIZE))
            + "event: message_stop\ndata: \
               {\"type\":\"message_stop\",\"response_id\":\"second\"}\n\n";
        assert!(verify_stream(&body, "second").is_ok());
        assert!(verify_stream(&body, "first").is_err());
    }
}
