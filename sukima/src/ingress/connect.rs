//! HTTP CONNECT: the request head names the host and port to tunnel to.

use compio::io::{AsyncWrite as _, AsyncWriteExt as _};

use super::{Buffered, Client};

/// Request headers a CONNECT request may carry.
const MAX_HEADERS: usize = 64;
/// The answer once the target is connected.
pub(super) const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// Reads the request head and returns the target it names, or answers 400 and
/// returns none when the head is not a usable CONNECT request.
pub(super) async fn read_target<S: Client>(
    stream: &mut Buffered<S>,
) -> anyhow::Result<Option<(String, u16)>> {
    let (len, target) = loop {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(stream.pending()) {
            Ok(httparse::Status::Complete(len)) => {
                break (len, request.path.unwrap_or_default().to_owned());
            }
            Ok(httparse::Status::Partial) => {}
            Err(e) => {
                reply(
                    stream,
                    "400 Bad Request",
                    &format!("malformed request head: {e}"),
                )
                .await?;
                return Ok(None);
            }
        }
        if stream.is_full() {
            reply(stream, "400 Bad Request", "request head too large").await?;
            return Ok(None);
        }
        stream.fill().await?;
    };
    stream.consume(len);
    match target
        .rsplit_once(':')
        .and_then(|(host, port)| Some((host, port.parse().ok()?)))
    {
        Some((host, port)) => Ok(Some((host.to_owned(), port))),
        None => {
            reply(
                stream,
                "400 Bad Request",
                &format!("expected host:port, got {target}"),
            )
            .await?;
            Ok(None)
        }
    }
}

/// Answers with `status`, `reason` as the body, and closes the connection.
pub(super) async fn reply<S: Client>(
    stream: &mut Buffered<S>,
    status: &str,
    reason: &str,
) -> anyhow::Result<()> {
    let body = format!("sukima: {reason}\n");
    let response = format!(
        "HTTP/1.1 {status}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: \
         close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.into_bytes()).await.0?;
    stream.shutdown().await?;
    Ok(())
}
