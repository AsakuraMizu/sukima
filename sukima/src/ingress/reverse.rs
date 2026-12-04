//! Reverse proxy: forwards each plain HTTP request to the configured upstream.

use std::{convert::Infallible, rc::Rc};

use anyhow::{Context as _, anyhow};
use bytes::Bytes;
use compio::runtime;
use cyper_core::{CompioTimer, HyperStream};
use http::{Request, Response, StatusCode, Uri, header::HOST};
use http_body_util::{Either, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use tracing::{debug, warn};

use super::{Buffered, Client};
use crate::{config::Upstream, network::Network};

type Body = Either<Incoming, Full<Bytes>>;

/// Serves the HTTP requests on `stream` until the client closes it.
pub(super) async fn serve<S: Client>(
    stream: Buffered<S>,
    upstream: Option<Rc<Upstream>>,
    network: Rc<Network>,
) -> anyhow::Result<()> {
    let service = service_fn(move |req| forward(network.clone(), upstream.clone(), req));
    http1::Builder::new()
        .timer(CompioTimer)
        .serve_connection(HyperStream::new_plain(stream), service)
        .await?;
    Ok(())
}

/// Forwards `req` to the upstream, answering 502 with the reason when the
/// upstream is not configured or cannot be reached.
async fn forward(
    network: Rc<Network>,
    upstream: Option<Rc<Upstream>>,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let result = match &upstream {
        Some(upstream) => send(&network, upstream, req).await,
        None => Err(anyhow!(
            "no upstream is configured for reverse-proxied requests"
        )),
    };
    match result {
        Ok(response) => Ok(response.map(Either::Left)),
        Err(e) => {
            warn!("{e:#}");
            let mut response = Response::new(Either::Right(Full::from(format!("sukima: {e:#}\n"))));
            *response.status_mut() = StatusCode::BAD_GATEWAY;
            Ok(response)
        }
    }
}

async fn send(
    network: &Network,
    upstream: &Upstream,
    mut req: Request<Incoming>,
) -> anyhow::Result<Response<Incoming>> {
    let stream = network
        .connect(&upstream.host, upstream.port)
        .await
        .with_context(|| format!("connect to {}:{}", upstream.host, upstream.port))?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(HyperStream::new_plain(stream)).await?;
    runtime::spawn(async move {
        if let Err(e) = conn.await {
            debug!("upstream connection: {e}");
        }
    })
    .detach();
    let uri = Uri::try_from(req.uri().path_and_query().map_or("/", |p| p.as_str()))?;
    *req.uri_mut() = uri;
    req.headers_mut().insert(HOST, upstream.authority.clone());
    Ok(sender.send_request(req).await?)
}
