//! Reverse proxy: accepts the harness's plain HTTP on the loopback endpoint
//! and forwards each request to the upstream over sukima's stack.

use std::{convert::Infallible, net::SocketAddr, rc::Rc};

use anyhow::Context as _;
use bytes::Bytes;
use compio::{net::TcpListener, runtime};
use cyper_core::{CompioTimer, HyperStream};
use http::{Request, Response, StatusCode, Uri, header::HOST};
use http_body_util::{Either, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use tracing::{debug, info, warn};

use crate::{config::Upstream, stack::Net};

type Body = Either<Incoming, Full<Bytes>>;

pub async fn serve(net: &Net, listen: SocketAddr, upstream: Upstream) -> anyhow::Result<()> {
    let upstream = Rc::new(upstream);
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("listen on {listen}"))?;
    info!("listening on {listen}");
    loop {
        let (stream, _) = listener.accept().await?;
        let (net, upstream) = (net.clone(), upstream.clone());
        runtime::spawn(async move {
            let service = service_fn(move |req| forward(net.clone(), upstream.clone(), req));
            if let Err(e) = http1::Builder::new()
                .timer(CompioTimer)
                .serve_connection(HyperStream::new_plain(stream), service)
                .await
            {
                debug!("client connection: {e}");
            }
        })
        .detach();
    }
}

/// Answers with 502 and the reason when the upstream cannot be reached.
async fn forward(
    net: Net,
    upstream: Rc<Upstream>,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    match send(&net, &upstream, req).await {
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
    net: &Net,
    upstream: &Upstream,
    mut req: Request<Incoming>,
) -> anyhow::Result<Response<Incoming>> {
    let stream = net
        .connect(&upstream.host, upstream.port)
        .await
        .with_context(|| format!("connect to {}:{}", upstream.host, upstream.port))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(stream).await?;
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
