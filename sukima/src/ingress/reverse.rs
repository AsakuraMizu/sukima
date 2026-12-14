//! Reverse proxy: forwards each plain HTTP request to the configured upstream,
//! over TLS for an https one.

use std::{convert::Infallible, io, path::Path, rc::Rc, sync::Arc, time::Duration};

use anyhow::{Context as _, anyhow, bail};
use bytes::Bytes;
use compio::{runtime, time};
use compio_tls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore, crypto,
        pki_types::{CertificateDer, ServerName, pem::PemObject as _},
    },
};
use cyper_core::{CompioTimer, HyperStream};
use http::{HeaderValue, Request, Response, StatusCode, Uri, header::HOST};
use http_body_util::{Either, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use tracing::{debug, warn};

use super::{Buffered, Client};
use crate::{
    config,
    network::{Network, Stream},
};

/// How long the TLS handshake with an https upstream may take, so that a
/// server that never answers it still yields a 502.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The only protocol offered over ALPN: hyper drives the upstream in HTTP/1.1.
const ALPN_HTTP_1_1: &[u8] = b"http/1.1";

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
    let stream = upstream.connect(network).await?;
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

/// Where reverse-proxied requests go, and how to reach it.
pub struct Upstream {
    host: String,
    port: u16,
    /// Value for the rewritten `Host` header.
    authority: HeaderValue,
    /// For an https upstream, the TLS client that verifies its certificate
    /// for `host`.
    tls: Option<TlsConnector>,
}

impl Upstream {
    /// Prepares to reach `upstream`. An https upstream's certificate is
    /// verified against the built-in roots, or the CA certificates in the PEM
    /// file `ca` instead when given.
    pub fn new(upstream: &config::Upstream, ca: Option<&Path>) -> anyhow::Result<Self> {
        let tls = if upstream.is_tls {
            ServerName::try_from(upstream.host.as_str()).with_context(|| {
                format!("upstream: {} is not a valid TLS server name", upstream.host)
            })?;
            Some(tls_connector(ca)?)
        } else {
            None
        };
        Ok(Self {
            host: upstream.host.clone(),
            port: upstream.port,
            authority: upstream.authority.clone(),
            tls,
        })
    }

    /// Opens a connection to the upstream, completing the TLS handshake for
    /// an https one.
    async fn connect(&self, network: &Network) -> anyhow::Result<HyperStream<Stream>> {
        let (host, port) = (&self.host, self.port);
        let stream = network
            .connect(host, port)
            .await
            .with_context(|| format!("connect to {host}:{port}"))?;
        let Some(tls) = &self.tls else {
            return Ok(HyperStream::new_plain(stream));
        };
        // SNI and the certificate check use the configured name, never the
        // address it resolved to.
        let stream = time::timeout(TLS_HANDSHAKE_TIMEOUT, tls.connect(host, stream))
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            .with_context(|| format!("TLS handshake with {host}:{port}"))?;
        Ok(HyperStream::new_tls(stream))
    }
}

/// Builds the TLS client for https upstreams, trusting the CA certificates in
/// the PEM file `ca`, or the built-in roots without one.
fn tls_connector(ca: Option<&Path>) -> anyhow::Result<TlsConnector> {
    let roots = match ca {
        Some(path) => {
            read_roots(path).with_context(|| format!("upstream-ca {}", path.display()))?
        }
        None => RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
    };
    let mut client =
        ClientConfig::builder_with_provider(Arc::new(crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    client.alpn_protocols = vec![ALPN_HTTP_1_1.to_vec()];
    Ok(Arc::new(client).into())
}

/// Reads the CA certificates in the PEM file at `path`.
fn read_roots(path: &Path) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path)? {
        roots.add(cert?)?;
    }
    if roots.is_empty() {
        bail!("no certificate found");
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        collections::HashMap,
        future::poll_fn,
        io::Write as _,
        net::Ipv4Addr,
        task::{Poll, Waker},
    };

    use compio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::{TcpListener, TcpStream},
    };
    use compio_tls::{
        LazyConfigAcceptor,
        rustls::{ServerConfig, pki_types::PrivateKeyDer, server::Acceptor},
    };
    use futures_util::{StreamExt as _, stream};
    use http_body_util::{BodyExt as _, Empty, StreamBody};
    use hyper::body::Frame;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
    use tempfile::NamedTempFile;

    use super::*;

    /// The upstream's name, which the static table maps to loopback.
    const NAME: &str = "upstream.test";
    /// The upstream's response body, sent in these chunks.
    const CHUNKS: [&str; 3] = ["data: one\n\n", "data: two\n\n", "data: [DONE]\n\n"];
    /// How long the client waits for the response head and the first chunk,
    /// which the upstream sends on its own, before the test fails.
    const FIRST_CHUNK_TIMEOUT: Duration = Duration::from_secs(5);
    /// Content type of a TLS handshake record (RFC 8446, section 5.1).
    const HANDSHAKE_RECORD: u8 = 0x16;

    /// A certificate authority that issues server certificates.
    struct Ca(CertifiedIssuer<'static, KeyPair>);

    impl Ca {
        fn new(name: &str) -> Self {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            Self(CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap())
        }

        /// Returns a PEM file holding the CA's certificate.
        fn pem_file(&self) -> NamedTempFile {
            let mut file = NamedTempFile::new().unwrap();
            file.write_all(self.0.pem().as_bytes()).unwrap();
            file
        }

        /// Returns a TLS server config presenting a certificate for `name`.
        fn server(&self, name: &str) -> Arc<ServerConfig> {
            let key = KeyPair::generate().unwrap();
            let cert = CertificateParams::new([name.to_owned()])
                .unwrap()
                .signed_by(&key, &self.0)
                .unwrap();
            let mut server =
                ServerConfig::builder_with_provider(Arc::new(crypto::ring::default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![cert.der().clone()],
                        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                    )
                    .unwrap();
            server.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(server)
        }
    }

    /// What the upstream saw of the client.
    #[derive(Default)]
    struct Seen {
        sni: Option<String>,
        alpn: Vec<Vec<u8>>,
        host: Option<HeaderValue>,
    }

    /// Holds the upstream's response after its first chunk until the test
    /// opens it.
    #[derive(Default)]
    struct Gate {
        is_open: Cell<bool>,
        waker: Cell<Option<Waker>>,
    }

    impl Gate {
        fn open(&self) {
            self.is_open.set(true);
            if let Some(waker) = self.waker.take() {
                waker.wake();
            }
        }

        async fn opened(&self) {
            poll_fn(|cx| {
                if self.is_open.get() {
                    Poll::Ready(())
                } else {
                    self.waker.set(Some(cx.waker().clone()));
                    Poll::Pending
                }
            })
            .await
        }
    }

    /// Binds a listener on loopback for an upstream.
    async fn listen() -> (TcpListener, u16) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    /// Serves one connection on `listener` over TLS with `config`, and records
    /// what it saw. Each request is answered with the first of [`CHUNKS`], then
    /// the rest once `gate` opens.
    async fn serve_tls(
        listener: TcpListener,
        config: Arc<ServerConfig>,
        seen: Rc<RefCell<Seen>>,
        gate: Rc<Gate>,
    ) {
        let (stream, _) = listener.accept().await.unwrap();
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream)
            .await
            .unwrap();
        let hello = start.client_hello();
        let sni = hello.server_name().map(str::to_owned);
        let alpn = hello.alpn().into_iter().flatten().map(<[u8]>::to_vec);
        *seen.borrow_mut() = Seen {
            sni,
            alpn: alpn.collect(),
            host: None,
        };
        // The handshake fails when the client rejects the certificate.
        let Ok(stream) = start.into_stream(config).await else {
            return;
        };
        let service = service_fn(|req: Request<Incoming>| {
            seen.borrow_mut().host = req.headers().get(HOST).cloned();
            let [first, rest @ ..] =
                CHUNKS.map(|chunk| Ok::<_, Infallible>(Frame::data(Bytes::from(chunk))));
            let gate = Rc::clone(&gate);
            let rest = stream::once(async move {
                gate.opened().await;
                stream::iter(rest)
            });
            let body = StreamBody::new(stream::iter([first]).chain(rest.flatten()));
            async { Ok::<_, Infallible>(Response::new(body)) }
        });
        let _ = http1::Builder::new()
            .timer(CompioTimer)
            .serve_connection(HyperStream::new_tls(stream), service)
            .await;
    }

    /// Returns an https upstream at `NAME:port`, verified against `ca`.
    fn upstream(port: u16, ca: &NamedTempFile) -> Upstream {
        let authority = format!("{NAME}:{port}");
        let upstream = config::Upstream {
            host: NAME.into(),
            port,
            authority: HeaderValue::from_str(&authority).unwrap(),
            is_tls: true,
        };
        Upstream::new(&upstream, Some(ca.path())).unwrap()
    }

    /// Sends a request through the reverse proxy to `upstream`.
    async fn request(upstream: Upstream) -> Response<Incoming> {
        let network = Rc::new(Network::kernel(HashMap::from([(
            NAME.to_owned(),
            Ipv4Addr::LOCALHOST,
        )])));
        let (listener, port) = listen().await;
        runtime::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve(Buffered::new(stream), Some(Rc::new(upstream)), network).await
        })
        .detach();

        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(HyperStream::new_plain(stream))
                .await
                .unwrap();
        runtime::spawn(conn).detach();
        let req = Request::get("/v1/messages")
            .header(HOST, format!("127.0.0.1:{port}"))
            .body(Empty::<Bytes>::new())
            .unwrap();
        sender.send_request(req).await.unwrap()
    }

    /// Asserts that the proxy answers a request to `upstream` with 502 for a
    /// failed TLS handshake. The status comes first: after a handshake that
    /// wrongly succeeded, the upstream's body would never end.
    async fn assert_handshake_fails(upstream: Upstream) {
        let response = request(upstream).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(body.starts_with(b"sukima: TLS handshake with "), "{body:?}");
    }

    #[compio::test]
    async fn streams_from_an_https_upstream_named_by_its_configured_host() {
        let ca = Ca::new("test CA");
        let (listener, port) = listen().await;
        let (seen, gate) = (Rc::default(), Rc::default());
        let server = ca.server(NAME);
        runtime::spawn(serve_tls(
            listener,
            server,
            Rc::clone(&seen),
            Rc::clone(&gate),
        ))
        .detach();

        let upstream = upstream(port, &ca.pem_file());
        // The rest of the body is only sent once the first chunk got through,
        // so a layer that buffers the response makes this time out.
        let (body, first) = time::timeout(FIRST_CHUNK_TIMEOUT, async {
            let response = request(upstream).await;
            assert_eq!(response.status(), StatusCode::OK);
            let mut body = response.into_body();
            let mut first = vec![];
            while first.len() < CHUNKS[0].len() {
                let frame = body.frame().await.expect("the body goes on").unwrap();
                first.extend_from_slice(&frame.into_data().unwrap());
            }
            (body, first)
        })
        .await
        .expect("the response head and first chunk arrive before the rest is sent");
        assert_eq!(first, CHUNKS[0].as_bytes());
        gate.open();
        let rest = body.collect().await.unwrap().to_bytes();
        assert_eq!(rest, CHUNKS[1..].concat());

        let seen = seen.borrow();
        assert_eq!(seen.sni.as_deref(), Some(NAME));
        assert_eq!(seen.alpn, [b"http/1.1"]);
        assert_eq!(seen.host.as_ref().unwrap(), &format!("{NAME}:{port}"));
    }

    #[compio::test]
    async fn rejects_a_certificate_for_another_name() {
        let ca = Ca::new("test CA");
        let (listener, port) = listen().await;
        let server = ca.server("other.test");
        runtime::spawn(serve_tls(listener, server, Rc::default(), Rc::default())).detach();

        assert_handshake_fails(upstream(port, &ca.pem_file())).await;
    }

    #[compio::test]
    async fn rejects_a_certificate_from_an_untrusted_ca() {
        let (trusted, other) = (Ca::new("trusted CA"), Ca::new("other CA"));
        let (listener, port) = listen().await;
        let server = other.server(NAME);
        runtime::spawn(serve_tls(listener, server, Rc::default(), Rc::default())).detach();

        assert_handshake_fails(upstream(port, &trusted.pem_file())).await;
    }

    #[compio::test]
    async fn never_falls_back_to_plaintext_on_a_non_tls_port() {
        let ca = Ca::new("test CA");
        let (listener, port) = listen().await;
        let first_bytes = Rc::new(RefCell::new(vec![]));
        let first_bytes_seen = Rc::clone(&first_bytes);
        runtime::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (_, buf) = stream.read_exact(vec![0; 1]).await.unwrap();
                first_bytes_seen.borrow_mut().push(buf[0]);
                let response = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                let _ = stream.write_all(response).await;
            }
        })
        .detach();

        assert_handshake_fails(upstream(port, &ca.pem_file())).await;
        assert_eq!(*first_bytes.borrow(), [HANDSHAKE_RECORD]);
    }

    #[test]
    fn upstream_ca_must_hold_a_certificate() {
        let https = config::Upstream {
            host: NAME.into(),
            port: 443,
            authority: HeaderValue::from_static(NAME),
            is_tls: true,
        };
        let missing = Path::new("/nonexistent/sukima-ca.pem");
        assert!(Upstream::new(&https, Some(missing)).is_err());
        let empty = NamedTempFile::new().unwrap();
        assert!(Upstream::new(&https, Some(empty.path())).is_err());
    }
}
