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
use http::{Request, Response, StatusCode, Uri, header::HOST};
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
    // Each request gets an upstream connection of its own, resolved and opened
    // afresh, so that none outlives a change on the path. It costs a handshake
    // per request and, when sukima closes it first, a local port held in
    // TIME-WAIT.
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
    req.headers_mut()
        .insert(HOST, upstream.target.authority.clone());
    Ok(sender.send_request(req).await?)
}

/// Where reverse-proxied requests go, and how to reach it.
pub struct Upstream {
    target: config::Upstream,
    /// For an https upstream, the TLS client that verifies its certificate
    /// for the configured host.
    tls: Option<TlsConnector>,
}

impl Upstream {
    /// Prepares to reach `target`. An https upstream's certificate is verified
    /// against the built-in roots, or the CA certificates in the PEM file `ca`
    /// instead when given.
    pub fn new(target: config::Upstream, ca: Option<&Path>) -> anyhow::Result<Self> {
        let tls = if target.is_tls {
            ServerName::try_from(target.host.as_str()).with_context(|| {
                format!("upstream: {} is not a valid TLS server name", target.host)
            })?;
            Some(tls_connector(ca)?)
        } else {
            None
        };
        Ok(Self { target, tls })
    }

    /// Opens a connection to the upstream, completing the TLS handshake for
    /// an https one.
    async fn connect(&self, network: &Network) -> anyhow::Result<HyperStream<Stream>> {
        self.connect_with(network, TLS_HANDSHAKE_TIMEOUT).await
    }

    /// Like [`Self::connect`], giving the TLS handshake `handshake_timeout`.
    async fn connect_with(
        &self,
        network: &Network,
        handshake_timeout: Duration,
    ) -> anyhow::Result<HyperStream<Stream>> {
        let (host, port) = (&self.target.host, self.target.port);
        let stream = network
            .connect(host, port)
            .await
            .with_context(|| format!("connect to {host}:{port}"))?;
        let Some(tls) = &self.tls else {
            return Ok(HyperStream::new_plain(stream));
        };
        // SNI and the certificate check use the configured name, never the
        // address it resolved to.
        let stream = time::timeout(handshake_timeout, tls.connect(host, stream))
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
        future::{self, poll_fn},
        io::Write as _,
        net::Ipv4Addr,
        task::{Poll, Waker},
        time::Instant,
    };

    use compio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::{TcpListener, TcpStream},
    };
    use compio_tls::{
        LazyConfigAcceptor,
        rustls::{
            self, CertificateError, InvalidMessage, ServerConfig, pki_types::PrivateKeyDer,
            server::Acceptor,
        },
    };
    use futures_util::{StreamExt as _, stream};
    use http::HeaderValue;
    use http_body_util::{BodyExt as _, Empty, StreamBody};
    use hyper::body::Frame;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
    use tempfile::NamedTempFile;

    use super::*;

    /// The upstream's name, which the static table maps to loopback.
    const NAME: &str = "upstream.test";
    /// The upstream's response body, sent in these chunks.
    const CHUNKS: [&str; 3] = ["data: one\n\n", "data: two\n\n", "data: [DONE]\n\n"];
    /// How long a test waits for what should arrive promptly, so that a
    /// regression fails rather than hangs.
    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    /// Handshake timeout for the test of a silent upstream.
    const SHORT_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(150);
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

    /// Serves the connections on `listener` one after another over TLS with
    /// `config`, and records what it saw of the last. Each request is answered
    /// with the first of [`CHUNKS`], then the rest once `gate` opens.
    async fn serve_tls(
        listener: TcpListener,
        config: Arc<ServerConfig>,
        seen: Rc<RefCell<Seen>>,
        gate: Rc<Gate>,
    ) {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            serve_tls_connection(stream, Arc::clone(&config), &seen, &gate).await;
        }
    }

    async fn serve_tls_connection(
        stream: TcpStream,
        config: Arc<ServerConfig>,
        seen: &RefCell<Seen>,
        gate: &Rc<Gate>,
    ) {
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
            let gate = Rc::clone(gate);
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
        Upstream::new(upstream, Some(ca.path())).unwrap()
    }

    /// Returns a network on which [`NAME`] is loopback.
    fn network() -> Network {
        Network::kernel(HashMap::from([(NAME.to_owned(), Ipv4Addr::LOCALHOST)]))
    }

    /// Sends a request through the reverse proxy to `upstream`.
    async fn request(upstream: Upstream) -> Response<Incoming> {
        let network = Rc::new(network());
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

    /// Connects to `upstream` as the proxy does, and returns the rustls error
    /// that failed the handshake.
    async fn handshake_error(upstream: &Upstream) -> rustls::Error {
        let Err(e) = upstream.connect(&network()).await else {
            panic!("the handshake succeeded");
        };
        assert!(e.to_string().starts_with("TLS handshake with "), "{e:#}");
        let io = e.downcast_ref::<io::Error>().expect("an I/O error");
        let tls = io.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
        tls.unwrap_or_else(|| panic!("not a rustls error: {e:#}"))
            .clone()
    }

    /// Asserts that the proxy promptly answers a request to `upstream` with
    /// 502 for a failed TLS handshake, so that the handshake timeout cannot
    /// pass for the failure. The status comes first: after a handshake that
    /// wrongly succeeded, the upstream's body would never end.
    async fn assert_proxy_fails(upstream: Upstream) {
        let body = time::timeout(TEST_TIMEOUT, async {
            let response = request(upstream).await;
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            response.into_body().collect().await.unwrap().to_bytes()
        })
        .await
        .expect("the proxy answers before the handshake timeout");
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
        let (body, first) = time::timeout(TEST_TIMEOUT, async {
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
        let pem = ca.pem_file();

        let e = handshake_error(&upstream(port, &pem)).await;
        assert!(
            matches!(
                e,
                rustls::Error::InvalidCertificate(
                    CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. }
                )
            ),
            "{e:?}"
        );
        assert_proxy_fails(upstream(port, &pem)).await;
    }

    #[compio::test]
    async fn rejects_a_certificate_from_an_untrusted_ca() {
        let (trusted, other) = (Ca::new("trusted CA"), Ca::new("other CA"));
        let (listener, port) = listen().await;
        let server = other.server(NAME);
        runtime::spawn(serve_tls(listener, server, Rc::default(), Rc::default())).detach();
        let pem = trusted.pem_file();

        let e = handshake_error(&upstream(port, &pem)).await;
        assert_eq!(
            e,
            rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)
        );
        assert_proxy_fails(upstream(port, &pem)).await;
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

        let pem = ca.pem_file();

        // Each attempt opens one connection, which starts with a handshake.
        let e = handshake_error(&upstream(port, &pem)).await;
        assert_eq!(
            e,
            rustls::Error::InvalidMessage(InvalidMessage::InvalidContentType)
        );
        assert_eq!(*first_bytes.borrow(), [HANDSHAKE_RECORD]);
        assert_proxy_fails(upstream(port, &pem)).await;
        assert_eq!(*first_bytes.borrow(), [HANDSHAKE_RECORD; 2]);
    }

    #[compio::test]
    async fn gives_up_on_a_silent_upstream_after_the_handshake_timeout() {
        let ca = Ca::new("test CA");
        let (listener, port) = listen().await;
        runtime::spawn(async move {
            // Holds the connection open without ever answering.
            let _stream = listener.accept().await.unwrap();
            future::pending::<()>().await
        })
        .detach();
        let upstream = upstream(port, &ca.pem_file());

        let start = Instant::now();
        let network = network();
        let connect = upstream.connect_with(&network, SHORT_HANDSHAKE_TIMEOUT);
        let result = time::timeout(TEST_TIMEOUT, connect)
            .await
            .expect("the handshake timeout ends the attempt");
        let Err(e) = result else {
            panic!("the handshake succeeded");
        };
        assert!(start.elapsed() >= SHORT_HANDSHAKE_TIMEOUT, "{e:#}");
        assert!(e.to_string().starts_with("TLS handshake with "), "{e:#}");
        let kind = e.downcast_ref::<io::Error>().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::TimedOut), "{e:#}");
    }

    #[test]
    fn upstream_ca_must_hold_a_certificate() {
        let https = || config::Upstream {
            host: NAME.into(),
            port: 443,
            authority: HeaderValue::from_static(NAME),
            is_tls: true,
        };
        let missing = Path::new("/nonexistent/sukima-ca.pem");
        assert!(Upstream::new(https(), Some(missing)).is_err());
        let empty = NamedTempFile::new().unwrap();
        assert!(Upstream::new(https(), Some(empty.path())).is_err());
    }
}
