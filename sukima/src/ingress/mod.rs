//! The harness's way in: a loopback TCP address, a unix socket, or both. Each
//! connection's protocol is told from its first bytes, and the connection is
//! handed to the handler for that protocol, which reaches its target over the
//! network.

mod connect;
mod reverse;
mod socks;

use std::{
    fs, io, mem,
    net::SocketAddr,
    os::unix::fs::{FileTypeExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};

use anyhow::Context as _;
use compio::{
    buf::{BufResult, IoBuf, IoBufMut},
    io::{
        AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
        util::{Splittable, copy},
    },
    net::{TcpListener, UnixListener},
    runtime, time,
};
use futures_util::future;
use tracing::{debug, info, warn};

pub use self::reverse::Upstream;
use crate::network::{Network, Stream};

/// How long a client may take over its request: the bytes that tell its
/// protocol, then a CONNECT head or the SOCKS5 negotiation. Connecting to the
/// target does not count.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes read ahead while telling the protocol or reading a request head.
const MAX_AHEAD: usize = 16 * 1024;

/// What connections on either endpoint lead to.
struct Targets {
    upstream: Option<Rc<Upstream>>,
    network: Rc<Network>,
}

/// Accepts connections on `listen` and `socket`, whichever are given, until
/// accepting fails.
pub async fn serve(
    listen: Option<SocketAddr>,
    socket: Option<PathBuf>,
    upstream: Option<Upstream>,
    network: Rc<Network>,
) -> anyhow::Result<()> {
    let targets = Rc::new(Targets {
        upstream: upstream.map(Rc::new),
        network,
    });
    let tcp = async {
        let Some(addr) = listen else {
            return future::pending().await;
        };
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("listen on {addr}"))?;
        info!("listening on {addr}");
        loop {
            let (stream, _) = listener.accept().await?;
            runtime::spawn(handle(stream, targets.clone())).detach();
        }
    };
    let unix = async {
        let Some(path) = &socket else {
            return future::pending().await;
        };
        let listener = bind_unix(path)
            .await
            .with_context(|| format!("listen on {}", path.display()))?;
        info!("listening on {}", path.display());
        loop {
            let (stream, _) = listener.accept().await?;
            runtime::spawn(handle(stream, targets.clone())).detach();
        }
    };
    future::try_join(tcp, unix).await.map(|((), ())| ())
}

/// Binds a unix socket at `path` that anyone may connect to, replacing one
/// left by an earlier run.
async fn bind_unix(path: &Path) -> io::Result<UnixListener> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(path)?,
        _ => {}
    }
    let listener = UnixListener::bind(path).await?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// A connection accepted on either endpoint.
trait Client:
    AsyncRead
    + AsyncWrite
    + Splittable<ReadHalf: AsyncRead + Unpin + 'static, WriteHalf: AsyncWrite + Unpin + 'static>
    + Unpin
    + 'static
{
}

impl<T> Client for T where
    T: AsyncRead
        + AsyncWrite
        + Splittable<ReadHalf: AsyncRead + Unpin + 'static, WriteHalf: AsyncWrite + Unpin + 'static>
        + Unpin
        + 'static
{
}

/// Reads the request on `client` and serves it.
async fn handle<S: Client>(client: S, targets: Rc<Targets>) {
    let mut client = Buffered::new(client);
    let request = match time::timeout(REQUEST_TIMEOUT, read_request(&mut client)).await {
        Ok(Ok(request)) => request,
        Ok(Err(e)) => return debug!("reading a request: {e:#}"),
        Err(_) => return debug!("closing a connection whose request did not arrive in time"),
    };
    let result = match request {
        Request::Reverse => {
            reverse::serve(client, targets.upstream.clone(), targets.network.clone()).await
        }
        Request::Tunnel {
            protocol,
            host,
            port,
        } => tunnel(client, &targets.network, protocol, &host, port).await,
        Request::Done => Ok(()),
    };
    if let Err(e) = result {
        debug!("{e:#}");
    }
}

enum Request {
    /// HTTP requests with a path, for the upstream.
    Reverse,
    /// A tunnel to `host:port`, asked for in `protocol`.
    Tunnel {
        protocol: Tunnel,
        host: String,
        port: u16,
    },
    /// Already answered, or in no protocol sukima speaks.
    Done,
}

#[derive(Clone, Copy)]
enum Tunnel {
    /// HTTP CONNECT.
    Connect,
    Socks,
}

/// Tells the protocol of `client` and reads what it asks for, answering
/// requests sukima refuses.
async fn read_request<S: Client>(client: &mut Buffered<S>) -> anyhow::Result<Request> {
    let (protocol, target) = match detect(client).await? {
        Some(Protocol::Reverse) => return Ok(Request::Reverse),
        Some(Protocol::Connect) => (Tunnel::Connect, connect::read_target(client).await?),
        Some(Protocol::Socks) => (Tunnel::Socks, socks::read_target(client).await?),
        Some(Protocol::Forward) => {
            connect::reply(
                client,
                "400 Bad Request",
                "plain HTTP forward proxying is not supported; use CONNECT, SOCKS5, or a request \
                 path for the reverse proxy",
            )
            .await?;
            return Ok(Request::Done);
        }
        None => {
            debug!("closing a connection of unknown protocol");
            return Ok(Request::Done);
        }
    };
    Ok(match target {
        Some((host, port)) => Request::Tunnel {
            protocol,
            host,
            port,
        },
        None => Request::Done,
    })
}

enum Protocol {
    Socks,
    /// HTTP CONNECT.
    Connect,
    /// HTTP with a request path, for the upstream.
    Reverse,
    /// HTTP with an absolute URL, as sent to a plain forward proxy.
    Forward,
}

/// Reads ahead until the protocol is clear; none if it is none of sukima's.
async fn detect<S: AsyncRead>(client: &mut Buffered<S>) -> io::Result<Option<Protocol>> {
    loop {
        let pending = client.pending();
        match pending.first() {
            Some(&socks::VERSION) => return Ok(Some(Protocol::Socks)),
            Some(byte) if !byte.is_ascii_uppercase() => return Ok(None),
            _ => {}
        }
        if let Some(end) = pending.iter().position(|&b| b == b'\n') {
            let mut words = pending[..end].split(|&b| b == b' ');
            return Ok(match (words.next(), words.next()) {
                (Some(b"CONNECT"), _) => Some(Protocol::Connect),
                (_, Some(target)) if target.starts_with(b"/") => Some(Protocol::Reverse),
                (_, Some(target)) if target.windows(3).any(|w| w == b"://") => {
                    Some(Protocol::Forward)
                }
                _ => None,
            });
        }
        client.fill().await?;
    }
}

/// Connects to `host:port`, answers the client in `protocol`, and relays bytes
/// between the two.
async fn tunnel<S: Client>(
    mut client: Buffered<S>,
    network: &Network,
    protocol: Tunnel,
    host: &str,
    port: u16,
) -> anyhow::Result<()> {
    let remote = match network.connect(host, port).await {
        Ok(remote) => remote,
        Err(e) => {
            warn!("connect to {host}:{port}: {e}");
            return match protocol {
                Tunnel::Connect => {
                    let reason = format!("connect to {host}:{port}: {e}");
                    connect::reply(&mut client, "502 Bad Gateway", &reason).await
                }
                Tunnel::Socks => Ok(socks::reply(&mut client, socks::failure(&e)).await?),
            };
        }
    };
    match protocol {
        Tunnel::Connect => client.write_all(connect::ESTABLISHED).await.0?,
        Tunnel::Socks => socks::reply(&mut client, socks::SUCCEEDED).await?,
    }
    relay(client, remote)
        .await
        .with_context(|| format!("tunnel to {host}:{port}"))
}

/// Relays bytes both ways. A direction that ends shuts down its writer while
/// the other carries on; an error in either drops both connections, so that
/// neither side waits on a peer that is gone.
async fn relay(
    client: impl Splittable<ReadHalf: AsyncRead, WriteHalf: AsyncWrite>,
    remote: Stream,
) -> io::Result<()> {
    let (mut client_read, mut client_write) = client.split();
    let (mut remote_read, mut remote_write) = remote.split();
    future::try_join(
        copy(&mut client_read, &mut remote_write),
        copy(&mut remote_read, &mut client_write),
    )
    .await?;
    Ok(())
}

/// A connection with bytes read ahead of its handler, which the handler can
/// inspect and consume, and which reads of the connection return first.
struct Buffered<S> {
    inner: S,
    buf: Vec<u8>,
    /// Bytes of `buf` already consumed.
    pos: usize,
}

impl<S> Buffered<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
        }
    }

    /// Returns the bytes read ahead and not consumed.
    fn pending(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
    }

    /// Returns whether [`MAX_AHEAD`] bytes have been read ahead, so that no
    /// more can be.
    fn is_full(&self) -> bool {
        self.buf.len() >= MAX_AHEAD
    }
}

impl<S: AsyncRead> Buffered<S> {
    /// Reads more bytes ahead, failing at the end of the stream or past
    /// [`MAX_AHEAD`].
    async fn fill(&mut self) -> io::Result<()> {
        if self.is_full() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head too large",
            ));
        }
        self.buf.reserve(MAX_AHEAD - self.buf.len());
        let BufResult(n, buf) = self.inner.append(mem::take(&mut self.buf)).await;
        self.buf = buf;
        if n? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    /// Consumes and returns the next `n` bytes, reading ahead as needed.
    async fn take_slice(&mut self, n: usize) -> io::Result<&[u8]> {
        while self.pending().len() < n {
            self.fill().await?;
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.buf[start..self.pos])
    }

    /// Consumes and returns the next `N` bytes, reading ahead as needed.
    async fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        Ok(self
            .take_slice(N)
            .await?
            .try_into()
            .expect("take_slice returns N bytes"))
    }
}

impl<S: AsyncRead> AsyncRead for Buffered<S> {
    async fn read<B: IoBufMut>(&mut self, mut buf: B) -> BufResult<usize, B> {
        let pending = &self.buf[self.pos..];
        if pending.is_empty() {
            return self.inner.read(buf).await;
        }
        let dst = buf.as_uninit();
        let n = pending.len().min(dst.len());
        for (dst, &src) in dst.iter_mut().zip(&pending[..n]) {
            dst.write(src);
        }
        // SAFETY: the first `n` bytes were initialized above.
        unsafe { buf.set_len(n) };
        self.pos += n;
        BufResult(Ok(n), buf)
    }
}

impl<S: AsyncWrite> AsyncWrite for Buffered<S> {
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        self.inner.write(buf).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.inner.flush().await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }
}

impl<S: Splittable> Splittable for Buffered<S> {
    type ReadHalf = Buffered<S::ReadHalf>;
    type WriteHalf = S::WriteHalf;

    fn split(self) -> (Self::ReadHalf, Self::WriteHalf) {
        let (read, write) = self.inner.split();
        (
            Buffered {
                inner: read,
                buf: self.buf,
                pos: self.pos,
            },
            write,
        )
    }
}
