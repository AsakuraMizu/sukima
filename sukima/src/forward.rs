//! Forwarded ports: a management channel into the host, such as SSH to the
//! host itself or to the router it is.
//!
//! Each forwarded port listens on sukima's own address, on sukima's stack, so
//! peers reach it whatever the host's routes, firewall or `tc` do. Its TCP
//! connections are relayed byte for byte to a local service, over loopback TCP
//! or a unix socket; sukima does not speak the service's protocol. The host's
//! firewall never sees these ports, so access control is the service's own.

use std::{convert::Infallible, io, rc::Rc, time::Duration};

use anyhow::Context as _;
use compio::{
    io::{AsyncRead, AsyncWrite, util::Splittable},
    net::{TcpStream, UnixStream},
    runtime, time,
};
use futures_util::future;
use tracing::{debug, info, warn};

use crate::{
    config::{Forward, Target},
    network::Network,
    relay::relay_watching,
    stack,
};

/// How long connecting to a local service may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long bytes from a client whose connection is closed may take to reach
/// the local service, the time sukima gives a closed connection to finish:
/// an orderly close keeps its tail, a reset or a vanished peer does not hold
/// the forwarding forever.
const CLOSE_GRACE: Duration = Duration::from_secs(30);

/// The forwarded ports, listening.
pub struct Forwarder {
    ports: Vec<Port>,
}

struct Port {
    listener: stack::TcpListener,
    port: u16,
    target: Rc<Target>,
}

impl Forwarder {
    /// Listens on every forwarded port. Packets the stack receives before it
    /// is next polled find them listening.
    pub fn bind(forwards: Vec<Forward>, network: &Network) -> anyhow::Result<Self> {
        let ports = forwards
            .into_iter()
            .map(|Forward { port, to }| {
                let listener = network
                    .listen(port)
                    .with_context(|| format!("forward port {port}"))?;
                info!("forwarding port {port} to {to}");
                Ok(Port {
                    listener,
                    port,
                    target: Rc::new(to),
                })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self { ports })
    }

    /// Relays each connection to a forwarded port to the port's target.
    pub async fn serve(self) -> Infallible {
        let accepting = self.ports.into_iter().map(|mut port| async move {
            loop {
                let (client, peer) = port.listener.accept().await;
                info!("forward port {}: connection from {peer}", port.port);
                runtime::spawn(forward(client, port.port, port.target.clone())).detach();
            }
        });
        future::join_all(accepting).await;
        // Without forwarded ports there is nothing to accept.
        future::pending().await
    }
}

/// Connects to `target` and relays bytes between it and `client`, which is
/// dropped when the target cannot be reached.
async fn forward(client: stack::TcpStream, port: u16, target: Rc<Target>) {
    match &*target {
        Target::Tcp(addr) => {
            let connect = TcpStream::connect(*addr);
            relay_to(client, connect, port, &target, CLOSE_GRACE).await
        }
        Target::Unix(path) => {
            let connect = UnixStream::connect(path);
            relay_to(client, connect, port, &target, CLOSE_GRACE).await
        }
    }
}

async fn relay_to<S>(
    client: stack::TcpStream,
    connect: impl Future<Output = io::Result<S>>,
    port: u16,
    target: &Target,
    grace: Duration,
) where
    S: Splittable<ReadHalf: AsyncRead, WriteHalf: AsyncWrite>,
{
    let remote = match time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(Ok(remote)) => remote,
        Ok(Err(e)) => return warn!("forward port {port}: connect to {target}: {e}"),
        Err(_) => return warn!("forward port {port}: connect to {target} timed out"),
    };
    // A second handle on the connection watches it while the relay owns the
    // stream. The relay polls the watches in this task, which also reads the
    // client, as the socket's one waker for reads requires.
    let (watched, client) = client.split();
    let closed = || watched.closed();
    if let Err(e) = relay_watching(client, remote, closed, grace).await {
        debug!("forward port {port} to {target}: {e}");
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        future::poll_fn,
        net::SocketAddrV4,
        pin::pin,
        task::{Poll, Waker},
    };

    use compio::{
        BufResult,
        buf::IoBuf,
        io::{AsyncReadExt as _, AsyncWriteExt as _, util::null},
        net::{TcpListener, TcpSocket, UnixListener},
    };
    use futures_util::{FutureExt as _, select};

    use super::*;
    use crate::stack::{Stack, loopback};

    const PORT: u16 = 2222;
    /// Bounds every test, so that a regression fails rather than hangs.
    const TIMEOUT: Duration = Duration::from_secs(10);

    /// Forwards [`PORT`] of a looped stack to `to`, and runs `client` on a
    /// connection to it.
    async fn run<T>(to: Target, client: impl AsyncFnOnce(stack::TcpStream) -> T) -> T {
        let stack = Stack::detached(50000..=50999);
        let network = Network::listening_on(stack.clone());
        let forwarder = Forwarder::bind(vec![Forward { port: PORT, to }], &network).unwrap();
        let test = async {
            let stream = stack
                .connect(SocketAddrV4::new(loopback::ADDRESS, PORT))
                .await
                .expect("connect to the forwarded port");
            client(stream).await
        };
        let run = async {
            select! {
                never = pin!(forwarder.serve().fuse()) => match never {},
                () = pin!(stack.drive_looped().fuse()) => unreachable!("the driver never returns"),
                t = pin!(test.fuse()) => t,
            }
        };
        time::timeout(TIMEOUT, run).await.expect("timed out")
    }

    /// Sends a request on `client` and ends it, then reads the reply until
    /// the target closes.
    async fn request(mut client: stack::TcpStream) -> Vec<u8> {
        client.write_all(b"ping").await.0.unwrap();
        client.shutdown().await.unwrap();
        let BufResult(n, reply) = client.read_to_end(vec![]).await;
        n.unwrap();
        reply
    }

    /// Reads the request on `server` to its end, then replies and closes.
    async fn reply(mut server: impl AsyncRead + AsyncWrite) {
        let BufResult(n, request) = server.read_to_end(vec![]).await;
        n.unwrap();
        assert_eq!(request, b"ping");
        server.write_all(b"pong").await.0.unwrap();
    }

    #[compio::test]
    async fn relays_both_ways_to_a_loopback_tcp_target() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        let reply = run(Target::Tcp(addr), async |client| {
            let (reply, ()) = future::join(request(client), async {
                reply(target.accept().await.unwrap().0).await
            })
            .await;
            reply
        })
        .await;
        assert_eq!(reply, b"pong");
    }

    #[compio::test]
    async fn relays_both_ways_to_a_unix_socket_target() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("target.sock");
        let target = UnixListener::bind(&path).await.unwrap();
        let reply = run(Target::Unix(path), async |client| {
            let (reply, ()) = future::join(request(client), async {
                reply(target.accept().await.unwrap().0).await
            })
            .await;
            reply
        })
        .await;
        assert_eq!(reply, b"pong");
    }

    #[compio::test]
    async fn a_reset_after_the_client_ends_its_input_ends_the_relay_to_a_silent_target() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        let stack = Stack::detached(50000..=50999);
        let mut listener = stack.listen(PORT).unwrap();
        let test = async {
            let mut client = stack
                .connect(SocketAddrV4::new(loopback::ADDRESS, PORT))
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await;
            let relaying = forward(accepted, PORT, Rc::new(Target::Tcp(addr)));
            let peers = async {
                let (mut server, _) = target.accept().await.unwrap();
                client.shutdown().await.unwrap();
                let BufResult(n, _) = server.read_to_end(vec![]).await;
                assert_eq!(n.unwrap(), 0);
                // Only the client's reset can end the relay now: the target
                // stays silent and open.
                client.abort();
                server
            };
            future::join(relaying, peers).await
        };
        let run = async {
            select! {
                () = pin!(stack.drive_looped().fuse()) => unreachable!("the driver never returns"),
                _ = pin!(test.fuse()) => {}
            }
        };
        time::timeout(TIMEOUT, run).await.expect("timed out");
    }

    /// A target's input that takes no bytes until it is opened.
    #[derive(Clone, Default)]
    struct Gate(Rc<RefCell<GateState>>);

    #[derive(Default)]
    struct GateState {
        is_open: bool,
        waker: Option<Waker>,
        written: Vec<u8>,
    }

    impl Gate {
        fn open(&self) {
            let mut gate = self.0.borrow_mut();
            gate.is_open = true;
            if let Some(waker) = gate.waker.take() {
                waker.wake();
            }
        }

        fn written(&self) -> Vec<u8> {
            self.0.borrow().written.clone()
        }
    }

    impl AsyncWrite for Gate {
        async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
            poll_fn(|cx| {
                let mut gate = self.0.borrow_mut();
                if gate.is_open {
                    gate.written.extend_from_slice(buf.as_init());
                    Poll::Ready(())
                } else {
                    gate.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await;
            let n = buf.as_init().len();
            BufResult(Ok(n), buf)
        }

        async fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[compio::test]
    async fn bytes_for_a_slow_target_are_delivered_after_an_orderly_close() {
        let stack = Stack::detached(50000..=50999);
        let mut listener = stack.listen(PORT).unwrap();
        let gate = Gate::default();
        let test = async {
            let mut client = stack
                .connect(SocketAddrV4::new(loopback::ADDRESS, PORT))
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await;
            let closed = accepted.closed();
            client.write_all(b"tail").await.0.unwrap();
            client.shutdown().await.unwrap();
            // The target ends its output at once, and takes the client's bytes
            // only once the connection is closed both ways.
            let target = Target::Unix("/run/sukima-test.sock".into());
            let relaying = relay_to(
                accepted,
                async { Ok((null(), gate.clone())) },
                PORT,
                &target,
                CLOSE_GRACE,
            );
            let peers = async {
                let BufResult(n, _) = client.read_to_end(vec![]).await;
                assert_eq!(n.unwrap(), 0);
                closed.await;
                gate.open();
            };
            future::join(relaying, peers).await
        };
        let run = async {
            select! {
                () = pin!(stack.drive_looped().fuse()) => unreachable!("the driver never returns"),
                _ = pin!(test.fuse()) => {}
            }
        };
        time::timeout(TIMEOUT, run).await.expect("timed out");
        assert_eq!(gate.written(), b"tail");
    }

    #[compio::test]
    async fn a_reset_after_the_target_ends_its_output_ends_a_stalled_relay() {
        const GRACE: Duration = Duration::from_millis(100);
        let stack = Stack::detached(50000..=50999);
        let mut listener = stack.listen(PORT).unwrap();
        let gate = Gate::default();
        let test = async {
            let mut client = stack
                .connect(SocketAddrV4::new(loopback::ADDRESS, PORT))
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await;
            // The target ends its output at once, and never takes a byte.
            let target = Target::Unix("/run/sukima-test.sock".into());
            let connect = async { Ok((null(), gate.clone())) };
            let mut relaying = pin!(relay_to(accepted, connect, PORT, &target, GRACE).fuse());
            let BufResult(n, _) = select! {
                () = relaying.as_mut() => panic!("the relay ended before the client did"),
                read = pin!(client.read_to_end(vec![]).fuse()) => read,
            };
            assert_eq!(n.unwrap(), 0);
            // Bytes the relay is stuck writing to the target. While the
            // client's connection is open, the relay waits however long.
            client.write_all(b"stuck").await.0.unwrap();
            let waited = time::timeout(GRACE * 3, relaying.as_mut()).await;
            assert!(waited.is_err(), "the relay gave up on an open client");

            // A reset only a watch can notice; the grace starts from it.
            client.abort();
            time::timeout(GRACE * 3, relaying)
                .await
                .expect("the relay outlived the grace after the reset");
        };
        let run = async {
            select! {
                () = pin!(stack.drive_looped().fuse()) => unreachable!("the driver never returns"),
                () = pin!(test.fuse()) => {}
            }
        };
        time::timeout(TIMEOUT, run).await.expect("timed out");
        assert!(gate.written().is_empty());
    }

    #[compio::test]
    async fn an_unreachable_target_ends_the_connection() {
        // Bound, not listening: connecting is refused, and no other process
        // can take the port meanwhile.
        let socket = TcpSocket::new_v4().await.unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let read = run(Target::Tcp(addr), async |mut client| {
            client.read_to_end(vec![]).await
        })
        .await;
        assert!(
            !matches!(read.0, Ok(n) if n > 0),
            "{:?}: {:?}",
            read.0,
            read.1
        );
    }
}
