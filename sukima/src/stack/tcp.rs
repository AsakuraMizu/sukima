//! TCP connections over the stack: opening them, accepting them on listening
//! ports, their byte streams, and removing them once closed.
//!
//! smoltcp has no backlog: a listening socket turns into the connection of the
//! first SYN it receives, and a SYN that finds no listening socket is reset.
//! So each [`TcpListener`] keeps a pool of listening sockets, which
//! [`maintain`] tops up as connections are made; the stack's poll runs it
//! after every received packet. Past a bound on connections not accepted yet,
//! the oldest handshake gives way to the newest.

use std::{
    collections::{HashMap, VecDeque},
    future::poll_fn,
    io,
    mem::MaybeUninit,
    net::SocketAddrV4,
    rc::Rc,
    task::{Poll, Waker},
};

use compio::{
    buf::{BufResult, IoBuf, IoBufMut},
    io::{AsyncRead, AsyncWrite, util::Splittable},
};
use smoltcp::{
    iface::{SocketHandle, SocketSet},
    socket::{Socket as AnySocket, tcp},
    time::{Duration, Instant},
    wire::IpAddress,
};

use super::Stack;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an incoming connection may go without a packet from its peer
/// before it is established, so that a handshake whose last ACK never comes
/// does not hold its socket.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection whose stream is dropped may take to finish closing,
/// counted from the drop, before it is aborted.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest TIME_WAIT, counted from the segment that completed the close.
/// smoltcp 0.14 sends a pending ACK before it checks its TIME_WAIT timer, so a
/// next hop that never resolves would otherwise hold the port forever. A
/// retransmitted FIN restarts smoltcp's 10 s timer but not this limit, which
/// leaves room for a peer's backed-off FIN retransmissions.
const TIME_WAIT_LIMIT: Duration = Duration::from_secs(120);
const BUFFER_SIZE: usize = 64 * 1024;
/// Listening sockets each listener keeps while there is room. One would do,
/// since the pool is topped up after every received packet; the spares cost
/// only memory and keep a SYN from being reset should a top-up be missed.
const LISTEN_POOL: usize = 4;
/// Most connections a listener holds that are not accepted, handshakes and
/// established ones. It bounds the buffers a SYN flood makes the stack
/// allocate.
const MAX_UNACCEPTED: usize = 32;
/// How often an established connection that idles probes its peer.
const KEEP_ALIVE: Duration = Duration::from_secs(60);
/// How long an established connection may go without a packet from its peer,
/// answers to keep-alives included, before it is aborted. Several missed
/// probes, since the path may be lossy during the very outages sukima is for;
/// but bounded, since what sukima relays the connection to, such as sshd
/// behind a forwarded port or the client of a tunnel, only sees its hop to
/// sukima, and would otherwise wait on a peer that is gone forever.
const PEER_TIMEOUT: Duration = Duration::from_secs(5 * 60);

impl Stack {
    /// Opens a TCP connection to `addr`.
    ///
    /// Returns [`io::ErrorKind::AddrInUse`] if all local TCP ports are taken,
    /// including those still in `TIME_WAIT` and those listened on.
    pub async fn connect(&self, addr: SocketAddrV4) -> io::Result<TcpStream> {
        let handle = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            // A listener's port belongs to it even while it has no socket
            // bound to it.
            let listened = state.listeners.iter().map(|listener| listener.port);
            let local = state
                .free_port(state.next_tcp_port, listened, |socket| match socket {
                    AnySocket::Tcp(s) => s.local_endpoint().map(|endpoint| endpoint.port),
                    _ => None,
                })
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrInUse, "every local TCP port is in use")
                })?;
            let mut socket = new_socket();
            socket.set_timeout(Some(CONNECT_TIMEOUT));
            socket
                .connect(state.iface.context(), addr, local)
                .map_err(io::Error::other)?;
            state.next_tcp_port = if local == *state.ports().end() {
                *state.ports().start()
            } else {
                local + 1
            };
            state.sockets.add(socket)
        };
        self.kick();
        let start = std::time::Instant::now();
        // Dropping the stream on failure closes the socket.
        let stream = TcpStream(Rc::new(Socket {
            stack: self.clone(),
            handle,
        }));
        poll_fn(|cx| {
            stream.0.with(|socket| match socket.state() {
                tcp::State::Established => {
                    watch_peer(socket);
                    Poll::Ready(Ok(()))
                }
                tcp::State::Closed => {
                    Poll::Ready(Err(if Duration::from(start.elapsed()) >= CONNECT_TIMEOUT {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("connect to {addr} timed out"),
                        )
                    } else {
                        io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("connect to {addr} refused"),
                        )
                    }))
                }
                _ => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
            })
        })
        .await?;
        Ok(stream)
    }

    /// Listens for TCP connections to `port` on the stack's address. The
    /// port then belongs to the listener: outbound connections take other
    /// local ports.
    ///
    /// Fails with [`io::ErrorKind::InvalidInput`] for port 0, and with
    /// [`io::ErrorKind::AddrInUse`] for a port already listened on or used by
    /// a TCP connection as its local port.
    pub fn listen(&self, port: u16) -> io::Result<TcpListener> {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot listen on port 0",
            ));
        }
        if state.listeners.iter().any(|listener| listener.port == port) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("port {port} is already listened on"),
            ));
        }
        let is_used = state.sockets.iter().any(|(_, socket)| {
            matches!(socket, AnySocket::Tcp(socket)
                if socket.local_endpoint().is_some_and(|local| local.port == port))
        });
        if is_used {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("port {port} is in use by a TCP connection"),
            ));
        }
        let mut listener = Listener {
            port,
            listening: vec![],
            handshakes: VecDeque::new(),
            ready: VecDeque::new(),
            waker: None,
        };
        listener.maintain(&mut state.sockets);
        state.listeners.push(listener);
        Ok(TcpListener {
            stack: self.clone(),
            port,
        })
    }
}

/// A port of the stack's address that accepts TCP connections. Dropping it
/// stops listening and resets the connections it has not handed out.
pub struct TcpListener {
    stack: Stack,
    port: u16,
}

impl TcpListener {
    /// Waits for the next established connection and returns it with the
    /// peer's address.
    pub async fn accept(&mut self) -> (TcpStream, SocketAddrV4) {
        let (handle, peer) = poll_fn(|cx| {
            let mut state = self.stack.state.borrow_mut();
            let state = &mut *state;
            let listener = listener(&mut state.listeners, self.port);
            while let Some(handle) = listener.ready.pop_front() {
                let socket = state.sockets.get::<tcp::Socket>(handle);
                // None once the connection is gone, reset before it is
                // accepted.
                if let Some(peer) = socket.remote_endpoint() {
                    // Room for another handshake.
                    listener.maintain(&mut state.sockets);
                    let IpAddress::Ipv4(ip) = peer.addr;
                    return Poll::Ready((handle, SocketAddrV4::new(ip, peer.port)));
                }
                state.sockets.remove(handle);
            }
            listener.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
        let stream = TcpStream(Rc::new(Socket {
            stack: self.stack.clone(),
            handle,
        }));
        (stream, peer)
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        let mut state = self.stack.state.borrow_mut();
        let state = &mut *state;
        let index = state
            .listeners
            .iter()
            .position(|listener| listener.port == self.port)
            .expect("a listener stays registered until its TcpListener is dropped");
        let listener = state.listeners.swap_remove(index);
        for handle in listener.listening {
            state.sockets.remove(handle);
        }
        for handle in listener.handshakes.into_iter().chain(listener.ready) {
            // The reset goes out on the next poll, and the socket is removed
            // after it.
            state.sockets.get_mut::<tcp::Socket>(handle).abort();
            state.closing.insert(handle, Closing::default());
        }
        self.stack.kick();
    }
}

/// The sockets of a [`TcpListener`], registered with the stack.
///
/// Between two calls of [`Listener::maintain`], at most one received packet is
/// processed, so at most one listening socket has taken a SYN. Maintenance
/// keeps every socket in exactly one of the three sets, at most
/// [`MAX_UNACCEPTED`] in `handshakes` and `ready` together, and at least one
/// listening socket unless `ready` alone holds that many.
pub(super) struct Listener {
    port: u16,
    /// Sockets in LISTEN.
    listening: Vec<SocketHandle>,
    /// Sockets in SYN-RECEIVED, in the order their SYNs arrived.
    handshakes: VecDeque<SocketHandle>,
    /// Established connections not accepted yet, oldest first.
    ready: VecDeque<SocketHandle>,
    /// Task waiting in [`TcpListener::accept`].
    waker: Option<Waker>,
}

impl Listener {
    /// Sorts the sockets by the states received packets moved them to, and
    /// sizes the listening pool.
    fn maintain(&mut self, sockets: &mut SocketSet<'static>) {
        let port = self.port;
        self.listening.retain_mut(|handle| {
            match sockets.get::<tcp::Socket>(*handle).state() {
                tcp::State::Listen => true,
                // smoltcp gives a SYN to the first socket that accepts it, and
                // a listening socket accepts any SYN, even one retransmitted
                // for a connection that another socket holds. That socket
                // would answer, and reject the connection's ACK.
                tcp::State::SynReceived if has_twin(sockets, *handle) => {
                    *handle = recycle(sockets, *handle, port);
                    true
                }
                _ => {
                    self.handshakes.push_back(*handle);
                    false
                }
            }
        });

        let mut is_ready = false;
        self.handshakes.retain(|&handle| {
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            match socket.state() {
                tcp::State::SynReceived => true,
                // A reset in SYN-RECEIVED returns the socket to LISTEN, but
                // keeps what it learned of the old peer, such as its RTT.
                tcp::State::Listen => {
                    self.listening.push(recycle(sockets, handle, port));
                    false
                }
                tcp::State::Established | tcp::State::CloseWait => {
                    // Replaces the handshake timeout, which would abort a
                    // connection that idles.
                    watch_peer(socket);
                    self.ready.push_back(handle);
                    is_ready = true;
                    false
                }
                // Timed out.
                tcp::State::Closed => {
                    sockets.remove(handle);
                    false
                }
                // Only closing a socket leads there, and nothing closes a
                // handshake; the handshake timeout would end it anyway.
                tcp::State::SynSent
                | tcp::State::FinWait1
                | tcp::State::FinWait2
                | tcp::State::Closing
                | tcp::State::LastAck
                | tcp::State::TimeWait => true,
            }
        });
        self.ready.retain(|&handle| {
            let is_gone = sockets.get::<tcp::Socket>(handle).state() == tcp::State::Closed;
            if is_gone {
                sockets.remove(handle);
            }
            !is_gone
        });
        if is_ready && let Some(waker) = self.waker.take() {
            waker.wake();
        }

        // Past the bound, the oldest handshake gives way to the SYN that took
        // the last listening socket, so that a flood of SYNs that are never
        // completed cannot lock out a peer that completes its handshake.
        while self.handshakes.len() + self.ready.len() > MAX_UNACCEPTED
            && let Some(oldest) = self.handshakes.pop_front()
        {
            let handle = recycle(sockets, oldest, port);
            self.listening.push(handle);
        }

        let unaccepted = self.handshakes.len() + self.ready.len();
        let wanted = if self.ready.len() >= MAX_UNACCEPTED {
            // Nothing to give way: SYNs are reset until accept makes room.
            0
        } else {
            (MAX_UNACCEPTED - unaccepted).clamp(1, LISTEN_POOL)
        };
        while self.listening.len() > wanted
            && let Some(handle) = self.listening.pop()
        {
            sockets.remove(handle);
        }
        while self.listening.len() < wanted {
            let mut socket = new_socket();
            socket.set_timeout(Some(HANDSHAKE_TIMEOUT));
            socket.listen(port).expect("listeners are never on port 0");
            self.listening.push(sockets.add(socket));
        }
    }
}

/// Runs [`Listener::maintain`] for each of `listeners`.
pub(super) fn maintain(listeners: &mut [Listener], sockets: &mut SocketSet<'static>) {
    for listener in listeners {
        listener.maintain(sockets);
    }
}

fn listener(listeners: &mut [Listener], port: u16) -> &mut Listener {
    listeners
        .iter_mut()
        .find(|listener| listener.port == port)
        .expect("a listener stays registered until its TcpListener is dropped")
}

/// Returns whether another socket still holds the connection that the socket
/// `handle` just took a SYN for, in any state but CLOSED and LISTEN: TIME-WAIT
/// included, since the stack keeps such a socket to acknowledge retransmitted
/// FINs.
fn has_twin(sockets: &SocketSet<'static>, handle: SocketHandle) -> bool {
    let socket = sockets.get::<tcp::Socket>(handle);
    let (local, remote) = (socket.local_endpoint(), socket.remote_endpoint());
    sockets.iter().any(|(other, socket)| {
        other != handle
            && matches!(socket, AnySocket::Tcp(socket)
                if !matches!(socket.state(), tcp::State::Closed | tcp::State::Listen)
                && socket.local_endpoint() == local
                && socket.remote_endpoint() == remote)
    })
}

/// Returns the socket `handle`, in or just out of a handshake, to listening on
/// `port` as a fresh socket, and returns its new handle. The buffers are kept,
/// but not the stack's state for the socket's slot, such as a wait for the old
/// peer's neighbor that would hold back the next answer.
///
/// The socket sends nothing: aborting alone would send a reset on the next
/// poll, but listening forgets the connection first. A peer it answered
/// already is reset only once its next segment finds no socket.
fn recycle(sockets: &mut SocketSet<'static>, handle: SocketHandle, port: u16) -> SocketHandle {
    let AnySocket::Tcp(mut socket) = sockets.remove(handle) else {
        unreachable!("listeners hold TCP sockets")
    };
    socket.abort();
    socket
        .listen(port)
        .expect("an aborted socket can listen, and listeners are never on port 0");
    sockets.add(socket)
}

fn new_socket() -> tcp::Socket<'static> {
    tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
        tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
    )
}

/// Makes an established connection probe its peer every [`KEEP_ALIVE`] while
/// it idles, and abort once the peer has sent nothing for [`PEER_TIMEOUT`].
fn watch_peer(socket: &mut tcp::Socket<'_>) {
    socket.set_timeout(Some(PEER_TIMEOUT));
    socket.set_keep_alive(Some(KEEP_ALIVE));
}

/// A connection over the stack. Its halves share the socket, which is closed
/// once both are dropped; shutting down the write half sends FIN.
///
/// Once established, the connection probes a peer that idles every
/// [`KEEP_ALIVE`], and is aborted once its peer has sent nothing for
/// [`PEER_TIMEOUT`].
pub struct TcpStream(Rc<Socket>);

impl TcpStream {
    /// Returns a future that resolves once the connection is closed: reset by
    /// the peer, timed out, or closed both ways. A read or write would fail or
    /// end by then, but nothing may be waiting on one, as when a relay waits
    /// on the other side after this one's input ended.
    ///
    /// It shares the socket's single read waker with the stream's reads, so
    /// it must be polled by the task that reads the stream.
    pub fn closed(&self) -> impl Future<Output = ()> + 'static {
        let socket = self.0.clone();
        poll_fn(move |cx| {
            socket.with(|socket| {
                // CLOSED or TIME-WAIT.
                if !socket.is_open() {
                    Poll::Ready(())
                } else {
                    // smoltcp wakes it on every change of state.
                    socket.register_recv_waker(cx.waker());
                    Poll::Pending
                }
            })
        })
    }

    /// Aborts the connection, as a peer that resets it.
    #[cfg(test)]
    pub fn abort(&self) {
        self.0.with(|socket| socket.abort());
        self.0.stack.kick();
    }
}

impl AsyncRead for TcpStream {
    async fn read<B: IoBufMut>(&mut self, mut buf: B) -> BufResult<usize, B> {
        let result = poll_fn(|cx| {
            let dst = buf.as_uninit();
            if dst.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if let Some(n) = self.0.read_tail(dst) {
                return Poll::Ready(Ok(n));
            }
            self.0.with(|socket| {
                let n = socket.recv(|data| {
                    let n = data.len().min(dst.len());
                    for (dst, &src) in dst.iter_mut().zip(&data[..n]) {
                        dst.write(src);
                    }
                    (n, n)
                });
                match n {
                    Ok(0) if socket.may_recv() => {
                        socket.register_recv_waker(cx.waker());
                        Poll::Pending
                    }
                    Ok(n) => Poll::Ready(Ok(n)),
                    // The peer closed its side: end of stream.
                    Err(tcp::RecvError::Finished) => Poll::Ready(Ok(0)),
                    Err(tcp::RecvError::InvalidState) => {
                        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
                    }
                }
            })
        })
        .await;
        if let Ok(n) = result {
            // SAFETY: the first `n` bytes were initialized above.
            unsafe { buf.set_len(n) };
            if n > 0 {
                // Freed receive window; let the stack advertise it.
                self.0.stack.kick();
            }
        }
        BufResult(result, buf)
    }
}

impl AsyncWrite for TcpStream {
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        let src = buf.as_init();
        let result = poll_fn(|cx| {
            if src.is_empty() {
                return Poll::Ready(Ok(0));
            }
            self.0.with(|socket| {
                if !socket.may_send() {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                match socket.send_slice(src) {
                    Ok(0) => {
                        socket.register_send_waker(cx.waker());
                        Poll::Pending
                    }
                    Ok(n) => Poll::Ready(Ok(n)),
                    Err(tcp::SendError::InvalidState) => {
                        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
                    }
                }
            })
        })
        .await;
        if matches!(result, Ok(n) if n > 0) {
            self.0.stack.kick();
        }
        BufResult(result, buf)
    }

    /// Returns at once: written bytes are already in the socket's buffer,
    /// which the stack sends on its own.
    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.0.with(|socket| socket.close());
        self.0.stack.kick();
        Ok(())
    }
}

impl Splittable for TcpStream {
    type ReadHalf = Self;
    type WriteHalf = Self;

    fn split(self) -> (Self, Self) {
        (Self(self.0.clone()), self)
    }
}

/// A socket in the stack's set, closed when dropped.
struct Socket {
    stack: Stack,
    handle: SocketHandle,
}

impl Socket {
    fn with<R>(&self, f: impl FnOnce(&mut tcp::Socket<'static>) -> R) -> R {
        let mut state = self.stack.state.borrow_mut();
        f(state.sockets.get_mut(self.handle))
    }

    /// Reads from the bytes [`save_tails`] saved, once the connection is in
    /// TIME-WAIT: none past them, as the peer's FIN came after them.
    fn read_tail(&self, dst: &mut [MaybeUninit<u8>]) -> Option<usize> {
        let mut state = self.stack.state.borrow_mut();
        let tail = state.tails.get_mut(&self.handle)?;
        let n = tail.len().min(dst.len());
        for (dst, src) in dst.iter_mut().zip(tail.drain(..n)) {
            dst.write(src);
        }
        Some(n)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.with(|socket| socket.close());
        let mut state = self.stack.state.borrow_mut();
        state.tails.remove(&self.handle);
        state.closing.insert(self.handle, Closing::default());
        drop(state);
        self.stack.kick();
    }
}

/// A socket whose stream is gone, kept until its connection is.
#[derive(Default)]
pub(super) struct Closing {
    /// When the connection is aborted unless it has closed or reached
    /// TIME-WAIT, set by the first [`reap`] after the close. smoltcp's own
    /// timeout counts from the peer's last packet, which may be long before
    /// the close, and would reset a peer that idled at once.
    deadline: Option<Instant>,
}

/// Removes closed sockets whose connection is gone, resets those that keep
/// receiving data nobody will read or outlive their deadline, and returns the
/// next deadline.
pub(super) fn reap(
    sockets: &mut SocketSet<'static>,
    closing: &mut HashMap<SocketHandle, Closing>,
    now: Instant,
) -> Option<Instant> {
    let mut next: Option<Instant> = None;
    closing.retain(|&handle, Closing { deadline }| {
        let deadline = *deadline.get_or_insert(now + CLOSE_TIMEOUT);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        match socket.state() {
            tcp::State::Closed => {
                sockets.remove(handle);
                return false;
            }
            tcp::State::TimeWait => socket.set_timeout(Some(TIME_WAIT_LIMIT)),
            // The reset goes out on the next poll, and the socket is removed
            // after it.
            _ if socket.recv_queue() > 0 || now >= deadline => socket.abort(),
            _ => next = Some(next.map_or(deadline, |next| next.min(deadline))),
        }
        true
    });
    next
}

/// Saves the unread bytes of connections in TIME-WAIT for their streams to
/// read: smoltcp discards a socket's buffers when TIME-WAIT ends, possibly
/// before the stream reads them, as when a relay waits on a slow target. Runs
/// before smoltcp sends, which is when TIME-WAIT ends.
pub(super) fn save_tails(
    sockets: &mut SocketSet<'static>,
    closing: &HashMap<SocketHandle, Closing>,
    tails: &mut HashMap<SocketHandle, Vec<u8>>,
) {
    for (handle, socket) in sockets.iter_mut() {
        let AnySocket::Tcp(socket) = socket else {
            continue;
        };
        if socket.state() != tcp::State::TimeWait
            || tails.contains_key(&handle)
            || closing.contains_key(&handle)
        {
            continue;
        }
        let mut tail = Vec::with_capacity(socket.recv_queue());
        let mut take = |data: &mut [u8]| {
            tail.extend_from_slice(data);
            (data.len(), data.len())
        };
        // The receive buffer is a ring: its bytes may come in two slices.
        while matches!(socket.recv(&mut take), Ok(1..)) {}
        tails.insert(handle, tail);
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, ops::RangeInclusive, pin::pin};

    use futures_util::FutureExt as _;
    use smoltcp::{
        time::Instant,
        wire::{EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, TcpPacket},
    };

    use super::*;
    use crate::stack::loopback::{ADDRESS, Loopback};

    const PORT: u16 = 2222;
    const PORTS: RangeInclusive<u16> = 50000..=50999;
    /// Local port of the first client, outside of [`PORTS`].
    const CLIENT_PORT: u16 = 40000;

    /// A detached stack run by hand on a loopback device, so that its own
    /// sockets act as the clients of its listeners.
    struct Lab {
        stack: Stack,
        device: Loopback,
        now: Instant,
    }

    impl Lab {
        /// Opens a lab that records every frame sent.
        fn new() -> Self {
            let mut device = Loopback::default();
            device.sent = Some(vec![]);
            Self {
                stack: Stack::detached(PORTS),
                device,
                now: Instant::ZERO,
            }
        }

        /// Opens a socket connecting from `local` to [`PORT`] on the stack.
        fn client(&self, local: u16) -> SocketHandle {
            let mut state = self.stack.state.borrow_mut();
            let state = &mut *state;
            let mut socket = new_socket();
            socket
                .connect(
                    state.iface.context(),
                    SocketAddrV4::new(ADDRESS, PORT),
                    local,
                )
                .unwrap();
            state.sockets.add(socket)
        }

        fn clients(&self, count: u16) -> Vec<SocketHandle> {
            (0..count).map(|i| self.client(CLIENT_PORT + i)).collect()
        }

        fn with<R>(&self, handle: SocketHandle, f: impl FnOnce(&mut tcp::Socket) -> R) -> R {
            f(self.stack.state.borrow_mut().sockets.get_mut(handle))
        }

        fn state_of(&self, handle: SocketHandle) -> tcp::State {
            self.with(handle, |socket| socket.state())
        }

        fn sockets(&self) -> usize {
            self.stack.state.borrow().sockets.iter().count()
        }

        /// Returns the flags `(syn, rst, ack)` of the segments the listening
        /// port sent since the last call.
        fn answers(&mut self) -> Vec<(bool, bool, bool)> {
            let sent = self.device.sent.replace(vec![]).unwrap_or_default();
            sent.iter()
                .filter_map(|frame| tcp_header(frame))
                .filter(|tcp| tcp.src_port() == PORT)
                .map(|tcp| (tcp.syn(), tcp.rst(), tcp.ack()))
                .collect()
        }

        /// Returns how many resets the listening port sent since the last call
        /// of [`Lab::answers`].
        fn resets(&mut self) -> usize {
            self.answers().iter().filter(|&&(_, rst, _)| rst).count()
        }

        /// Polls the stack, then lets `step` pass.
        fn poll(&mut self, step: Duration) {
            self.stack.poll_on(&mut self.device, self.now);
            self.now += step;
        }

        /// Polls the stack every `step` for `span`.
        fn run(&mut self, span: Duration, step: Duration) {
            let end = self.now + span;
            while self.now < end {
                self.poll(step);
            }
        }

        /// Polls the stack for long enough for handshakes, resets and closes
        /// between its own sockets to complete, but not for a SYN to be
        /// retransmitted.
        fn settle(&mut self) {
            self.run(Duration::from_millis(500), Duration::from_millis(10));
        }

        /// Polls the stack until every one of `clients` has its SYN on the
        /// wire, so that the next poll takes them all in.
        fn queue_syns(&mut self, clients: &[SocketHandle]) {
            for _ in 0..10 {
                if syns(&self.device) == clients.len() {
                    return;
                }
                self.poll(Duration::from_millis(1));
            }
            assert_eq!(syns(&self.device), clients.len());
        }

        /// Polls the stack until the listening port has answered a SYN.
        fn await_syn_ack(&mut self) {
            for _ in 0..10 {
                self.poll(Duration::from_millis(1));
                if self.answers().contains(&(true, false, true)) {
                    return;
                }
            }
            panic!("no SYN-ACK");
        }
    }

    /// Returns the TCP header of `frame`, if it carries one.
    fn tcp_header(frame: &[u8]) -> Option<TcpPacket<&[u8]>> {
        let frame = EthernetFrame::new_checked(frame).ok()?;
        if frame.ethertype() != EthernetProtocol::Ipv4 {
            return None;
        }
        let packet = Ipv4Packet::new_checked(frame.payload()).ok()?;
        if packet.next_header() != IpProtocol::Tcp {
            return None;
        }
        TcpPacket::new_checked(packet.payload()).ok()
    }

    fn is_syn(frame: &[u8]) -> bool {
        tcp_header(frame).is_some_and(|tcp| tcp.syn() && !tcp.ack())
    }

    /// Counts the SYNs without ACK on the device's wire.
    fn syns(device: &Loopback) -> usize {
        device.frames().filter(|frame| is_syn(frame)).count()
    }

    /// Returns a copy of the SYN on the wire from client port `port`.
    fn syn_from(device: &Loopback, port: u16) -> Vec<u8> {
        device
            .frames()
            .find(|frame| is_syn(frame) && tcp_header(frame).unwrap().src_port() == port)
            .expect("the SYN is on the wire")
            .to_vec()
    }

    /// Accepts every connection established on `listener`, returning the
    /// peers' ports.
    fn accept_all(listener: &mut TcpListener) -> (Vec<TcpStream>, HashSet<u16>) {
        let mut streams = vec![];
        let mut peers = HashSet::new();
        while let Some((stream, peer)) = listener.accept().now_or_never() {
            assert_eq!(*peer.ip(), ADDRESS);
            assert!(peers.insert(peer.port()), "{peer} accepted twice");
            streams.push(stream);
        }
        (streams, peers)
    }

    fn ports(range: std::ops::Range<u16>) -> HashSet<u16> {
        range.map(|i| CLIENT_PORT + i).collect()
    }

    #[test]
    fn a_burst_of_syns_beyond_the_pool_is_accepted_without_resets() {
        const CLIENTS: u16 = 4 * LISTEN_POOL as u16;
        let mut lab = Lab::new();
        let mut listener = lab.stack.listen(PORT).unwrap();
        let clients = lab.clients(CLIENTS);
        lab.queue_syns(&clients);
        lab.settle();

        assert_eq!(lab.resets(), 0);
        for (i, &client) in clients.iter().enumerate() {
            assert_eq!(lab.state_of(client), tcp::State::Established, "client {i}");
        }
        let (_streams, peers) = accept_all(&mut listener);
        assert_eq!(peers, ports(0..CLIENTS));
    }

    #[test]
    fn a_syn_flood_evicts_the_oldest_handshakes_but_no_established_connection() {
        const EVICTED: u16 = 8;
        const CLIENTS: u16 = MAX_UNACCEPTED as u16 + EVICTED;
        let mut lab = Lab::new();
        let mut listener = lab.stack.listen(PORT).unwrap();
        let clients = lab.clients(CLIENTS);
        lab.queue_syns(&clients);

        // One poll takes in every SYN: the oldest handshakes are forgotten
        // before they are answered, and nobody is reset.
        lab.settle();
        assert_eq!(lab.resets(), 0);
        let states: Vec<_> = clients.iter().map(|&c| lab.state_of(c)).collect();
        let (evicted, kept) = states.split_at(EVICTED.into());
        assert!(
            evicted.iter().all(|&s| s == tcp::State::SynSent),
            "{states:?}"
        );
        assert!(
            kept.iter().all(|&s| s == tcp::State::Established),
            "{states:?}"
        );

        // With every unaccepted connection established, nothing gives way.
        let late = lab.client(CLIENT_PORT + CLIENTS);
        lab.settle();
        assert_eq!(lab.state_of(late), tcp::State::Closed);
        assert!(
            clients[EVICTED.into()..]
                .iter()
                .all(|&c| lab.state_of(c) == tcp::State::Established)
        );

        let (_first, peers) = accept_all(&mut listener);
        assert_eq!(peers, ports(EVICTED..CLIENTS));
        // The evicted clients retransmit their SYNs.
        lab.run(Duration::from_secs(3), Duration::from_millis(10));
        assert!(
            clients
                .iter()
                .all(|&c| lab.state_of(c) == tcp::State::Established)
        );
        let (_second, peers) = accept_all(&mut listener);
        assert_eq!(peers, ports(0..EVICTED));
    }

    /// Returns a lab listening on [`PORT`], with a client whose SYN the
    /// listener took, a copy of that SYN, and a listening socket stored ahead
    /// of the handshake's, which smoltcp would offer the SYN to first.
    fn handshake_behind_a_listening_socket() -> (Lab, TcpListener, SocketHandle, Vec<u8>) {
        let mut lab = Lab::new();
        let slot = lab.stack.state.borrow_mut().sockets.add(new_socket());
        let listener = lab.stack.listen(PORT).unwrap();
        let client = lab.client(CLIENT_PORT);
        lab.queue_syns(&[client]);
        let syn = syn_from(&lab.device, CLIENT_PORT);
        lab.await_syn_ack();

        // As sockets come and go, a new listening socket takes the first free
        // slot.
        {
            let mut state = lab.stack.state.borrow_mut();
            let state = &mut *state;
            state.sockets.remove(slot);
            let listener = &mut state.listeners[0];
            state.sockets.remove(listener.listening.pop().unwrap());
            listener.maintain(&mut state.sockets);
            assert_eq!(listener.listening.last(), Some(&slot));
        }
        (lab, listener, client, syn)
    }

    #[test]
    fn a_retransmitted_syn_does_not_take_over_a_handshake_or_its_connection() {
        let (mut lab, mut listener, client, syn) = handshake_behind_a_listening_socket();
        lab.poll(Duration::from_millis(1));
        assert_eq!(lab.state_of(client), tcp::State::Established);

        // Ahead of the client's ACK.
        lab.device.inject(syn.clone());
        lab.settle();
        let answers = lab.answers();
        assert!(
            answers.iter().all(|&(syn, rst, _)| !syn && !rst),
            "{answers:?}"
        );
        assert_eq!(lab.state_of(client), tcp::State::Established);
        let (mut stream, peer) = listener.accept().now_or_never().unwrap();
        assert_eq!(peer.port(), CLIENT_PORT);

        // Once the connection is accepted, with data on its way.
        lab.with(client, |socket| socket.send_slice(b"data"))
            .unwrap();
        lab.poll(Duration::from_millis(1));
        lab.device.inject(syn);
        lab.settle();
        assert_eq!(lab.resets(), 0);
        assert_eq!(lab.state_of(client), tcp::State::Established);
        let BufResult(n, data) = stream.read(Vec::with_capacity(16)).now_or_never().unwrap();
        assert_eq!(n.unwrap(), 4);
        assert_eq!(data, b"data");
    }

    #[test]
    fn a_retransmitted_syn_does_not_take_over_a_connection_in_time_wait() {
        let (mut lab, mut listener, client, syn) = handshake_behind_a_listening_socket();
        lab.settle();
        let (stream, _) = listener.accept().now_or_never().unwrap();
        drop(stream);
        lab.settle();

        // The client's FIN takes the server to TIME-WAIT, but its ACK is lost.
        lab.with(client, |socket| socket.close());
        lab.poll(Duration::from_millis(1));
        let fin = lab
            .device
            .frames()
            .find(|frame| tcp_header(frame).is_some_and(|tcp| tcp.fin()))
            .expect("the client's FIN is on the wire")
            .to_vec();
        lab.device.is_cut = true;
        lab.poll(Duration::from_millis(1));
        assert_eq!(lab.state_of(client), tcp::State::LastAck);

        // A delayed SYN, then the retransmitted FIN: only an ACK may answer.
        lab.device.is_cut = false;
        lab.answers();
        lab.device.inject(fin);
        lab.device.inject(syn);
        lab.poll(Duration::from_millis(1));
        assert_eq!(lab.answers(), [(false, false, true)]);
        assert_eq!(lab.state_of(client), tcp::State::Closed);
    }

    #[test]
    fn a_handshake_without_its_last_ack_times_out() {
        let mut lab = Lab::new();
        let mut listener = lab.stack.listen(PORT).unwrap();
        let sockets = lab.sockets();
        let client = lab.client(CLIENT_PORT);
        lab.await_syn_ack();

        // The SYN-ACK is on the wire; the client's ACK and every later frame
        // are lost.
        lab.device.is_cut = true;
        let step = Duration::from_millis(100);
        lab.run(HANDSHAKE_TIMEOUT - step * 2, step);
        assert_eq!(lab.state_of(client), tcp::State::Established);
        assert_eq!(lab.resets(), 0);
        lab.run(step * 20, step);
        // The handshake is reset, and its socket gone.
        assert_eq!(lab.resets(), 1);
        assert_eq!(lab.sockets(), sockets + 1);
        assert!(listener.accept().now_or_never().is_none());

        lab.device.is_cut = false;
        let next = lab.client(CLIENT_PORT + 1);
        lab.settle();
        assert_eq!(lab.state_of(next), tcp::State::Established);
        let (_streams, peers) = accept_all(&mut listener);
        assert_eq!(peers, HashSet::from([CLIENT_PORT + 1]));
    }

    /// Returns a lab with a connection accepted from [`CLIENT_PORT`], and
    /// both ends of it.
    fn accepted() -> (Lab, TcpListener, SocketHandle, TcpStream) {
        let mut lab = Lab::new();
        let mut listener = lab.stack.listen(PORT).unwrap();
        let client = lab.client(CLIENT_PORT);
        lab.settle();
        let (stream, _) = listener.accept().now_or_never().unwrap();
        (lab, listener, client, stream)
    }

    /// Returns a lab with a connection from the stack to its own listener on
    /// [`PORT`], and both its streams: the outbound one, then the accepted
    /// one.
    fn connected() -> (Lab, TcpListener, TcpStream, TcpStream) {
        let mut lab = Lab::new();
        let mut listener = lab.stack.listen(PORT).unwrap();
        let stack = lab.stack.clone();
        let mut connect = pin!(stack.connect(SocketAddrV4::new(ADDRESS, PORT)));
        assert!(connect.as_mut().now_or_never().is_none());
        lab.settle();
        let outbound = connect.now_or_never().unwrap().unwrap();
        let (accepted, _) = listener.accept().now_or_never().unwrap();
        (lab, listener, outbound, accepted)
    }

    fn state(stream: &TcpStream) -> tcp::State {
        stream.0.with(|socket| socket.state())
    }

    #[test]
    fn idle_connections_live_on_while_their_peers_answer() {
        let (mut lab, _listener, outbound, accepted) = connected();
        lab.run(PEER_TIMEOUT * 3, Duration::from_secs(1));
        assert_eq!(state(&outbound), tcp::State::Established);
        assert_eq!(state(&accepted), tcp::State::Established);
    }

    #[test]
    fn connections_whose_peer_is_gone_are_aborted_both_ways() {
        let (mut lab, _listener, outbound, accepted) = connected();
        lab.device.is_cut = true;
        lab.run(PEER_TIMEOUT - KEEP_ALIVE, Duration::from_secs(1));
        assert_eq!(state(&outbound), tcp::State::Established);
        assert_eq!(state(&accepted), tcp::State::Established);
        lab.run(KEEP_ALIVE * 2, Duration::from_secs(1));
        assert_eq!(state(&outbound), tcp::State::Closed);
        assert_eq!(state(&accepted), tcp::State::Closed);
    }

    #[test]
    fn a_close_after_the_peer_idled_still_ends_in_a_fin() {
        let (mut lab, _listener, client, stream) = accepted();
        // The peer ends its side, then sends nothing for longer than a close
        // may take.
        lab.with(client, |socket| socket.close());
        lab.settle();
        lab.run(
            CLOSE_TIMEOUT + Duration::from_secs(10),
            Duration::from_secs(1),
        );
        assert_eq!(state(&stream), tcp::State::CloseWait);
        lab.answers();

        drop(stream);
        lab.settle();
        assert_eq!(lab.resets(), 0);
        assert_eq!(lab.state_of(client), tcp::State::TimeWait);
    }

    #[test]
    fn a_close_that_never_completes_is_aborted_after_the_close_timeout() {
        let (mut lab, _listener, _client, stream) = accepted();
        lab.device.is_cut = true;
        drop(stream);
        let step = Duration::from_secs(1);
        lab.run(CLOSE_TIMEOUT - step, step);
        assert_eq!(lab.stack.state.borrow().closing.len(), 1);
        lab.run(step * 3, step);
        assert!(lab.stack.state.borrow().closing.is_empty());
    }

    #[test]
    fn bytes_unread_when_time_wait_ends_are_still_read() {
        let (mut lab, _listener, client, mut stream) = accepted();
        // The stream's side closes first, so the peer's FIN leads to
        // TIME-WAIT, with bytes not read yet.
        stream.shutdown().now_or_never().unwrap().unwrap();
        lab.settle();
        lab.with(client, |socket| {
            socket.send_slice(b"tail").unwrap();
            socket.close();
        });
        lab.settle();
        assert_eq!(state(&stream), tcp::State::TimeWait);
        lab.run(Duration::from_secs(15), Duration::from_secs(1));
        assert_eq!(state(&stream), tcp::State::Closed);

        let BufResult(n, data) = stream.read(Vec::with_capacity(16)).now_or_never().unwrap();
        assert_eq!(n.unwrap(), 4);
        assert_eq!(data, b"tail");
        let BufResult(n, _) = stream.read(Vec::with_capacity(16)).now_or_never().unwrap();
        assert_eq!(n.unwrap(), 0);
    }

    #[test]
    fn closed_resolves_on_a_reset_but_not_on_a_half_close() {
        let (mut lab, _listener, client, stream) = accepted();
        let mut closed = pin!(stream.closed());
        lab.with(client, |socket| socket.close());
        lab.settle();
        assert_eq!(stream.0.with(|s| s.state()), tcp::State::CloseWait);
        assert!(closed.as_mut().now_or_never().is_none());
        lab.with(client, |socket| socket.abort());
        lab.settle();
        assert!(closed.now_or_never().is_some());
    }

    #[test]
    fn listen_rejects_a_port_listened_on() {
        let stack = Stack::detached(PORTS);
        let listener = stack.listen(PORT).unwrap();
        let error = stack.listen(PORT).err().expect("the port is listened on");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        drop(listener);
        stack.listen(PORT).unwrap();
        // Ports of the outbound range can be listened on too.
        stack.listen(*PORTS.start()).unwrap();
        stack.listen(*PORTS.end()).unwrap();
    }

    #[test]
    fn listen_rejects_a_port_an_outbound_connection_uses() {
        let stack = Stack::detached(50000..=50000);
        let addr = "192.0.2.1:443".parse().unwrap();
        let mut connect = Box::pin(stack.connect(addr));
        assert!(connect.as_mut().now_or_never().is_none());
        let error = stack.listen(50000).err().expect("the port is in use");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);

        drop(connect);
        stack.poll();
        stack.listen(50000).unwrap();
    }

    #[test]
    fn outbound_connections_skip_listened_ports() {
        let addr = "192.0.2.1:443".parse().unwrap();
        let stack = Stack::detached(50000..=50000);
        let _listener = stack.listen(50000).unwrap();
        assert_exhausted(&stack, addr);

        // Wherever the search starts, the connection takes the port nobody
        // listens on, and then none is left.
        let stack = Stack::detached(50000..=50001);
        let _listener = stack.listen(50000).unwrap();
        let mut connect = pin!(stack.connect(addr));
        assert!(connect.as_mut().now_or_never().is_none());
        assert_eq!(local_ports(&stack), [50001]);
        assert_exhausted(&stack, addr);
    }

    /// Returns the local ports of the stack's TCP sockets, in order.
    fn local_ports(stack: &Stack) -> Vec<u16> {
        let mut ports: Vec<_> = stack
            .state
            .borrow()
            .sockets
            .iter()
            .filter_map(|(_, socket)| match socket {
                AnySocket::Tcp(s) => s.local_endpoint().map(|local| local.port),
                _ => None,
            })
            .collect();
        ports.sort_unstable();
        ports
    }

    fn assert_exhausted(stack: &Stack, addr: SocketAddrV4) {
        let error = stack
            .connect(addr)
            .now_or_never()
            .expect("port exhaustion must fail immediately")
            .err()
            .expect("the port range is exhausted");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn concurrent_connects_skip_occupied_ports_after_wraparound() {
        let stack = Stack::detached(65534..=65535);
        let addr = "192.0.2.1:443".parse().unwrap();
        let mut first = pin!(stack.connect(addr));
        let mut second = Box::pin(stack.connect(addr));
        assert!(first.as_mut().now_or_never().is_none());
        assert!(second.as_mut().now_or_never().is_none());
        assert_exhausted(&stack, addr);
        let _dns = stack.bind_udp().expect("UDP has its own port space");

        // The next allocation starts at the first connection's port. Only
        // the second one is free once its pending connect is cancelled.
        drop(second);
        stack.poll();
        let mut replacement = pin!(stack.connect(addr));
        assert!(replacement.as_mut().now_or_never().is_none());
        assert_eq!(local_ports(&stack), [65534, 65535]);
        assert_exhausted(&stack, addr);
    }

    #[test]
    fn time_wait_holds_the_port_but_not_past_an_unresolvable_next_hop() {
        let stack = Stack::detached(50000..=50000);
        // A peer on the stack's own address, reached over a loopback device.
        let addr = SocketAddrV4::new(stack.state.borrow().address, 443);
        let buffer = || tcp::SocketBuffer::new(vec![0; 1024]);
        let mut peer = tcp::Socket::new(buffer(), buffer());
        peer.listen(addr.port()).unwrap();
        let peer = stack.state.borrow_mut().sockets.add(peer);
        let mut device = Loopback::default();
        let mut now = Instant::ZERO;
        let peer_state = || {
            stack
                .state
                .borrow()
                .sockets
                .get::<tcp::Socket>(peer)
                .state()
        };
        let mut drive_until = |expected, now: &mut Instant| {
            let deadline = *now + Duration::from_secs(3);
            while peer_state() != expected {
                assert!(*now < deadline, "peer did not reach {expected}");
                stack.poll_on(&mut device, *now);
                *now += Duration::from_millis(50);
            }
        };
        let mut connect = pin!(stack.connect(addr));
        assert!(connect.as_mut().now_or_never().is_none());
        drive_until(tcp::State::Established, &mut now);
        drop(connect.now_or_never().unwrap().unwrap());
        drive_until(tcp::State::CloseWait, &mut now);

        // The peer's FIN arrives after the neighbor cache is flushed, as on a
        // rebind, and nothing answers the stack's ARP requests.
        {
            let state = &mut *stack.state.borrow_mut();
            state.sockets.get_mut::<tcp::Socket>(peer).close();
            state
                .iface
                .poll_egress(now, &mut device, &mut state.sockets);
            state.iface.update_ip_addrs(|_| {});
        }
        device.is_cut = true;
        stack.poll_on(&mut device, now);
        let client = *stack.state.borrow().closing.keys().next().unwrap();
        assert_eq!(
            stack
                .state
                .borrow()
                .sockets
                .get::<tcp::Socket>(client)
                .state(),
            tcp::State::TimeWait
        );
        assert_exhausted(&stack, addr);

        let deadline = now + TIME_WAIT_LIMIT + Duration::from_secs(2);
        while !stack.state.borrow().closing.is_empty() {
            assert!(now < deadline, "TIME_WAIT outlived its limit");
            now += Duration::from_secs(1);
            stack.poll_on(&mut device, now);
        }
        assert!(stack.connect(addr).now_or_never().is_none());
    }
}
