//! TCP connections over the stack: opening them, their byte streams, and
//! removing them once closed.

use std::{future::poll_fn, io, net::SocketAddrV4, rc::Rc, task::Poll};

use compio::{
    buf::{BufResult, IoBuf, IoBufMut},
    io::{AsyncRead, AsyncWrite, util::Splittable},
};
use smoltcp::{
    iface::SocketHandle,
    socket::{Socket as AnySocket, tcp},
    time::Duration,
};

use super::{Stack, State};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a closed connection may linger in FIN states before it is aborted.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
const BUFFER_SIZE: usize = 64 * 1024;

impl Stack {
    /// Opens a TCP connection to `addr`.
    ///
    /// Returns [`io::ErrorKind::AddrInUse`] if all local TCP ports are taken,
    /// including those still in `TIME_WAIT`.
    pub async fn connect(&self, addr: SocketAddrV4) -> io::Result<TcpStream> {
        let handle = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let local = state
                .free_port(state.next_tcp_port, |socket| match socket {
                    AnySocket::Tcp(s) => s.local_endpoint().map(|endpoint| endpoint.port),
                    _ => None,
                })
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrInUse, "every local TCP port is in use")
                })?;
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
                tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
            );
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
                    socket.set_timeout(None);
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
}

/// A connection over the stack. Its halves share the socket, which is closed
/// once both are dropped; shutting down the write half sends FIN.
pub struct TcpStream(Rc<Socket>);

impl AsyncRead for TcpStream {
    async fn read<B: IoBufMut>(&mut self, mut buf: B) -> BufResult<usize, B> {
        let result = poll_fn(|cx| {
            let dst = buf.as_uninit();
            if dst.is_empty() {
                return Poll::Ready(Ok(0));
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
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.with(|socket| {
            socket.close();
            if socket.is_open() {
                socket.set_timeout(Some(CLOSE_TIMEOUT));
            }
        });
        self.stack.state.borrow_mut().closing.push(self.handle);
        self.stack.kick();
    }
}

/// Removes closed sockets whose connection is gone, and resets those that keep
/// receiving data nobody will read.
pub(super) fn reap(state: &mut State) {
    state.closing.retain(|&handle| {
        let socket = state.sockets.get_mut::<tcp::Socket>(handle);
        if socket.state() == tcp::State::Closed {
            state.sockets.remove(handle);
            return false;
        }
        if socket.state() == tcp::State::TimeWait {
            // A retransmitted FIN restarts TIME_WAIT, not the generic FIN
            // timeout. Only smoltcp's TIME_WAIT timer may retire this tuple.
            if socket.timeout().is_some() {
                socket.set_timeout(None);
            }
        } else if socket.recv_queue() > 0 {
            // The reset goes out on the next poll, and the socket is removed
            // after it.
            socket.abort();
        }
        true
    });
}

#[cfg(test)]
mod tests {
    use std::pin::pin;

    use futures_util::FutureExt as _;
    use smoltcp::{
        phy::{Device as _, Loopback, Medium, RxToken as _, TxToken as _},
        time::Instant,
    };

    use super::*;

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
        let mut ports: Vec<_> = stack
            .state
            .borrow()
            .sockets
            .iter()
            .filter_map(|(_, socket)| match socket {
                AnySocket::Tcp(s) => Some(s.local_endpoint().unwrap().port),
                _ => None,
            })
            .collect();
        ports.sort_unstable();
        assert_eq!(ports, [65534, 65535]);
        assert_exhausted(&stack, addr);
    }

    #[test]
    fn active_close_holds_the_port_until_time_wait_expires() {
        for drop_before_fin in [true, false] {
            check_active_close(drop_before_fin);
        }
    }

    fn check_active_close(drop_before_fin: bool) {
        let stack = Stack::detached(50000..=50000);
        let addr = SocketAddrV4::new(stack.state.borrow().address, 443);
        let buffer = || tcp::SocketBuffer::new(vec![0; 1024]);
        let mut peer = tcp::Socket::new(buffer(), buffer());
        peer.listen(addr.port()).unwrap();
        let peer = stack.state.borrow_mut().sockets.add(peer);

        // Drive a real handshake and FIN exchange entirely in memory.
        let mut device = Loopback::new(Medium::Ethernet);
        let mut now = Instant::ZERO;
        let drive_until = |expected, now: &mut Instant, device: &mut Loopback| {
            let state = &mut *stack.state.borrow_mut();
            let deadline = *now + Duration::from_secs(3);
            while state.sockets.get::<tcp::Socket>(peer).state() != expected {
                assert!(*now < deadline, "peer did not reach {expected}");
                state.iface.poll(*now, device, &mut state.sockets);
                reap(state);
                *now += Duration::from_millis(50);
            }
        };
        let mut connect = pin!(stack.connect(addr));
        assert!(connect.as_mut().now_or_never().is_none());
        drive_until(tcp::State::Established, &mut now, &mut device);
        let mut stream = connect.now_or_never().unwrap().unwrap();
        let client = stream.0.handle;
        {
            let state = stack.state.borrow();
            assert!(crate::stack::has_work(&state.sockets, &state.pending_udp));
        }
        assert_exhausted(&stack, addr);
        let stream = if drop_before_fin {
            drop(stream);
            None
        } else {
            stream.shutdown().now_or_never().unwrap().unwrap();
            Some(stream)
        };
        drive_until(tcp::State::CloseWait, &mut now, &mut device);
        // Save the peer's FIN so we can replay it after the handshake.
        let fin = {
            let state = &mut *stack.state.borrow_mut();
            state.sockets.get_mut::<tcp::Socket>(peer).close();
            state.iface.poll(now, &mut device, &mut state.sockets);
            let (rx, tx) = device.receive(now).unwrap();
            let fin = rx.consume(<[u8]>::to_vec);
            tx.consume(fin.len(), |bytes| bytes.copy_from_slice(&fin));
            fin
        };
        drive_until(tcp::State::Closed, &mut now, &mut device);
        drop(stream);
        assert_exhausted(&stack, addr);

        {
            let state = &mut *stack.state.borrow_mut();
            let socket = state.sockets.get::<tcp::Socket>(client);
            assert_eq!(socket.state(), tcp::State::TimeWait);
            assert_eq!(socket.timeout(), None);
            assert!(!crate::stack::has_work(&state.sockets, &state.pending_udp));
            // Extend TIME_WAIT beyond the 30 s FIN timeout. Discard the ACKs
            // instead of looping them back to the already closed peer.
            for _ in 0..4 {
                now += Duration::from_secs(8);
                device
                    .transmit(now)
                    .unwrap()
                    .consume(fin.len(), |bytes| bytes.copy_from_slice(&fin));
                state
                    .iface
                    .poll_ingress_single(now, &mut device, &mut state.sockets);
                state
                    .iface
                    .poll_egress(now, &mut device, &mut state.sockets);
                assert_eq!(
                    state.sockets.get::<tcp::Socket>(client).state(),
                    tcp::State::TimeWait
                );
                while device.receive(now).is_some() {}
            }
        }
        assert_exhausted(&stack, addr);
        {
            let state = &mut *stack.state.borrow_mut();
            let expiry = state.iface.poll_at(now, &state.sockets).unwrap();
            assert!(expiry > now);
            state.iface.poll(expiry, &mut device, &mut state.sockets);
            reap(state);
        }
        assert!(stack.connect(addr).now_or_never().is_none());
    }
}
