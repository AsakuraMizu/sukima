//! TCP connections over the stack: opening them, their byte streams, and
//! removing them once closed.

use std::{future::poll_fn, io, net::SocketAddrV4, ops::RangeInclusive, rc::Rc, task::Poll};

use compio::{
    buf::{BufResult, IoBuf, IoBufMut},
    io::{AsyncRead, AsyncWrite, util::Splittable},
};
use smoltcp::{iface::SocketHandle, socket::tcp, time::Duration};

use super::{Stack, State};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a closed connection may linger in FIN states before it is aborted.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
const BUFFER_SIZE: usize = 64 * 1024;
/// Local ports of outbound connections: the dynamic port range of RFC 6335.
const PORTS: RangeInclusive<u16> = 49152..=65535;

impl Stack {
    /// Opens a TCP connection to `addr`.
    pub async fn connect(&self, addr: SocketAddrV4) -> io::Result<TcpStream> {
        let handle = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
                tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
            );
            socket.set_timeout(Some(CONNECT_TIMEOUT));
            let local = state.next_port;
            state.next_port = if local == *PORTS.end() {
                *PORTS.start()
            } else {
                local + 1
            };
            socket
                .connect(state.iface.context(), addr, local)
                .map_err(io::Error::other)?;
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
                    Poll::Ready(Err(if start.elapsed() >= CONNECT_TIMEOUT.into() {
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
            socket.set_timeout(Some(CLOSE_TIMEOUT));
        });
        self.stack.state.borrow_mut().closing.push(self.handle);
        self.stack.kick();
    }
}

/// Returns the local port the first outbound connection uses, picked from
/// [`PORTS`] by `seed`.
pub(super) fn first_port(seed: u64) -> u16 {
    let len = u64::from(PORTS.end() - PORTS.start()) + 1;
    PORTS.start() + (seed % len) as u16
}

/// Removes closed sockets whose connection is gone, and resets those that keep
/// receiving data nobody will read.
pub(super) fn reap(state: &mut State) {
    state.closing.retain(|&handle| {
        let socket = state.sockets.get_mut::<tcp::Socket>(handle);
        let is_gone = matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait);
        if is_gone {
            state.sockets.remove(handle);
        } else if socket.recv_queue() > 0 {
            // The reset goes out on the next poll, and the socket is removed
            // after it.
            socket.abort();
        }
        !is_gone
    });
}
