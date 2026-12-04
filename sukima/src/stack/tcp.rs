//! TCP connections over the stack: opening them, their byte streams, and
//! removing them once closed.

use std::{future::poll_fn, io, net::SocketAddrV4, rc::Rc, task::Poll};

use compio::{
    buf::{BufResult, IoBuf, IoBufMut},
    io::{AsyncRead, AsyncWrite, util::Splittable},
};
use smoltcp::{iface::SocketHandle, socket::tcp, time::Duration};

use super::{Net, Stack};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a closed connection may linger in FIN states before it is aborted.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
const BUFFER: usize = 64 * 1024;

impl Net {
    pub async fn connect(&self, addr: SocketAddrV4) -> io::Result<TcpStream> {
        let handle = {
            let mut stack = self.stack.borrow_mut();
            let stack = &mut *stack;
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; BUFFER]),
                tcp::SocketBuffer::new(vec![0; BUFFER]),
            );
            socket.set_timeout(Some(CONNECT_TIMEOUT));
            let local = stack.next_port;
            stack.next_port = if local == u16::MAX { 49152 } else { local + 1 };
            socket
                .connect(stack.iface.context(), addr, local)
                .map_err(io::Error::other)?;
            stack.sockets.add(socket)
        };
        self.kick();
        let start = std::time::Instant::now();
        // Dropping the stream on failure closes the socket.
        let stream = TcpStream(Rc::new(Socket {
            net: self.clone(),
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

/// Removes closed sockets whose connection is gone, and resets those that keep
/// receiving data nobody will read.
pub(super) fn reap(stack: &mut Stack) {
    stack.closing.retain(|&handle| {
        let socket = stack.sockets.get_mut::<tcp::Socket>(handle);
        let gone = matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait);
        if gone {
            stack.sockets.remove(handle);
        } else if socket.recv_queue() > 0 {
            // The reset goes out on the next poll, and the socket is removed
            // after it.
            socket.abort();
        }
        !gone
    });
}

/// A connection over the stack. Its halves share the socket, which is closed
/// once both are dropped; shutting down the write half sends FIN.
pub struct TcpStream(Rc<Socket>);

struct Socket {
    net: Net,
    handle: SocketHandle,
}

impl Socket {
    fn with<R>(&self, f: impl FnOnce(&mut tcp::Socket<'static>) -> R) -> R {
        let mut stack = self.net.stack.borrow_mut();
        f(stack.sockets.get_mut(self.handle))
    }
}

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
                self.0.net.kick();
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
            self.0.net.kick();
        }
        BufResult(result, buf)
    }

    /// Written bytes are already in the socket's buffer, which the stack sends
    /// on its own.
    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.0.with(|socket| socket.close());
        self.0.net.kick();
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

impl Drop for Socket {
    fn drop(&mut self) {
        self.with(|socket| {
            socket.close();
            socket.set_timeout(Some(CLOSE_TIMEOUT));
        });
        self.net.stack.borrow_mut().closing.push(self.handle);
        self.net.kick();
    }
}
