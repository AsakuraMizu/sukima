//! TCP connections over the stack: opening them, the byte stream hyper reads
//! and writes, and removing them once closed.

use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use smoltcp::{iface::SocketHandle, socket::tcp, time::Duration, wire::IpAddress};

use super::{Net, Stack};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a closed connection may linger in FIN states before it is aborted.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
const BUFFER: usize = 64 * 1024;

impl Net {
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let addr = self.resolve(host).await?;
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
                .connect(stack.iface.context(), (IpAddress::Ipv4(addr), port), local)
                .map_err(io::Error::other)?;
            stack.sockets.add(socket)
        };
        self.kick();
        let start = std::time::Instant::now();
        // Dropping the stream on failure closes the socket.
        let stream = TcpStream {
            net: self.clone(),
            handle,
        };
        poll_fn(|cx| {
            stream.with(|socket| match socket.state() {
                tcp::State::Established => {
                    socket.set_timeout(None);
                    Poll::Ready(Ok(()))
                }
                tcp::State::Closed => {
                    Poll::Ready(Err(if start.elapsed() >= CONNECT_TIMEOUT.into() {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("connect to {addr}:{port} timed out"),
                        )
                    } else {
                        io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("connect to {addr}:{port} refused"),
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

pub struct TcpStream {
    net: Net,
    handle: SocketHandle,
}

impl TcpStream {
    fn with<R>(&self, f: impl FnOnce(&mut tcp::Socket<'static>) -> R) -> R {
        let mut stack = self.net.stack.borrow_mut();
        f(stack.sockets.get_mut(self.handle))
    }
}

impl hyper::rt::Read for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let read = self.with(|socket| -> Poll<io::Result<usize>> {
            // SAFETY: only initialized bytes are written into the cursor's
            // unfilled part, and only that many are advanced below.
            let unfilled = unsafe { buf.as_mut() };
            let n = socket.recv(|data| {
                let n = data.len().min(unfilled.len());
                for (dst, &src) in unfilled.iter_mut().zip(&data[..n]) {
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
        });
        let Poll::Ready(n) = read? else {
            return Poll::Pending;
        };
        if n > 0 {
            // SAFETY: `n` bytes were initialized above.
            unsafe { buf.advance(n) };
            // Freed receive window; let the stack advertise it.
            self.net.kick();
        }
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = self.with(|socket| {
            if !socket.may_send() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            match socket.send_slice(buf) {
                Ok(0) => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                Ok(n) => Poll::Ready(Ok(n)),
                Err(tcp::SendError::InvalidState) => {
                    Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
                }
            }
        });
        if let Poll::Ready(Ok(_)) = written {
            self.net.kick();
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(|socket| socket.close());
        self.net.kick();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        self.with(|socket| {
            socket.close();
            socket.set_timeout(Some(CLOSE_TIMEOUT));
        });
        self.net.stack.borrow_mut().closing.push(self.handle);
        self.net.kick();
    }
}
