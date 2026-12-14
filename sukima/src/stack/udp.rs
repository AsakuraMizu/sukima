//! UDP sockets over the stack, each bound to a free local port of the stack's
//! range until it is dropped.

use std::{
    future::poll_fn,
    hash::{BuildHasher as _, RandomState},
    io,
    net::SocketAddrV4,
    ops::RangeInclusive,
    task::Poll,
};

use compio::buf::{BufResult, IoBuf, IoBufMut};
use smoltcp::{
    iface::{SocketHandle, SocketSet},
    socket::{Socket as AnySocket, udp},
    wire::IpAddress,
};

use super::Stack;

/// Datagrams each direction of a socket may queue.
const PACKETS: usize = 8;
/// Bytes each direction of a socket may queue.
const BUFFER_SIZE: usize = 8 * 1024;

impl Stack {
    /// Opens a UDP socket on a free local port of the stack's range.
    ///
    /// Fails with [`io::ErrorKind::AddrInUse`] when every port of the range is
    /// taken by another UDP socket.
    pub fn bind_udp(&self) -> io::Result<UdpSocket> {
        let mut state = self.state.borrow_mut();
        let port = free_port(&state.sockets, &state.ports).ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrInUse, "every local UDP port is in use")
        })?;
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket
            .bind(port)
            .expect("the stack's port range excludes port 0");
        let handle = state.sockets.add(socket);
        Ok(UdpSocket {
            stack: self.clone(),
            handle,
        })
    }
}

/// A UDP socket over the stack. Dropping it removes it from the stack at once,
/// discarding queued datagrams and freeing its port.
pub struct UdpSocket {
    stack: Stack,
    handle: SocketHandle,
}

impl UdpSocket {
    /// Queues `buf` as one datagram to `to`, waiting while the send queue is
    /// full.
    pub async fn send_to<T: IoBuf>(&self, buf: T, to: SocketAddrV4) -> BufResult<usize, T> {
        let data = buf.as_init();
        let result = poll_fn(|cx| {
            self.with(|socket| {
                if data.len() > socket.payload_send_capacity() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "datagram exceeds the send buffer",
                    )));
                }
                match socket.send_slice(data, to) {
                    Ok(()) => Poll::Ready(Ok(data.len())),
                    Err(udp::SendError::BufferFull) => {
                        socket.register_send_waker(cx.waker());
                        Poll::Pending
                    }
                    Err(e @ udp::SendError::Unaddressable) => {
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, e)))
                    }
                }
            })
        })
        .await;
        if result.is_ok() {
            self.stack.kick();
        }
        BufResult(result, buf)
    }

    /// Receives one datagram into `buf`, truncated to its capacity, and
    /// returns the length written and the sender.
    pub async fn recv_from<B: IoBufMut>(&self, mut buf: B) -> BufResult<(usize, SocketAddrV4), B> {
        let (n, from) = poll_fn(|cx| {
            let dst = buf.as_uninit();
            self.with(|socket| match socket.recv() {
                Ok((data, meta)) => {
                    let n = data.len().min(dst.len());
                    for (dst, &src) in dst.iter_mut().zip(&data[..n]) {
                        dst.write(src);
                    }
                    let IpAddress::Ipv4(ip) = meta.endpoint.addr;
                    Poll::Ready((n, SocketAddrV4::new(ip, meta.endpoint.port)))
                }
                Err(_) => {
                    socket.register_recv_waker(cx.waker());
                    Poll::Pending
                }
            })
        })
        .await;
        // SAFETY: the first `n` bytes were initialized above.
        unsafe { buf.set_len(n) };
        BufResult(Ok((n, from)), buf)
    }

    fn with<R>(&self, f: impl FnOnce(&mut udp::Socket<'static>) -> R) -> R {
        f(self.stack.state.borrow_mut().sockets.get_mut(self.handle))
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        self.stack.state.borrow_mut().sockets.remove(self.handle);
    }
}

fn buffer() -> udp::PacketBuffer<'static> {
    udp::PacketBuffer::new(
        vec![udp::PacketMetadata::EMPTY; PACKETS],
        vec![0; BUFFER_SIZE],
    )
}

/// Returns a port of `ports` that no UDP socket in `sockets` is bound to,
/// searching from a random one.
fn free_port(sockets: &SocketSet<'_>, ports: &RangeInclusive<u16>) -> Option<u16> {
    let used: Vec<u16> = sockets
        .iter()
        .filter_map(|(_, socket)| match socket {
            AnySocket::Udp(socket) => Some(socket.endpoint().port),
            _ => None,
        })
        .collect();
    let len = u32::from(ports.end() - ports.start()) + 1;
    let first = (RandomState::new().hash_one(()) % u64::from(len)) as u32;
    (0..len)
        .map(|i| ports.start() + ((first + i) % len) as u16)
        .find(|port| !used.contains(port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(socket: &UdpSocket) -> u16 {
        socket.with(|socket| socket.endpoint().port)
    }

    #[test]
    fn tiny_range_gives_distinct_ports_until_exhausted() {
        let stack = Stack::detached(50000..=50001);
        let a = stack.bind_udp().unwrap();
        let b = stack.bind_udp().unwrap();
        let mut ports = [port(&a), port(&b)];
        ports.sort_unstable();
        assert_eq!(ports, [50000, 50001]);
        let e = stack.bind_udp().err().expect("the range is exhausted");
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);

        let freed = port(&a);
        drop(a);
        let c = stack.bind_udp().unwrap();
        assert_eq!(port(&c), freed);
        drop((b, c));
        assert_eq!(stack.state.borrow().sockets.iter().count(), 0);
    }
}
