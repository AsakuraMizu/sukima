//! Outbound connections: a name is looked up in the static table, then handed
//! to the resolver, and the transport connects to the address. Resolver and
//! transport are chosen independently, so each can be swapped for the host's
//! own to compare how the host's configuration affects them.

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
};

use compio::{
    buf::{BufResult, IoBuf, IoBufMut},
    io::{AsyncRead, AsyncWrite, util::Splittable},
    net::{self as kernel, ToSocketAddrsAsync as _},
};

use crate::{
    config::{self, Config},
    stack::{self, Net},
};

pub struct Network {
    hosts: HashMap<String, Ipv4Addr>,
    resolver: Resolver,
    transport: Transport,
}

enum Resolver {
    /// The configured DNS servers, queried over sukima's stack.
    Stack(Net),
    /// The host's resolver.
    System,
}

enum Transport {
    Stack(Net),
    /// The host's network stack.
    Kernel,
}

/// A connection over either transport.
pub enum Stream {
    Stack(stack::TcpStream),
    Kernel(kernel::TcpStream),
}

impl Network {
    /// `net` is sukima's stack, present whenever the config uses it.
    pub fn new(config: &Config, net: Option<&Net>) -> Self {
        let net = || {
            net.expect("sukima's stack runs when the config uses it")
                .clone()
        };
        Self {
            hosts: config.hosts.clone(),
            resolver: match config.resolver {
                config::Resolver::Sukima => Resolver::Stack(net()),
                config::Resolver::System => Resolver::System,
            },
            transport: match config.transport {
                config::Transport::Sukima => Transport::Stack(net()),
                config::Transport::Kernel => Transport::Kernel,
            },
        }
    }

    pub async fn connect(&self, host: &str, port: u16) -> io::Result<Stream> {
        let addr = SocketAddrV4::new(self.resolve(host).await?, port);
        match &self.transport {
            Transport::Stack(net) => net.connect(addr).await.map(Stream::Stack),
            Transport::Kernel => kernel::TcpStream::connect(addr).await.map(Stream::Kernel),
        }
    }

    async fn resolve(&self, host: &str) -> io::Result<Ipv4Addr> {
        if let Ok(addr) = host.parse() {
            return Ok(addr);
        }
        if let Some(&addr) = self.hosts.get(host) {
            return Ok(addr);
        }
        match &self.resolver {
            Resolver::Stack(net) => net.resolve(host).await,
            Resolver::System => (host, 0)
                .to_socket_addrs_async()
                .await?
                .find_map(|addr| match addr {
                    SocketAddr::V4(addr) => Some(*addr.ip()),
                    SocketAddr::V6(_) => None,
                })
                .ok_or_else(|| io::Error::other(format!("resolve {host}: no IPv4 address"))),
        }
    }
}

impl AsyncRead for Stream {
    async fn read<B: IoBufMut>(&mut self, buf: B) -> BufResult<usize, B> {
        match self {
            Self::Stack(s) => s.read(buf).await,
            Self::Kernel(s) => s.read(buf).await,
        }
    }
}

impl AsyncWrite for Stream {
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        match self {
            Self::Stack(s) => s.write(buf).await,
            Self::Kernel(s) => s.write(buf).await,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stack(s) => s.flush().await,
            Self::Kernel(s) => s.flush().await,
        }
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        match self {
            Self::Stack(s) => s.shutdown().await,
            Self::Kernel(s) => s.shutdown().await,
        }
    }
}

impl Splittable for Stream {
    type ReadHalf = Self;
    type WriteHalf = Self;

    fn split(self) -> (Self, Self) {
        match self {
            Self::Stack(s) => {
                let (r, w) = s.split();
                (Self::Stack(r), Self::Stack(w))
            }
            Self::Kernel(s) => {
                let (r, w) = s.split();
                (Self::Kernel(r), Self::Kernel(w))
            }
        }
    }
}
