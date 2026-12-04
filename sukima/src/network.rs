//! Outbound connections: a name is looked up in the static table, then handed
//! to the resolver, and the transport connects to the address. Resolver and
//! transport are chosen independently, so each can be swapped for the host's
//! own to compare how the host's configuration affects them.

use std::{
    collections::HashMap,
    future, io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
};

use compio::{
    buf::{BufResult, IoBuf, IoBufMut},
    io::{AsyncRead, AsyncWrite, util::Splittable},
    net::{self as kernel, ToSocketAddrsAsync as _},
};

use crate::{
    config::{self, Config},
    stack::{self, Stack},
    xdp,
};

pub struct Network {
    hosts: HashMap<String, Ipv4Addr>,
    resolver: Resolver,
    transport: Transport,
    /// sukima's stack and the XDP program feeding it, when the resolver or the
    /// transport uses them.
    sukima: Option<(Stack, xdp::Program)>,
}

impl Network {
    /// Builds the network the config describes, starting sukima's stack if
    /// the resolver or the transport uses it.
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        let sukima = (config.resolver == config::Resolver::Sukima
            || config.transport == config::Transport::Sukima)
            .then(|| Stack::start(config))
            .transpose()?;
        let stack = || {
            let (stack, _) = sukima.as_ref().expect("started above when used");
            stack.clone()
        };
        Ok(Self {
            hosts: config.hosts.clone(),
            resolver: match config.resolver {
                config::Resolver::Sukima => Resolver::Sukima(stack()),
                config::Resolver::System => Resolver::System,
            },
            transport: match config.transport {
                config::Transport::Sukima => Transport::Sukima(stack()),
                config::Transport::Kernel => Transport::Kernel,
            },
            sukima,
        })
    }

    /// Runs sukima's stack if the network uses it. Returns only on error.
    pub async fn drive(&self) -> io::Result<()> {
        match &self.sukima {
            Some((stack, _)) => stack.drive().await,
            None => future::pending().await,
        }
    }

    /// Opens a TCP connection to `port` on `host`, a name or an IPv4 address.
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<Stream> {
        let addr = SocketAddrV4::new(self.resolve(host).await?, port);
        match &self.transport {
            Transport::Sukima(stack) => stack.connect(addr).await.map(Stream::Sukima),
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
            Resolver::Sukima(stack) => stack.resolve(host).await,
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

enum Resolver {
    /// The configured DNS servers, queried over sukima's stack.
    Sukima(Stack),
    /// The host's resolver.
    System,
}

enum Transport {
    Sukima(Stack),
    /// The host's network stack.
    Kernel,
}

/// A connection over either transport.
pub enum Stream {
    Sukima(stack::TcpStream),
    Kernel(kernel::TcpStream),
}

impl AsyncRead for Stream {
    async fn read<B: IoBufMut>(&mut self, buf: B) -> BufResult<usize, B> {
        match self {
            Self::Sukima(s) => s.read(buf).await,
            Self::Kernel(s) => s.read(buf).await,
        }
    }
}

impl AsyncWrite for Stream {
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        match self {
            Self::Sukima(s) => s.write(buf).await,
            Self::Kernel(s) => s.write(buf).await,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Sukima(s) => s.flush().await,
            Self::Kernel(s) => s.flush().await,
        }
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        match self {
            Self::Sukima(s) => s.shutdown().await,
            Self::Kernel(s) => s.shutdown().await,
        }
    }
}

impl Splittable for Stream {
    type ReadHalf = Self;
    type WriteHalf = Self;

    fn split(self) -> (Self, Self) {
        match self {
            Self::Sukima(s) => {
                let (r, w) = s.split();
                (Self::Sukima(r), Self::Sukima(w))
            }
            Self::Kernel(s) => {
                let (r, w) = s.split();
                (Self::Kernel(r), Self::Kernel(w))
            }
        }
    }
}
