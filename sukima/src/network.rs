//! Outbound connections: a name is looked up in the static table, then handed
//! to the resolver, and the transport connects to the address. Resolver and
//! transport are chosen independently, so each can be swapped for the host's
//! own to compare how the host's configuration affects them.
//!
//! Forwarded ports always listen on sukima's own stack, whatever the
//! transport: the comparison switches replace outbound connections only.

mod netns;

use std::{
    cell::RefCell,
    collections::HashMap,
    future, io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};

use anyhow::Context as _;
use compio::{
    buf::{BufResult, IoBuf, IoBufMut},
    io::{AsyncRead, AsyncWrite, util::Splittable},
    net::{self as kernel, ToSocketAddrsAsync as _},
};
use socket2::{Domain, Protocol, Socket, Type};
use tracing::{debug, warn};

use crate::{
    config::{self, Config},
    dns,
    stack::{self, Stack},
};

/// SO_BINDTODEVICE accepts ordinary interfaces too. Ask the kernel for the
/// link kind before accepting a device as a VRF master.
fn check_vrf(name: &str) -> anyhow::Result<()> {
    use netlink_packet_core::{NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
    use netlink_packet_route::{
        RouteNetlinkMessage,
        link::{InfoKind, LinkAttribute, LinkInfo, LinkMessage},
    };
    use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};

    anyhow::ensure!(
        !name.is_empty() && !name.as_bytes().contains(&0) && name.len() < libc::IFNAMSIZ,
        "invalid VRF device name"
    );
    let mut link = LinkMessage::default();
    link.attributes.push(LinkAttribute::IfName(name.to_owned()));
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetLink(link));
    request.header.flags = NLM_F_REQUEST;
    request.finalize();
    let mut buf = vec![0; request.buffer_len()];
    request.serialize(&mut buf);
    let socket = Socket::new(NETLINK_ROUTE)?;
    socket.send_to(&buf, &SocketAddr::new(0, 0), 0)?;
    let (reply, sender) = socket.recv_from_full()?;
    anyhow::ensure!(sender.port_number() == 0, "unexpected netlink sender");
    let link = match NetlinkMessage::<RouteNetlinkMessage>::deserialize(&reply)?.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) => link,
        NetlinkPayload::Error(error) => return Err(error.to_io().into()),
        _ => anyhow::bail!("unexpected response to RTM_GETLINK"),
    };
    let is_vrf = link.attributes.iter().any(|attr| {
        matches!(attr, LinkAttribute::LinkInfo(info) if info.contains(&LinkInfo::Kind(InfoKind::Vrf)))
    });
    anyhow::ensure!(is_vrf, "{name} is not a VRF master");
    Ok(())
}

/// Bounds on how long a resolved address is reused, whatever TTL its answer
/// carries.
const MIN_TTL: Duration = Duration::from_secs(5);
const MAX_TTL: Duration = Duration::from_secs(60 * 60);
/// How long a stale address keeps being used before its name is queried
/// again, once a query for it is under way or has failed.
const STALE_RETRY: Duration = Duration::from_secs(30);
/// Names the cache holds at most.
const CACHE_CAPACITY: usize = 256;

pub struct Network {
    hosts: HashMap<String, Ipv4Addr>,
    resolver: Resolver,
    transport: Transport,
    /// sukima's stack, when the resolver, the transport or a forwarded port
    /// uses it.
    sukima: Option<Stack>,
}

impl Network {
    /// Builds the network the config describes, starting sukima's stack if
    /// the resolver, the transport or a forwarded port uses it.
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        let experiment = &config.experiment;
        use config::Transport as Mode;
        // Netns and VRF carry their own DNS traffic. Forwarded ports always
        // need the userspace stack, independently of the outbound transport.
        let use_stack = !config.forward.is_empty()
            || experiment.transport == Mode::Sukima
            || (experiment.transport == Mode::Kernel
                && experiment.resolver == config::Resolver::Sukima);
        let sukima = use_stack.then(|| Stack::start(config)).transpose()?;
        Ok(Self {
            hosts: config.hosts.clone(),
            resolver: match experiment.resolver {
                config::Resolver::Sukima => Resolver::Sukima {
                    servers: config.dns.clone(),
                    cache: Cache::default(),
                },
                config::Resolver::System => Resolver::System,
            },
            transport: match experiment.transport {
                Mode::Sukima => Transport::Sukima(sukima.clone().expect("started above")),
                Mode::Kernel => Transport::Kernel,
                Mode::Netns => Transport::Netns(netns::Namespace::open(
                    experiment
                        .netns
                        .as_deref()
                        .expect("target validated by Config"),
                )?),
                Mode::Vrf => {
                    let name = experiment.vrf.as_ref().expect("target validated by Config");
                    check_vrf(name).with_context(|| format!("validate VRF master {name:?}"))?;
                    Transport::Vrf(name.clone())
                }
            },
            sukima,
        })
    }

    /// Builds a network on the host's own transport and resolver, with the
    /// static `hosts`, for tests that run unprivileged.
    #[cfg(test)]
    pub fn kernel(hosts: HashMap<String, Ipv4Addr>) -> Self {
        Self {
            hosts,
            resolver: Resolver::System,
            transport: Transport::Kernel,
            sukima: None,
        }
    }

    /// Builds a network that listens on `stack`, with the host's own
    /// transport and resolver, for tests of forwarded ports.
    #[cfg(test)]
    pub fn listening_on(stack: Stack) -> Self {
        Self {
            hosts: HashMap::new(),
            resolver: Resolver::System,
            transport: Transport::Kernel,
            sukima: Some(stack),
        }
    }

    /// Runs sukima's stack if the network uses it. Returns only on error.
    pub async fn drive(&self) -> io::Result<()> {
        match &self.sukima {
            Some(stack) => stack.drive().await,
            None => future::pending().await,
        }
    }

    /// Opens a TCP connection to `port` on `host`, a name or an IPv4 address.
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<Stream> {
        let addr = SocketAddrV4::new(self.resolve(host).await?, port);
        match &self.transport {
            Transport::Sukima(stack) => stack.connect(addr).await.map(Stream::Sukima),
            Transport::Kernel => kernel::TcpStream::connect(addr).await.map(Stream::Kernel),
            Transport::Netns(ns) => {
                let socket = ns.socket(Type::STREAM, Protocol::TCP)?;
                kernel::TcpSocket::from_std_stream(socket.into())?
                    .connect(addr.into())
                    .await
                    .map(Stream::Kernel)
            }
            Transport::Vrf(name) => {
                let socket = kernel::TcpSocket::new_v4().await?;
                socket
                    .bind_device(Some(name.as_bytes()))
                    .map_err(|e| io::Error::new(e.kind(), format!("bind to VRF {name}: {e}")))?;
                socket.connect(addr.into()).await.map(Stream::Kernel)
            }
        }
    }

    /// Listens for TCP connections to `port` on sukima's own address.
    ///
    /// Fails when sukima's stack is not running, which the config's forwarded
    /// ports make sure it is, or as [`Stack::listen`] does.
    pub fn listen(&self, port: u16) -> io::Result<stack::TcpListener> {
        match &self.sukima {
            Some(stack) => stack.listen(port),
            None => Err(io::Error::other("sukima's stack is not running")),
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
            Resolver::Sukima { servers, cache } => cache
                .resolve(host, async |name| self.query_dns(servers, name).await)
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("resolve {host}: {e}"))),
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

    async fn query_dns(&self, servers: &[Ipv4Addr], name: &str) -> Result<dns::Answer, dns::Error> {
        match &self.transport {
            Transport::Netns(ns) => {
                let bind = || {
                    let socket = ns.socket(Type::DGRAM, Protocol::UDP)?;
                    kernel::UdpSocket::from_std(socket.into())
                };
                dns::resolve(bind, servers, name).await
            }
            Transport::Vrf(device) => {
                let bind = || {
                    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
                    let socket = kernel::UdpSocket::from_std(socket.into())?;
                    socket.bind_device(Some(device.as_bytes())).map_err(|e| {
                        io::Error::new(e.kind(), format!("bind DNS to VRF {device}: {e}"))
                    })?;
                    Ok(socket)
                };
                dns::resolve(bind, servers, name).await
            }
            Transport::Sukima(_) | Transport::Kernel => {
                let stack = self.sukima.as_ref().expect("started for independent DNS");
                dns::resolve(|| stack.bind_udp(), servers, name).await
            }
        }
    }
}

// The resolver opens a fresh socket for each attempt. Connect it to that
// attempt's server so the kernel also filters replies by peer.
impl dns::Socket for kernel::UdpSocket {
    async fn send_to<T: IoBuf>(&self, buf: T, to: SocketAddrV4) -> BufResult<usize, T> {
        if let Err(e) = self.connect(to).await {
            return BufResult(Err(e), buf);
        }
        self.send(buf).await
    }

    async fn recv_from<B: IoBufMut>(&self, buf: B) -> BufResult<(usize, SocketAddr), B> {
        self.recv_from(buf).await
    }
}

enum Resolver {
    /// The configured DNS servers, queried independently of the host resolver.
    Sukima {
        servers: Vec<Ipv4Addr>,
        cache: Cache,
    },
    /// The host's resolver, left uncached so that it behaves as the host's
    /// own programs see it.
    System,
}

/// Addresses found by sukima's resolver, reused until their TTL runs out, and
/// past it while their names fail to resolve.
#[derive(Default)]
struct Cache(RefCell<HashMap<String, Entry>>);

struct Entry {
    addr: Ipv4Addr,
    /// When the name is next queried.
    refresh: Instant,
}

impl Cache {
    /// Returns the address of `name`, querying it with `query` unless the
    /// cache holds a fresh one. Names differing only in ASCII case or a
    /// trailing dot share an entry.
    ///
    /// Once an address is stale, the first lookup queries its name again, and
    /// lookups during that query or for [`STALE_RETRY`] after it fails get the
    /// stale address, so that a DNS outage does not hold each of them for the
    /// whole query timeout. An answer that the name has no address drops it.
    async fn resolve(
        &self,
        name: &str,
        query: impl AsyncFnOnce(&str) -> Result<dns::Answer, dns::Error>,
    ) -> Result<Ipv4Addr, dns::Error> {
        let key = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let now = Instant::now();
        let refreshing = match self.0.borrow_mut().get_mut(&key) {
            Some(entry) if now < entry.refresh => return Ok(entry.addr),
            Some(entry) => {
                entry.refresh = now + STALE_RETRY;
                true
            }
            None => false,
        };
        // The name as given, not the key: DNS validates it.
        match query(name).await {
            Ok(answer) => {
                debug!("resolved {name} to {:?} for {:?}", answer.addrs, answer.ttl);
                let addr = answer.addrs[0];
                let refresh = Instant::now() + answer.ttl.clamp(MIN_TTL, MAX_TTL);
                self.insert(key, Entry { addr, refresh });
                Ok(addr)
            }
            Err(e @ (dns::Error::NxDomain | dns::Error::NoAddress | dns::Error::InvalidName)) => {
                self.0.borrow_mut().remove(&key);
                Err(e)
            }
            Err(e) => {
                let mut entries = self.0.borrow_mut();
                let Some(entry) = entries.get_mut(&key).filter(|_| refreshing) else {
                    return Err(e);
                };
                entry.refresh = entry.refresh.max(Instant::now() + STALE_RETRY);
                warn!("resolve {name}: {e}; using the stale {}", entry.addr);
                Ok(entry.addr)
            }
        }
    }

    /// Inserts `entry` for `name`, first evicting the entry due soonest if
    /// the cache is full, so that stale entries go before fresh ones.
    fn insert(&self, name: String, entry: Entry) {
        let mut entries = self.0.borrow_mut();
        if entries.len() >= CACHE_CAPACITY && !entries.contains_key(&name) {
            let due = entries
                .iter()
                .min_by_key(|(_, entry)| entry.refresh)
                .map(|(name, _)| name.clone());
            if let Some(due) = due {
                entries.remove(&due);
            }
        }
        entries.insert(name, entry);
    }
}

enum Transport {
    Sukima(Stack),
    /// The host's network stack.
    Kernel,
    Netns(netns::Namespace),
    Vrf(String),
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

#[cfg(test)]
mod tests {
    use std::{cell::Cell, collections::HashSet};

    use compio::time;
    use futures_util::future;
    use smoltcp::wire::DnsRcode;

    use super::*;

    #[test]
    fn rejects_an_ordinary_interface_as_a_vrf_master() {
        let error = check_vrf("lo").unwrap_err();
        assert!(error.to_string().contains("not a VRF master"), "{error}");
    }

    const ADDR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const ADDR2: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 8);

    impl Cache {
        /// Makes the entry for `name` due for a refresh.
        fn expire(&self, name: &str) {
            self.0.borrow_mut().get_mut(name).unwrap().refresh = Instant::now();
        }

        fn refresh(&self, name: &str) -> Option<Instant> {
            self.0.borrow().get(name).map(|entry| entry.refresh)
        }
    }

    fn found(addr: Ipv4Addr, ttl: u64) -> Result<dns::Answer, dns::Error> {
        Ok(dns::Answer {
            addrs: vec![addr, ADDR2],
            ttl: Duration::from_secs(ttl),
        })
    }

    /// Looks `name` up in `cache`, with a query that would give `result`.
    /// Returns what the lookup gives and the name it queried, if it did.
    async fn lookup(
        cache: &Cache,
        name: &str,
        result: Result<dns::Answer, dns::Error>,
    ) -> (Result<Ipv4Addr, dns::Error>, Option<String>) {
        let queried = Cell::new(None);
        let resolved = cache
            .resolve(name, async |name| {
                queried.set(Some(name.to_owned()));
                result
            })
            .await;
        (resolved, queried.take())
    }

    fn transient() -> [dns::Error; 6] {
        [
            dns::Error::TimedOut,
            dns::Error::Io(io::ErrorKind::AddrInUse.into()),
            dns::Error::Server(DnsRcode::ServFail),
            dns::Error::Server(DnsRcode::Refused),
            dns::Error::Truncated,
            dns::Error::Malformed,
        ]
    }

    #[compio::test]
    async fn reuses_a_fresh_address_for_any_spelling_of_the_name() {
        let cache = Cache::default();
        let (result, queried) = lookup(&cache, "WWW.Example.com.", found(ADDR, 60)).await;
        assert_eq!(result.unwrap(), ADDR);
        assert_eq!(queried.as_deref(), Some("WWW.Example.com."));

        for name in ["www.example.com", "www.EXAMPLE.com.", "WWW.EXAMPLE.COM"] {
            let (result, queried) = lookup(&cache, name, Err(dns::Error::TimedOut)).await;
            assert_eq!(result.unwrap(), ADDR, "{name}");
            assert_eq!(queried, None, "{name}");
        }
    }

    #[compio::test]
    async fn replaces_an_expired_address_that_resolves_again() {
        let cache = Cache::default();
        lookup(&cache, "example.com", found(ADDR, 60))
            .await
            .0
            .unwrap();
        cache.expire("example.com");

        let (result, queried) = lookup(&cache, "example.com", found(ADDR2, 60)).await;
        assert_eq!(result.unwrap(), ADDR2);
        assert!(queried.is_some());
        let (result, queried) = lookup(&cache, "example.com", found(ADDR, 60)).await;
        assert_eq!(result.unwrap(), ADDR2);
        assert_eq!(queried, None);
    }

    #[compio::test]
    async fn keeps_an_expired_address_while_queries_fail() {
        let cache = Cache::default();
        lookup(&cache, "example.com", found(ADDR, 60))
            .await
            .0
            .unwrap();

        for error in transient() {
            cache.expire("example.com");
            let before = Instant::now();
            let (result, queried) = lookup(&cache, "example.com", Err(error)).await;
            assert_eq!(result.unwrap(), ADDR);
            assert!(queried.is_some());
            assert!(cache.refresh("example.com").unwrap() >= before + STALE_RETRY);

            // Within the cooldown, lookups do not wait for another query.
            let (result, queried) = lookup(&cache, "example.com", found(ADDR2, 60)).await;
            assert_eq!(result.unwrap(), ADDR);
            assert_eq!(queried, None);
        }

        cache.expire("example.com");
        let (result, queried) = lookup(&cache, "example.com", found(ADDR2, 60)).await;
        assert_eq!(result.unwrap(), ADDR2);
        assert!(queried.is_some());
    }

    #[compio::test]
    async fn drops_an_expired_address_whose_name_has_none() {
        for error in [dns::Error::NxDomain, dns::Error::NoAddress] {
            let cache = Cache::default();
            lookup(&cache, "example.com", found(ADDR, 60))
                .await
                .0
                .unwrap();
            cache.expire("example.com");

            let expected = error.to_string();
            let (result, queried) = lookup(&cache, "example.com", Err(error)).await;
            assert_eq!(result.unwrap_err().to_string(), expected);
            assert!(queried.is_some());
            let (result, queried) = lookup(&cache, "example.com", Err(dns::Error::TimedOut)).await;
            assert!(matches!(result, Err(dns::Error::TimedOut)), "{result:?}");
            assert!(queried.is_some());
        }
    }

    #[compio::test]
    async fn caches_nothing_for_a_failed_first_query() {
        let cache = Cache::default();
        for error in transient() {
            let (result, queried) = lookup(&cache, "example.com", Err(error)).await;
            assert!(result.is_err());
            assert!(queried.is_some());
        }
        let (result, queried) = lookup(&cache, "example.com", found(ADDR, 60)).await;
        assert_eq!(result.unwrap(), ADDR);
        assert!(queried.is_some());
    }

    #[compio::test]
    async fn bounds_the_ttl() {
        let cache = Cache::default();
        let before = Instant::now();
        lookup(&cache, "zero.example", found(ADDR, 0))
            .await
            .0
            .unwrap();
        lookup(&cache, "max.example", found(ADDR, u32::MAX.into()))
            .await
            .0
            .unwrap();
        let after = Instant::now();

        let zero = cache.refresh("zero.example").unwrap();
        assert!(zero >= before + MIN_TTL && zero <= after + MIN_TTL);
        let max = cache.refresh("max.example").unwrap();
        assert!(max >= before + MAX_TTL && max <= after + MAX_TTL);
        let (_, queried) = lookup(&cache, "zero.example", found(ADDR2, 60)).await;
        assert_eq!(queried, None);
    }

    #[compio::test]
    async fn evicts_the_entry_due_soonest_when_full() {
        let cache = Cache::default();
        lookup(&cache, "due.example", found(ADDR, 0))
            .await
            .0
            .unwrap();
        for i in 1..CACHE_CAPACITY {
            let name = format!("{i}.example");
            lookup(&cache, &name, found(ADDR, 60)).await.0.unwrap();
        }
        assert_eq!(cache.0.borrow().len(), CACHE_CAPACITY);

        // Refreshing a held name evicts nothing.
        cache.expire("1.example");
        lookup(&cache, "1.example", found(ADDR2, 60))
            .await
            .0
            .unwrap();
        assert!(cache.refresh("due.example").is_some());

        lookup(&cache, "new.example", found(ADDR, 60))
            .await
            .0
            .unwrap();
        let names: HashSet<String> = cache.0.borrow().keys().cloned().collect();
        assert_eq!(names.len(), CACHE_CAPACITY);
        assert!(names.contains("new.example") && names.contains("1.example"));
        assert!(!names.contains("due.example"));
    }

    #[compio::test]
    async fn concurrent_lookups_share_the_cache() {
        let cache = Cache::default();
        lookup(&cache, "example.com", found(ADDR, 60))
            .await
            .0
            .unwrap();
        cache.expire("example.com");

        // While the first lookup refreshes the name, the second gets the
        // stale address without a query of its own; cold names resolve side
        // by side.
        let queries = Cell::new(0);
        let slow = async |name: &str, addr| {
            cache
                .resolve(name, async |_| {
                    queries.set(queries.get() + 1);
                    time::sleep(Duration::from_millis(10)).await;
                    found(addr, 60)
                })
                .await
                .unwrap()
        };
        let (refreshed, stale, a, b) = future::join4(
            slow("example.com", ADDR2),
            slow("Example.com", ADDR2),
            slow("a.example", ADDR),
            slow("b.example", ADDR2),
        )
        .await;
        assert_eq!((refreshed, stale, a, b), (ADDR2, ADDR, ADDR, ADDR2));
        assert_eq!(queries.get(), 3);

        let (result, queried) = lookup(&cache, "example.com", found(ADDR, 60)).await;
        assert_eq!(result.unwrap(), ADDR2);
        assert_eq!(queried, None);
    }

    #[compio::test]
    async fn a_failed_first_query_leaves_a_concurrent_answer_alone() {
        let cache = Cache::default();
        let failing = cache.resolve("example.com", async |_| {
            time::sleep(Duration::from_millis(20)).await;
            Err(dns::Error::TimedOut)
        });
        let succeeding = cache.resolve("example.com", async |_| {
            time::sleep(Duration::from_millis(5)).await;
            found(ADDR, 0)
        });
        let (failed, succeeded) = future::join(failing, succeeding).await;
        assert!(matches!(failed, Err(dns::Error::TimedOut)), "{failed:?}");
        assert_eq!(succeeded.unwrap(), ADDR);
        assert!(cache.refresh("example.com").unwrap() <= Instant::now() + MIN_TTL);
    }
}
