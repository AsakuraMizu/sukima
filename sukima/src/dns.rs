//! DNS resolution against sukima's own servers: A queries over any datagram
//! [`Socket`], following CNAME chains, with retries rotating across the
//! servers. The host's resolver configuration is never consulted.

use std::{
    fmt,
    hash::{BuildHasher as _, RandomState},
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};

use compio::{
    buf::{BufResult, IoBuf, IoBufMut},
    net as kernel, time,
};
use smoltcp::wire::{
    self, DnsFlags, DnsOpcode, DnsPacket, DnsQueryType, DnsQuestion, DnsRcode, DnsRecord,
    DnsRecordData, DnsRepr,
};
use tracing::debug;

use crate::stack::UdpSocket;

const PORT: u16 = 53;
/// Without EDNS, servers answer over UDP in at most 512 bytes (RFC 1035
/// §4.2.1).
const MAX_LEN: usize = 512;
/// CNAME records followed before a chain is taken for a loop.
const MAX_CNAMES: usize = 8;
const RETRY: Retry = Retry {
    attempt: Duration::from_secs(2),
    rounds: 3,
    total: Duration::from_secs(10),
};

/// Datagram socket that a query attempt travels over.
pub trait Socket {
    /// Sends `buf` as one datagram to `to`.
    async fn send_to<T: IoBuf>(&self, buf: T, to: SocketAddrV4) -> BufResult<usize, T>;

    /// Receives one datagram into `buf`, replacing its contents, and returns
    /// its length and sender.
    async fn recv_from<B: IoBufMut>(&self, buf: B) -> BufResult<(usize, SocketAddr), B>;
}

impl Socket for UdpSocket {
    async fn send_to<T: IoBuf>(&self, buf: T, to: SocketAddrV4) -> BufResult<usize, T> {
        UdpSocket::send_to(self, buf, to).await
    }

    async fn recv_from<B: IoBufMut>(&self, buf: B) -> BufResult<(usize, SocketAddr), B> {
        let BufResult(result, buf) = UdpSocket::recv_from(self, buf).await;
        BufResult(result.map(|(n, from)| (n, from.into())), buf)
    }
}

// The resolver opens a fresh socket for each attempt. Connect it to that
// attempt's server so the kernel also filters replies by peer.
impl Socket for kernel::UdpSocket {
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

/// Addresses a name resolved to.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    /// Never empty.
    pub addrs: Vec<Ipv4Addr>,
    /// How long the answer may be reused: the smallest TTL of the addresses
    /// and the CNAME records leading to them.
    pub ttl: Duration,
}

#[derive(Debug)]
pub enum Error {
    /// The name has an empty or overlong label, or is too long.
    InvalidName,
    NoServers,
    /// The name does not exist.
    NxDomain,
    /// The name exists but has no A record.
    NoAddress,
    /// A server failed to answer, with this response code.
    Server(DnsRcode),
    /// The answer did not fit in a UDP response.
    Truncated,
    /// The answer could not be read, or its CNAME chain is longer than
    /// [`MAX_CNAMES`].
    Malformed,
    /// No server answered in time.
    TimedOut,
    Io(io::Error),
}

impl Error {
    /// Returns the kind of I/O error to report this as.
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::InvalidName => io::ErrorKind::InvalidInput,
            Self::NxDomain | Self::NoAddress => io::ErrorKind::NotFound,
            Self::TimedOut => io::ErrorKind::TimedOut,
            Self::Io(e) => e.kind(),
            Self::NoServers | Self::Server(_) | Self::Truncated | Self::Malformed => {
                io::ErrorKind::Other
            }
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("invalid name"),
            Self::NoServers => f.write_str("no DNS servers configured"),
            Self::NxDomain => f.write_str("no such name"),
            Self::NoAddress => f.write_str("no A record"),
            Self::Server(rcode) => write!(f, "server failure ({rcode:?})"),
            Self::Truncated => f.write_str("answer truncated"),
            Self::Malformed => f.write_str("malformed answer"),
            Self::TimedOut => f.write_str("timed out"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

/// Resolves the A records of `name` by querying `servers`, over a socket
/// `bind` opens for each attempt.
///
/// The servers are tried in turn, a few rounds at most, each attempt waiting a
/// couple of seconds for its answer, and the whole resolution is bounded in
/// time. An answer that the name does not exist or has no A record ends the
/// resolution; other failures move on to the next attempt, and the last one is
/// returned once attempts run out. Failing to open a socket ends it at once.
pub async fn resolve<S: Socket>(
    bind: impl Fn() -> io::Result<S>,
    servers: &[Ipv4Addr],
    name: &str,
) -> Result<Answer, Error> {
    resolve_with(bind, servers, name, &RETRY).await
}

/// How long and how often [`resolve`] tries.
struct Retry {
    /// How long an attempt waits for its answer.
    attempt: Duration,
    /// How many times each server is tried.
    rounds: usize,
    /// Bound on the whole resolution.
    total: Duration,
}

async fn resolve_with<S: Socket>(
    bind: impl Fn() -> io::Result<S>,
    servers: &[Ipv4Addr],
    name: &str,
    retry: &Retry,
) -> Result<Answer, Error> {
    if servers.is_empty() {
        return Err(Error::NoServers);
    }
    let query = encode(name)?;
    time::timeout(retry.total, attempts(bind, servers, name, query, retry))
        .await
        .unwrap_or(Err(Error::TimedOut))
}

async fn attempts<S: Socket>(
    bind: impl Fn() -> io::Result<S>,
    servers: &[Ipv4Addr],
    name: &str,
    mut query: Vec<u8>,
    retry: &Retry,
) -> Result<Answer, Error> {
    let mut buf = Vec::with_capacity(MAX_LEN);
    let mut last = Error::TimedOut;
    for &server in servers.iter().cycle().take(servers.len() * retry.rounds) {
        // Each attempt has a socket of its own: smoltcp sends a socket's
        // datagrams in order, so a query to a server whose neighbor never
        // answers ARP would hold back the queries after it.
        let socket = bind().map_err(Error::Io)?;
        let to = SocketAddrV4::new(server, PORT);
        let id = RandomState::new().hash_one(()) as u16;
        DnsPacket::new_unchecked(&mut query[..]).set_transaction_id(id);
        let BufResult(result, returned) = socket.send_to(query, to).await;
        query = returned;
        last = match result {
            Ok(_) => {
                let deadline = Instant::now() + retry.attempt;
                loop {
                    buf.clear();
                    let Ok(BufResult(result, returned)) =
                        time::timeout_at(deadline, socket.recv_from(buf)).await
                    else {
                        buf = Vec::with_capacity(MAX_LEN);
                        break Error::TimedOut;
                    };
                    buf = returned;
                    let (n, from) = match result {
                        Ok(received) => received,
                        Err(e) => break Error::Io(e),
                    };
                    match read(&buf[..n], from, to, id, name) {
                        None => {}
                        Some(Ok(answer)) => return Ok(answer),
                        Some(Err(e @ (Error::NxDomain | Error::NoAddress))) => return Err(e),
                        Some(Err(e)) => break e,
                    }
                }
            }
            Err(e) => Error::Io(e),
        };
        debug!("resolve {name} via {server}: {last}");
    }
    Err(last)
}

/// Encodes an A query for `name`, with transaction ID 0.
fn encode(name: &str) -> Result<Vec<u8>, Error> {
    let mut encoded = Vec::with_capacity(name.len() + 2);
    for label in labels(name) {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidName);
        }
        encoded.push(label.len() as u8);
        encoded.extend_from_slice(label);
    }
    encoded.push(0);
    if encoded.len() > 255 {
        return Err(Error::InvalidName);
    }
    let repr = DnsRepr {
        transaction_id: 0,
        opcode: DnsOpcode::Query,
        flags: DnsFlags::RECURSION_DESIRED,
        question: DnsQuestion {
            name: &encoded,
            type_: DnsQueryType::A,
        },
    };
    let mut query = vec![0; repr.buffer_len()];
    repr.emit(&mut DnsPacket::new_unchecked(&mut query[..]));
    Ok(query)
}

/// Labels of `name`, which may end with the root's dot.
fn labels(name: &str) -> impl Iterator<Item = &[u8]> {
    name.strip_suffix('.')
        .unwrap_or(name)
        .split('.')
        .map(str::as_bytes)
}

/// Reads `msg` from `from` as the response to query `id` for `name`, sent to
/// `to`. Returns `None` if it is not that response, so that it is ignored.
///
/// Only the question and answer sections are read: the others carry nothing
/// needed, and may hold records smoltcp does not parse, such as EDNS's OPT.
fn read(
    msg: &[u8],
    from: SocketAddr,
    to: SocketAddrV4,
    id: u16,
    name: &str,
) -> Option<Result<Answer, Error>> {
    let packet = DnsPacket::new_checked(msg).ok()?;
    if from != SocketAddr::V4(to)
        || packet.transaction_id() != id
        || !packet.flags().contains(DnsFlags::RESPONSE)
        || packet.opcode() != DnsOpcode::Query
        || packet.question_count() != 1
    {
        return None;
    }
    let (answers, question) = DnsQuestion::parse(packet.payload()).ok()?;
    if question.type_ != DnsQueryType::A
        || !same_name(packet.parse_name(question.name), labels(name).map(Ok)).ok()?
    {
        return None;
    }
    if packet.flags().contains(DnsFlags::TRUNCATED) {
        return Some(Err(Error::Truncated));
    }
    Some(match packet.rcode() {
        DnsRcode::NoError => addresses(&packet, answers, question.name),
        DnsRcode::NXDomain => Err(Error::NxDomain),
        rcode => Err(Error::Server(rcode)),
    })
}

/// Collects the A records of `name` from the answer section, which starts at
/// `answers`, following CNAME records in any order.
fn addresses(packet: &DnsPacket<&[u8]>, mut answers: &[u8], name: &[u8]) -> Result<Answer, Error> {
    let records = (0..packet.answer_record_count())
        .map(|_| {
            let (rest, record) = DnsRecord::parse(answers)?;
            answers = rest;
            Ok(record)
        })
        .collect::<wire::Result<Vec<_>>>()
        .map_err(|_| Error::Malformed)?;
    let mut name = name;
    let mut ttl = u32::MAX;
    for _ in 0..=MAX_CNAMES {
        let mut addrs = Vec::new();
        let mut cname = None;
        for record in &records {
            if !same_name(packet.parse_name(record.name), packet.parse_name(name))
                .map_err(|_| Error::Malformed)?
            {
                continue;
            }
            match record.data {
                DnsRecordData::A(addr) => {
                    addrs.push(addr);
                    ttl = ttl.min(record.ttl);
                }
                DnsRecordData::Cname(target) => cname = Some((target, record.ttl)),
                DnsRecordData::Other(..) => {}
            }
        }
        if !addrs.is_empty() {
            return Ok(Answer {
                addrs,
                ttl: Duration::from_secs(ttl.into()),
            });
        }
        let (target, cname_ttl) = cname.ok_or(Error::NoAddress)?;
        ttl = ttl.min(cname_ttl);
        name = target;
    }
    Err(Error::Malformed)
}

/// Compares two names label by label, ignoring ASCII case.
fn same_name<'a, 'b>(
    mut a: impl Iterator<Item = wire::Result<&'a [u8]>>,
    mut b: impl Iterator<Item = wire::Result<&'b [u8]>>,
) -> wire::Result<bool> {
    loop {
        match (a.next().transpose()?, b.next().transpose()?) {
            (None, None) => return Ok(true),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {}
            _ => return Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::VecDeque, future};

    use super::*;
    use crate::stack::Stack;

    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
    const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 54);
    const ADDR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const ADDR2: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 8);
    const FAST: Retry = Retry {
        attempt: Duration::from_millis(20),
        rounds: 2,
        total: Duration::from_secs(5),
    };
    /// Pointer to the question's name, which follows the header.
    const QNAME: [u8; 2] = [0xc0, 12];
    const NOERROR: u8 = 0;
    const SERVFAIL: u8 = 2;
    const NXDOMAIN: u8 = 3;
    const REFUSED: u8 = 5;

    /// Sockets to servers played by `respond`, which returns the datagrams a
    /// query to a server brings back. They arrive at once, on the socket the
    /// query was sent from; opening the next socket discards those unread.
    struct Fake<F> {
        respond: F,
        sent: RefCell<Vec<Ipv4Addr>>,
        inbox: RefCell<VecDeque<(Vec<u8>, SocketAddr)>>,
    }

    impl<F: Fn(&[u8], Ipv4Addr) -> Vec<(Vec<u8>, SocketAddr)>> Fake<F> {
        fn new(respond: F) -> Self {
            Self {
                respond,
                sent: RefCell::default(),
                inbox: RefCell::default(),
            }
        }

        async fn resolve(&self, servers: &[Ipv4Addr], name: &str) -> Result<Answer, Error> {
            let bind = || {
                self.inbox.borrow_mut().clear();
                Ok(self)
            };
            resolve_with(bind, servers, name, &FAST).await
        }

        fn sent(&self) -> Vec<Ipv4Addr> {
            self.sent.borrow().clone()
        }
    }

    impl<F: Fn(&[u8], Ipv4Addr) -> Vec<(Vec<u8>, SocketAddr)>> Socket for &Fake<F> {
        async fn send_to<T: IoBuf>(&self, buf: T, to: SocketAddrV4) -> BufResult<usize, T> {
            assert_eq!(to.port(), PORT);
            self.sent.borrow_mut().push(*to.ip());
            let replies = (self.respond)(buf.as_init(), *to.ip());
            self.inbox.borrow_mut().extend(replies);
            BufResult(Ok(buf.buf_len()), buf)
        }

        async fn recv_from<B: IoBufMut>(&self, mut buf: B) -> BufResult<(usize, SocketAddr), B> {
            let next = self.inbox.borrow_mut().pop_front();
            let Some((msg, from)) = next else {
                return future::pending().await;
            };
            buf.extend_from_slice(&msg).unwrap();
            BufResult(Ok((msg.len(), from)), buf)
        }
    }

    fn from(server: Ipv4Addr) -> SocketAddr {
        SocketAddrV4::new(server, PORT).into()
    }

    /// Builds the response to `query` with `rcode` and the `answers`.
    fn reply(query: &[u8], rcode: u8, answers: &[Vec<u8>]) -> Vec<u8> {
        let mut msg = query.to_vec();
        msg[2] |= 0x80;
        msg[3] = 0x80 | rcode;
        msg[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        msg.extend(answers.concat());
        msg
    }

    fn name(name: &str) -> Vec<u8> {
        let mut encoded: Vec<u8> = labels(name)
            .flat_map(|label| [&[label.len() as u8], label].concat())
            .collect();
        encoded.push(0);
        encoded
    }

    fn pointer(offset: usize) -> [u8; 2] {
        [0xc0 | (offset >> 8) as u8, offset as u8]
    }

    fn record(owner: &[u8], type_: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
        [
            owner,
            &type_.to_be_bytes(),
            &1u16.to_be_bytes(),
            &ttl.to_be_bytes(),
            &(data.len() as u16).to_be_bytes(),
            data,
        ]
        .concat()
    }

    fn a(owner: &[u8], ttl: u32, addr: Ipv4Addr) -> Vec<u8> {
        record(owner, 1, ttl, &addr.octets())
    }

    fn cname(owner: &[u8], ttl: u32, target: &[u8]) -> Vec<u8> {
        record(owner, 5, ttl, target)
    }

    fn answer(addrs: &[Ipv4Addr], ttl: u64) -> Answer {
        Answer {
            addrs: addrs.to_vec(),
            ttl: Duration::from_secs(ttl),
        }
    }

    #[compio::test]
    async fn collects_every_a_record_with_the_smallest_ttl() {
        let fake = Fake::new(|query, server| {
            let answers = [a(&QNAME, 300, ADDR), a(&QNAME, 60, ADDR2)];
            vec![(reply(query, NOERROR, &answers), from(server))]
        });
        let result = fake.resolve(&[SERVER], "example.com").await.unwrap();
        assert_eq!(result, answer(&[ADDR, ADDR2], 60));
    }

    #[compio::test]
    async fn follows_a_compressed_cname_chain_out_of_order_ignoring_case() {
        let fake = Fake::new(|query, server| {
            // The server echoes the question in another case.
            let mut query = query.to_vec();
            query[12..].make_ascii_uppercase();
            // cdn.example.net is spelled out first; later names point into it.
            let cdn = query.len();
            let example_net = cdn + 4;
            let b = [&[1, b'b'][..], &pointer(example_net)].concat();
            let answers = [
                a(&name("cdn.example.net"), 300, ADDR),
                a(&pointer(cdn), 200, ADDR2),
                cname(&b, 120, &pointer(cdn)),
                cname(&QNAME, 600, &name("B.EXAMPLE.NET")),
            ];
            vec![(reply(&query, NOERROR, &answers), from(server))]
        });
        let result = fake.resolve(&[SERVER], "www.Example.com.").await.unwrap();
        assert_eq!(result, answer(&[ADDR, ADDR2], 120));
    }

    #[compio::test]
    async fn rejects_a_cname_loop() {
        let fake = Fake::new(|query, server| {
            let answers = [
                cname(&QNAME, 60, &name("a.example.com")),
                cname(&name("a.example.com"), 60, &QNAME),
            ];
            vec![(reply(query, NOERROR, &answers), from(server))]
        });
        let result = fake.resolve(&[SERVER], "example.com").await;
        assert!(matches!(result, Err(Error::Malformed)), "{result:?}");
    }

    #[compio::test]
    async fn ignores_datagrams_that_answer_no_query() {
        let fake = Fake::new(|query, server| {
            // Accepting any of the stray datagrams would yield ADDR2.
            let good = reply(query, NOERROR, &[a(&QNAME, 60, ADDR)]);
            let stray = reply(query, NOERROR, &[a(&QNAME, 60, ADDR2)]);
            let mut other_id = stray.clone();
            other_id[0] ^= 0xff;
            let mut other_name = stray.clone();
            other_name[13] ^= 0x01;
            let mut other_type = stray.clone();
            other_type[query.len() - 3] = 28;
            vec![
                (stray.clone(), from(OTHER)),
                (stray.clone(), SocketAddrV4::new(server, 5353).into()),
                (other_id, from(server)),
                (query.to_vec(), from(server)),
                (other_name, from(server)),
                (other_type, from(server)),
                (stray[..7].to_vec(), from(server)),
                (good, from(server)),
            ]
        });
        let result = fake.resolve(&[SERVER], "example.com").await.unwrap();
        assert_eq!(result, answer(&[ADDR], 60));
        assert_eq!(fake.sent(), [SERVER]);
    }

    #[compio::test]
    async fn ignores_late_answers_to_an_earlier_attempt() {
        let first = RefCell::new(None);
        let fake = Fake::new(|query, server| {
            let earlier = first.borrow_mut().take();
            match earlier {
                None => {
                    *first.borrow_mut() = Some(query.to_vec());
                    vec![]
                }
                // The new socket may reuse the first one's port, as it does
                // in a one-port range.
                Some(earlier) => vec![
                    (reply(&earlier, SERVFAIL, &[]), from(SERVER)),
                    (reply(query, NOERROR, &[a(&QNAME, 60, ADDR)]), from(server)),
                ],
            }
        });
        let result = fake.resolve(&[SERVER, OTHER], "example.com").await.unwrap();
        assert_eq!(result, answer(&[ADDR], 60));
        assert_eq!(fake.sent(), [SERVER, OTHER]);
    }

    #[compio::test]
    async fn nxdomain_and_nodata_end_the_resolution() {
        let fake = Fake::new(|query, server| vec![(reply(query, NXDOMAIN, &[]), from(server))]);
        let result = fake.resolve(&[SERVER, OTHER], "example.com").await;
        assert!(matches!(result, Err(Error::NxDomain)), "{result:?}");
        assert_eq!(fake.sent(), [SERVER]);

        let fake = Fake::new(|query, server| {
            let aaaa = record(&QNAME, 28, 60, &[0; 16]);
            vec![(reply(query, NOERROR, &[aaaa]), from(server))]
        });
        let result = fake.resolve(&[SERVER, OTHER], "example.com").await;
        assert!(matches!(result, Err(Error::NoAddress)), "{result:?}");
        assert_eq!(fake.sent(), [SERVER]);
    }

    #[compio::test]
    async fn moves_to_the_next_server_after_a_server_failure() {
        let fake = Fake::new(|query, server| {
            let msg = if server == SERVER {
                reply(query, SERVFAIL, &[])
            } else {
                reply(query, NOERROR, &[a(&QNAME, 60, ADDR)])
            };
            vec![(msg, from(server))]
        });
        let result = fake.resolve(&[SERVER, OTHER], "example.com").await.unwrap();
        assert_eq!(result, answer(&[ADDR], 60));
        assert_eq!(fake.sent(), [SERVER, OTHER]);

        let fake = Fake::new(|query, server| vec![(reply(query, REFUSED, &[]), from(server))]);
        let result = fake.resolve(&[SERVER, OTHER], "example.com").await;
        assert!(
            matches!(result, Err(Error::Server(DnsRcode::Refused))),
            "{result:?}"
        );
        assert_eq!(fake.sent(), [SERVER, OTHER, SERVER, OTHER]);
    }

    #[compio::test]
    async fn reads_past_an_edns_opt_record() {
        let fake = Fake::new(|query, server| {
            let mut msg = reply(query, NOERROR, &[a(&QNAME, 60, ADDR)]);
            msg[11] = 1;
            // Root owner, type OPT, a 1232-byte payload size as its class.
            msg.extend([0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
            vec![(msg, from(server))]
        });
        let result = fake.resolve(&[SERVER], "example.com").await.unwrap();
        assert_eq!(result, answer(&[ADDR], 60));
    }

    #[compio::test]
    async fn malformed_and_truncated_answers_fail_the_attempt() {
        let fake = Fake::new(|query, server| {
            let msg = reply(query, NOERROR, &[a(&QNAME, 60, ADDR)]);
            let msg = if server == SERVER {
                msg[..msg.len() - 2].to_vec()
            } else {
                msg
            };
            vec![(msg, from(server))]
        });
        let result = fake.resolve(&[SERVER, OTHER], "example.com").await.unwrap();
        assert_eq!(result, answer(&[ADDR], 60));
        assert_eq!(fake.sent(), [SERVER, OTHER]);

        let fake = Fake::new(|query, server| {
            // Even a negative answer is not to be trusted once truncated.
            let mut msg = reply(query, NXDOMAIN, &[]);
            msg[2] |= 0x02;
            vec![(msg, from(server))]
        });
        let result = fake.resolve(&[SERVER], "example.com").await;
        assert!(matches!(result, Err(Error::Truncated)), "{result:?}");
    }

    #[compio::test]
    async fn times_out_after_trying_each_server_every_round() {
        let fake = Fake::new(|_, _| vec![]);
        let result = fake.resolve(&[SERVER, OTHER], "example.com").await;
        assert!(matches!(result, Err(Error::TimedOut)), "{result:?}");
        assert_eq!(fake.sent(), [SERVER, OTHER, SERVER, OTHER]);
    }

    #[compio::test]
    async fn rejects_names_that_cannot_be_queried() {
        let fake = Fake::new(|_, _| vec![]);
        let long_label = "a".repeat(64);
        let long_name = ["a"; 128].join(".");
        for name in ["", ".", "a..b", &long_label, &long_name] {
            let result = fake.resolve(&[SERVER], name).await;
            assert!(
                matches!(result, Err(Error::InvalidName)),
                "{name}: {result:?}"
            );
        }
        assert!(fake.sent().is_empty());
    }

    /// Resolves over sockets of `stack`, as the network does.
    async fn resolve_over(stack: &Stack, retry: &Retry) -> Result<Answer, Error> {
        resolve_with(|| stack.bind_udp(), &[SERVER], "example.com", retry).await
    }

    #[compio::test]
    async fn a_single_port_is_freed_after_timeout_and_cancellation() {
        let stack = Stack::detached(50000..=50000);

        let held = stack.bind_udp().unwrap();
        let result = resolve_over(&stack, &FAST).await;
        assert!(
            matches!(&result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::AddrInUse),
            "{result:?}"
        );
        drop(held);

        let result = resolve_over(&stack, &FAST).await;
        assert!(matches!(result, Err(Error::TimedOut)), "{result:?}");

        let cancelled =
            time::timeout(Duration::from_millis(20), resolve_over(&stack, &RETRY)).await;
        assert!(cancelled.is_err());

        drop(stack.bind_udp().expect("the port was freed"));
    }
}
