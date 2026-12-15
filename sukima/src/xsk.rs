//! AF_XDP sockets on every receive queue of an interface, exposed to smoltcp as
//! one Ethernet device.

use std::{
    ffi::CString, io, mem, net::Ipv4Addr, num::NonZeroU32, os::fd::BorrowedFd, ptr::NonNull,
};

use memmap2::MmapMut;
use smoltcp::{
    phy::{self, Checksum, DeviceCapabilities, Medium},
    time::{Duration, Instant},
    wire::{ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol},
};
use tracing::warn;
use xdpilone::{
    CompletionQueue, Errno, FillQueue, IfInfo, RingRx, RingTx, Socket, SocketConfig, Umem,
    UmemConfig, xdp::XdpDesc,
};

const FRAME_SIZE: u32 = 4096;
/// Size of every ring, and the number of frames each queue posts for receiving.
/// Queue 0 has as many frames again for transmitting, so the fill ring cannot
/// overflow; the TX ring can still look full for a while, see
/// [`TxToken::consume`](phy::TxToken::consume).
const RING: u32 = 256;
/// Ethernet frame without FCS for an IP MTU of 1280, which bounds the MSS
/// sukima advertises. Frames above the interface MTU are dropped below XDP, so
/// this keeps sukima working when the interface MTU is lowered down to 1280; it
/// also avoids path MTU black holes, since smoltcp ignores ICMP "fragmentation
/// needed".
const MTU: usize = 1280 + 14;
/// Bind flag letting a packet larger than a frame arrive spread over several
/// (Linux 6.6). Generic XDP sees packets after GRO, and veth passes on GSO
/// packets whole, so packets of up to 64 KiB arrive regardless of the MSS.
///
/// Values from `include/uapi/linux/if_xdp.h`; see "Multi-Buffer Support" in
/// <https://docs.kernel.org/networking/af_xdp.html>.
const XDP_USE_SG: u16 = 1 << 4;
/// Descriptor option: the packet continues in the next descriptor.
const XDP_PKT_CONTD: u32 = 1;
/// Minimum spacing of repeated requests for the same neighbor, matching
/// smoltcp's discovery interval.
pub const ARP_INTERVAL: Duration = Duration::from_secs(1);

pub struct Device {
    mac: EthernetAddress,
    queues: Vec<Queue>,
    tx: Tx,
    /// Queue to look at first on the next receive, so no queue starves.
    next: usize,
    /// A packet spread over several frames, copied together.
    packet: Vec<u8>,
}

impl Device {
    /// Opens a copy-mode socket on each receive queue of `interface`.
    pub fn open(interface: &str) -> io::Result<Self> {
        let mac = read_mac(interface)?;
        let queues = count_queues(interface)?;
        let name = CString::new(interface).map_err(io::Error::other)?;
        let mut multi_buffer = true;
        let mut tx = None;
        let queues = (0..queues)
            .map(|id| {
                let (queue, ring) = match Queue::open(&name, id, multi_buffer) {
                    // Kernels before 6.6 reject the flag.
                    Err(e) if multi_buffer && e.kind() == io::ErrorKind::InvalidInput => {
                        // A changing queue layout can also cause EINVAL. Only
                        // report a missing feature if the fallback works.
                        let single = Queue::open(&name, id, false)?;
                        warn!(
                            "{interface}: AF_XDP has no multi-buffer support (Linux < 6.6); \
                             received packets larger than a frame are dropped and left to \
                             retransmission"
                        );
                        multi_buffer = false;
                        single
                    }
                    opened => opened?,
                };
                if let Some((ring, completion)) = ring {
                    tx = Some(Tx {
                        ring,
                        completion,
                        last_request: None,
                        base: queue.base,
                        free: (RING..2 * RING)
                            .map(|i| u64::from(i * FRAME_SIZE))
                            .collect(),
                        spare: vec![0; MTU],
                    });
                }
                Ok(queue)
            })
            .collect::<io::Result<_>>()?;
        Ok(Self {
            mac,
            queues,
            tx: tx.ok_or_else(|| io::Error::other(format!("{interface} has no receive queues")))?,
            next: 0,
            packet: vec![],
        })
    }

    pub fn mac(&self) -> EthernetAddress {
        self.mac
    }

    /// A request from the old address cannot replace one from the new MAC.
    pub fn set_mac(&mut self, mac: EthernetAddress) {
        self.mac = mac;
        self.tx.last_request = None;
    }

    /// Returns the socket of each receive queue, for the XSKMAP and for
    /// readiness polling.
    pub fn sockets(&self) -> impl ExactSizeIterator<Item = (u32, BorrowedFd<'_>)> {
        self.queues.iter().map(|q| {
            // SAFETY: the fd belongs to the queue's rings and stays open as
            // long as `self`.
            (q.id, unsafe { BorrowedFd::borrow_raw(q.rx.as_raw_fd()) })
        })
    }
}

/// Reads the Ethernet address of `interface`.
pub fn read_mac(interface: &str) -> io::Result<EthernetAddress> {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))?
        .trim()
        .parse()
        .map_err(|()| io::Error::other(format!("{interface} has no Ethernet address")))
}

/// Counts the receive queues of `interface`.
pub fn count_queues(interface: &str) -> io::Result<u32> {
    let mut count = 0;
    for entry in std::fs::read_dir(format!("/sys/class/net/{interface}/queues"))? {
        if entry?.file_name().to_string_lossy().starts_with("rx-") {
            count += 1;
        }
    }
    Ok(count)
}

impl phy::Device for Device {
    type RxToken<'a> = RxToken<'a>;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, now: Instant) -> Option<(RxToken<'_>, TxToken<'_>)> {
        self.tx.reap();
        let n = self.queues.len();
        let (i, frame) = (0..n)
            .map(|k| (self.next + k) % n)
            .find_map(|i| Some((i, self.queues[i].pop()?)))?;
        self.next = i + 1;
        let queue = &mut self.queues[i];
        let rx = if !frame.is_continued() {
            RxToken(Rx::Frame { queue, frame })
        } else {
            self.packet.clear();
            let mut frame = frame;
            loop {
                self.packet.extend_from_slice(queue.bytes(&frame));
                let is_last = !frame.is_continued();
                queue.recycle(frame);
                if is_last {
                    break;
                }
                frame = queue
                    .pop()
                    .expect("the kernel submits all frames of a packet at once");
            }
            RxToken(Rx::Packet(&self.packet))
        };
        Some((rx, TxToken(&mut self.tx, now)))
    }

    fn transmit(&mut self, now: Instant) -> Option<TxToken<'_>> {
        self.tx.reap();
        Some(TxToken(&mut self.tx, now))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        capabilities()
    }
}

/// Stands in for the device while the interface is gone: nothing arrives, and
/// what is sent is lost as on a dead link, so smoltcp's timers keep running.
pub struct Detached {
    spare: Vec<u8>,
}

impl Default for Detached {
    fn default() -> Self {
        Self {
            spare: vec![0; MTU],
        }
    }
}

impl phy::Device for Detached {
    type RxToken<'a> = NoFrame;
    type TxToken<'a> = Lost<'a>;

    fn receive(&mut self, _: Instant) -> Option<(NoFrame, Lost<'_>)> {
        None
    }

    fn transmit(&mut self, _: Instant) -> Option<Lost<'_>> {
        Some(Lost(&mut self.spare))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        capabilities()
    }
}

/// The receive token of [`Detached`], which never receives.
pub enum NoFrame {}

impl phy::RxToken for NoFrame {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, _: F) -> R {
        match self {}
    }
}

/// A transmit token whose frame goes nowhere.
pub struct Lost<'a>(&'a mut [u8]);

impl phy::TxToken for Lost<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        f(&mut self.0[..len])
    }
}

fn capabilities() -> DeviceCapabilities {
    let mut caps = DeviceCapabilities::default();
    caps.medium = Medium::Ethernet;
    caps.max_transmission_unit = MTU;
    // TCP and UDP checksums of received frames are not verified. Frames from
    // a sender on the same machine (veth, a hypervisor's virtio) and frames
    // merged by GRO carry only the pseudo-header checksum, which the kernel
    // would have marked as such, but AF_XDP passes on only the bytes. The IP
    // header checksum is still verified.
    caps.checksum.tcp = Checksum::Tx;
    caps.checksum.udp = Checksum::Tx;
    caps
}

pub struct RxToken<'a>(Rx<'a>);

enum Rx<'a> {
    /// A packet in one frame, handed back to the kernel once consumed.
    Frame {
        queue: &'a mut Queue,
        frame: Received,
    },
    /// A packet copied together from several frames.
    Packet(&'a [u8]),
}

impl phy::RxToken for RxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        match &self.0 {
            Rx::Frame { queue, frame } => f(queue.bytes(frame)),
            Rx::Packet(packet) => f(packet),
        }
    }
}

impl Drop for RxToken<'_> {
    fn drop(&mut self) {
        if let Rx::Frame { queue, frame } = mem::replace(&mut self.0, Rx::Packet(&[])) {
            queue.recycle(frame);
        }
    }
}

pub struct TxToken<'a>(&'a mut Tx, Instant);

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let TxToken(tx, now) = self;
        // Every TX frame still queued means sendto() has been failing, as
        // while the link is down. Retrying it may free some; if not, the frame
        // is lost like one dropped on the wire, and smoltcp's retransmit timers
        // pace further attempts.
        let addr = tx.free.pop().or_else(|| {
            tx.ring.wake();
            tx.reap();
            tx.free.pop()
        });
        let Some(addr) = addr else {
            return f(&mut tx.spare[..len]);
        };
        // SAFETY: free frames are owned by us until submitted; `len` is at most
        // the MTU, below the frame size.
        let frame =
            unsafe { std::slice::from_raw_parts_mut(tx.base.as_ptr().add(addr as usize), len) };
        let result = f(frame);
        // Both smoltcp's cold-cache discovery and gateway refresh use this
        // queue. Coalesce even when the two run in consecutive polls.
        let request = arp_request(frame);
        if let Some(target) = request
            && let Some((last, sent)) = tx.last_request
            && last == target
            && now < sent + ARP_INTERVAL
        {
            tx.free.push(addr);
            return result;
        }
        let mut writer = tx.ring.transmit(1);
        let is_queued = writer.insert_once(XdpDesc {
            addr,
            len: len as u32,
            options: 0,
        });
        writer.commit();
        drop(writer);
        if !is_queued {
            // The ring has a slot for every TX frame, but the kernel publishes
            // how far it has read only once per batch of descriptors it sends,
            // so the ring can look full right after a stall. The frame is lost.
            tx.free.push(addr);
        } else if let Some(target) = request {
            tx.last_request = Some((target, now));
        }
        // Copy mode transmits only from within sendto().
        tx.ring.wake();
        result
    }
}

/// Both senders emit Ethernet/IPv4 ARP without padding. Skip other sizes
/// before parsing so the TCP data path only needs a length check.
fn arp_request(bytes: &[u8]) -> Option<Ipv4Addr> {
    if bytes.len() != 42 {
        return None;
    }
    let frame = EthernetFrame::new_unchecked(bytes);
    if frame.ethertype() != EthernetProtocol::Arp {
        return None;
    }
    let packet = ArpPacket::new_checked(frame.payload()).ok()?;
    let ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        target_protocol_addr,
        ..
    } = ArpRepr::parse(&packet).ok()?
    else {
        return None;
    };
    Some(target_protocol_addr)
}

struct Queue {
    id: u32,
    fill: FillQueue,
    rx: RingRx,
    /// Start of `_area`.
    base: NonNull<u8>,
    /// The queue's frames, unmapped once the queue is dropped. The kernel pins
    /// the pages while a socket uses them, so unmapping before it has released
    /// a closing socket is safe.
    _area: MmapMut,
}

/// A frame the kernel handed over on a queue's RX ring. It stays ours until
/// [`Queue::recycle`] consumes it, so its bytes cannot be read after the
/// kernel may write the frame again.
struct Received(XdpDesc);

impl Received {
    /// Returns whether the packet continues in the next frame.
    fn is_continued(&self) -> bool {
        self.0.options & XDP_PKT_CONTD != 0
    }
}

impl Queue {
    /// Binds a socket to queue `id`, on frames of its own. Also returns the TX
    /// and completion rings for queue 0.
    fn open(
        name: &CString,
        id: u32,
        multi_buffer: bool,
    ) -> io::Result<(Self, Option<(RingTx, CompletionQueue)>)> {
        let frames = if id == 0 { 2 * RING } else { RING };
        let mut area = MmapMut::map_anon((frames * FRAME_SIZE) as usize)?;
        let base = NonNull::new(area.as_mut_ptr()).expect("a mapping is never at address 0");
        let config = UmemConfig {
            fill_size: RING,
            complete_size: RING,
            frame_size: FRAME_SIZE,
            headroom: 0,
            flags: 0,
        };
        // SAFETY: the mapping is page aligned and as long as `frames` frames,
        // and the queue keeps it for as long as it uses the socket's rings.
        let umem = unsafe { Umem::new(config, NonNull::slice_from_raw_parts(base, area.len())) }
            .map_err(errno)?;

        let mut info = IfInfo::invalid();
        info.from_name(name).map_err(errno)?;
        info.set_queue(id);
        let socket = Socket::with_shared(&info, &umem).map_err(errno)?;
        let (mut fill, completion) = umem.fq_cq(&socket).map_err(errno)?.into_parts();
        let user = umem
            .rx_tx(
                &socket,
                &SocketConfig {
                    rx_size: NonZeroU32::new(RING),
                    tx_size: if id == 0 { NonZeroU32::new(RING) } else { None },
                    bind_flags: SocketConfig::XDP_BIND_COPY
                        | SocketConfig::XDP_BIND_NEED_WAKEUP
                        | if multi_buffer { XDP_USE_SG } else { 0 },
                },
            )
            .map_err(errno)?;
        let rx = user.map_rx().map_err(errno)?;
        let tx = if id == 0 {
            Some((user.map_tx().map_err(errno)?, completion))
        } else {
            None
        };

        let mut writer = fill.fill(RING);
        writer.insert((0..RING).map(|i| u64::from(i * FRAME_SIZE)));
        writer.commit();
        drop(writer);
        umem.bind(&user).map_err(errno)?;
        Ok((
            Self {
                id,
                fill,
                rx,
                base,
                _area: area,
            },
            tx,
        ))
    }

    fn pop(&mut self) -> Option<Received> {
        let mut reader = self.rx.receive(1);
        let desc = reader.read();
        reader.release();
        desc.map(Received)
    }

    /// Returns the bytes of a frame received on this queue.
    fn bytes(&self, frame: &Received) -> &[u8] {
        // SAFETY: the kernel puts only descriptors inside this queue's area on
        // its RX ring, and does not write a frame it handed over until
        // `recycle` returns it on the fill ring; `recycle` consumes `frame`, so
        // it has not happened yet.
        unsafe {
            std::slice::from_raw_parts(
                self.base.as_ptr().add(frame.0.addr as usize),
                frame.0.len as usize,
            )
        }
    }

    /// Hands a received frame back to the kernel.
    fn recycle(&mut self, frame: Received) {
        // The fill ring holds every RX frame, so there is always room.
        let mut writer = self.fill.fill(1);
        writer.insert_once(frame.0.addr - frame.0.addr % u64::from(FRAME_SIZE));
        writer.commit();
    }
}

/// Transmission goes through queue 0 only.
struct Tx {
    ring: RingTx,
    completion: CompletionQueue,
    last_request: Option<(Ipv4Addr, Instant)>,
    /// Start of queue 0's frames, which the device keeps alongside.
    base: NonNull<u8>,
    /// Umem offsets of frames neither in the TX ring nor awaiting completion.
    free: Vec<u64>,
    /// Receives the frames sent while every TX frame is in use; they are lost.
    spare: Vec<u8>,
}

impl Tx {
    /// Takes back the frames whose transmission completed.
    fn reap(&mut self) {
        let mut reader = self.completion.complete(RING);
        self.free.extend(reader.by_ref());
        reader.release();
    }
}

fn errno(e: Errno) -> io::Error {
    io::Error::from_raw_os_error(e.get_raw())
}
