//! AF_XDP sockets on every receive queue of an interface, exposed to smoltcp as
//! one Ethernet device.

use std::{
    alloc::{Layout, alloc_zeroed},
    ffi::CString,
    io,
    num::NonZeroU32,
    os::fd::BorrowedFd,
    ptr::NonNull,
};

use smoltcp::{
    phy::{self, Checksum, DeviceCapabilities, Medium},
    time::Instant,
    wire::EthernetAddress,
};
use tracing::warn;
use xdpilone::{
    CompletionQueue, Errno, FillQueue, IfInfo, RingRx, RingTx, Socket, SocketConfig, Umem,
    UmemConfig, xdp::XdpDesc,
};

const FRAME: u32 = 4096;
/// Bind flag letting a packet larger than a frame arrive spread over several
/// (Linux 6.6). Generic XDP sees packets after GRO, and veth passes on GSO
/// packets whole, so packets of up to 64 KiB arrive regardless of the MSS.
const XDP_USE_SG: u16 = 1 << 4;
/// Descriptor option: the packet continues in the next descriptor.
const XDP_PKT_CONTD: u32 = 1;
/// Size of every ring, and the number of frames each queue posts for receiving.
/// Queue 0 has as many frames again for transmitting, so neither the fill nor
/// the TX ring can overflow.
const RING: u32 = 256;
/// Ethernet frame without FCS for an IP MTU of 1280, which bounds the MSS
/// sukima advertises. Frames above the interface MTU are dropped below XDP, so
/// this keeps sukima working when the interface MTU is lowered down to 1280; it
/// also avoids path MTU black holes, since smoltcp ignores ICMP "fragmentation
/// needed".
const MTU: usize = 1280 + 14;

pub struct Device {
    mac: EthernetAddress,
    queues: Vec<Queue>,
    tx: Tx,
    /// Queue to look at first on the next receive, so no queue starves.
    next: usize,
    /// A packet spread over several frames, copied together.
    packet: Vec<u8>,
}

struct Queue {
    id: u32,
    fill: FillQueue,
    rx: RingRx,
    base: NonNull<u8>,
}

/// Transmission goes through queue 0 only.
struct Tx {
    ring: RingTx,
    completion: CompletionQueue,
    base: NonNull<u8>,
    /// Umem offsets of frames neither in the TX ring nor awaiting completion.
    free: Vec<u64>,
    /// Receives the frames sent while every TX frame is in use; they are lost.
    spare: Vec<u8>,
}

impl Device {
    /// Opens a copy-mode socket on each receive queue of `interface`.
    pub fn open(interface: &str) -> io::Result<Self> {
        let mac = std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))?
            .trim()
            .parse()
            .map_err(|()| io::Error::other(format!("{interface} has no Ethernet address")))?;
        let queues = std::fs::read_dir(format!("/sys/class/net/{interface}/queues"))?
            .filter(|e| {
                e.as_ref()
                    .is_ok_and(|e| e.file_name().to_string_lossy().starts_with("rx-"))
            })
            .count() as u32;
        let name = CString::new(interface).map_err(io::Error::other)?;
        let mut sg = true;
        let mut tx = None;
        let queues = (0..queues)
            .map(|id| {
                let frames = if id == 0 { 2 * RING } else { RING };
                let base = area(frames)?;
                let (queue, ring) = match Queue::open(&name, id, base, sg) {
                    // Kernels before 6.6 reject the flag.
                    Err(e) if sg && e.kind() == io::ErrorKind::InvalidInput => {
                        warn!(
                            "{interface}: AF_XDP has no multi-buffer support (Linux < 6.6); \
                             received packets larger than a frame are dropped and left to \
                             retransmission"
                        );
                        sg = false;
                        Queue::open(&name, id, base, sg)?
                    }
                    opened => opened?,
                };
                if let Some((ring, completion)) = ring {
                    tx = Some(Tx {
                        ring,
                        completion,
                        base: queue.base,
                        free: (RING..2 * RING).map(|i| u64::from(i * FRAME)).collect(),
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

    /// The socket of each receive queue, for the XSKMAP and for readiness
    /// polling.
    pub fn sockets(&self) -> impl Iterator<Item = (u32, BorrowedFd<'_>)> {
        self.queues.iter().map(|q| {
            // SAFETY: the fd belongs to the queue's rings and stays open as
            // long as `self`.
            (q.id, unsafe { BorrowedFd::borrow_raw(q.rx.as_raw_fd()) })
        })
    }
}

/// Memory for `frames` frames. It is never freed: the kernel keeps writing
/// received frames into it for as long as the socket lives, which is the whole
/// process.
fn area(frames: u32) -> io::Result<NonNull<u8>> {
    let layout = Layout::from_size_align((frames * FRAME) as usize, FRAME as usize)
        .map_err(io::Error::other)?;
    // SAFETY: the layout has a non-zero size.
    NonNull::new(unsafe { alloc_zeroed(layout) })
        .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))
}

impl Queue {
    /// Binds a socket to queue `id` with its frames at `base`, from [`area`].
    /// Also returns the TX and completion rings for queue 0.
    fn open(
        name: &CString,
        id: u32,
        base: NonNull<u8>,
        sg: bool,
    ) -> io::Result<(Self, Option<(RingTx, CompletionQueue)>)> {
        let frames = if id == 0 { 2 * RING } else { RING };
        let area = NonNull::slice_from_raw_parts(base, (frames * FRAME) as usize);
        let config = UmemConfig {
            fill_size: RING,
            complete_size: RING,
            frame_size: FRAME,
            headroom: 0,
            flags: 0,
        };
        // SAFETY: the area is page aligned, as long as `frames` frames and
        // lives forever.
        let umem = unsafe { Umem::new(config, area) }.map_err(errno)?;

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
                        | if sg { XDP_USE_SG } else { 0 },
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
        writer.insert((0..RING).map(|i| u64::from(i * FRAME)));
        writer.commit();
        drop(writer);
        umem.bind(&user).map_err(errno)?;
        Ok((Self { id, fill, rx, base }, tx))
    }

    fn pop(&mut self) -> Option<XdpDesc> {
        let mut reader = self.rx.receive(1);
        let desc = reader.read();
        reader.release();
        desc
    }

    /// The bytes of a frame the kernel handed over through the RX ring.
    fn frame(&self, desc: &XdpDesc) -> &[u8] {
        // SAFETY: the kernel gets the frame back only through `recycle`.
        unsafe {
            std::slice::from_raw_parts(
                self.base.as_ptr().add(desc.addr as usize),
                desc.len as usize,
            )
        }
    }

    /// Hands a received frame back to the kernel.
    fn recycle(&mut self, desc: &XdpDesc) {
        // The fill ring holds every RX frame, so there is always room.
        let mut writer = self.fill.fill(1);
        writer.insert_once(desc.addr - desc.addr % u64::from(FRAME));
        writer.commit();
    }
}

impl Tx {
    fn reap(&mut self) {
        let mut reader = self.completion.complete(RING);
        self.free.extend(reader.by_ref());
        reader.release();
    }
}

fn errno(e: Errno) -> io::Error {
    io::Error::from_raw_os_error(e.get_raw())
}

impl phy::Device for Device {
    type RxToken<'a> = RxToken<'a>;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: Instant) -> Option<(RxToken<'_>, TxToken<'_>)> {
        self.tx.reap();
        let n = self.queues.len();
        let (i, desc) = (0..n)
            .map(|k| (self.next + k) % n)
            .find_map(|i| Some((i, self.queues[i].pop()?)))?;
        self.next = i + 1;
        let queue = &mut self.queues[i];
        let rx = if desc.options & XDP_PKT_CONTD == 0 {
            RxToken(Rx::Frame { queue, desc })
        } else {
            self.packet.clear();
            let mut desc = desc;
            loop {
                self.packet.extend_from_slice(queue.frame(&desc));
                queue.recycle(&desc);
                if desc.options & XDP_PKT_CONTD == 0 {
                    break;
                }
                desc = queue
                    .pop()
                    .expect("the kernel submits all frames of a packet at once");
            }
            RxToken(Rx::Packet(&self.packet))
        };
        Some((rx, TxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _: Instant) -> Option<TxToken<'_>> {
        self.tx.reap();
        Some(TxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU;
        // TCP and UDP checksums of received frames are not verified. Frames
        // from a sender on the same machine (veth, a hypervisor's virtio) and
        // frames merged by GRO carry only the pseudo-header checksum, which
        // the kernel would have marked as such, but AF_XDP passes on only the
        // bytes. The IP header checksum is still verified.
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps
    }
}

pub struct RxToken<'a>(Rx<'a>);

enum Rx<'a> {
    /// A packet in one frame, handed back to the kernel once consumed.
    Frame { queue: &'a mut Queue, desc: XdpDesc },
    /// A packet copied together from several frames.
    Packet(&'a [u8]),
}

impl phy::RxToken for RxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        match &self.0 {
            Rx::Frame { queue, desc } => f(queue.frame(desc)),
            Rx::Packet(packet) => f(packet),
        }
    }
}

impl Drop for RxToken<'_> {
    fn drop(&mut self) {
        if let Rx::Frame { queue, desc } = &mut self.0 {
            queue.recycle(desc);
        }
    }
}

pub struct TxToken<'a>(&'a mut Tx);

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let tx = self.0;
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
        // The TX ring has a slot for every TX frame, so the insert cannot fail.
        let mut writer = tx.ring.transmit(1);
        writer.insert_once(XdpDesc {
            addr,
            len: len as u32,
            options: 0,
        });
        writer.commit();
        drop(writer);
        // Copy mode transmits only from within sendto().
        tx.ring.wake();
        result
    }
}
