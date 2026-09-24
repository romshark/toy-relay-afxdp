//! One `AF_XDP` socket: the mirror of underlay/afxdp/afxdp.go and relay-c/xsk.c,
//! with the same defaults, the same ring geometry, the same fallbacks and the
//! same 16 bytes of TX metadata headroom.
//!
//! The UMEM is an anonymous mapping this process owns and hands to the kernel
//! by address; frames in it are reached by ordinary slicing. The NIC writes
//! received frames into it by DMA while the process holds slices of it, which
//! is sound because a slice only ever covers a frame the process owns: one
//! taken from the RX ring and not yet returned to the fill ring, or one taken
//! from the TX freelist and not yet submitted. Nothing in the types says so;
//! the ring discipline does. The four rings are the kernel's memory mapped
//! in, and live in [`ring`], the one module with `unsafe` in it. Everything
//! the kernel is asked for goes through rustix's typed `AF_XDP` socket
//! options, so no socket option's struct is laid out by hand; the one layout
//! written here is `struct xsk_tx_metadata`'s, in [`write_tx_metadata`].

mod ring;

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use anyhow::{Context, Result, ensure};
use memmap2::{MmapMut, MmapOptions};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::net::sockopt;
use rustix::net::xdp::{
    SocketAddrXdp, SocketAddrXdpFlags, SocketAddrXdpWithSharedUmem, XDP_PGOFF_RX_RING,
    XDP_PGOFF_TX_RING, XDP_UMEM_PGOFF_COMPLETION_RING, XDP_UMEM_PGOFF_FILL_RING, XdpOptionsFlags,
    XdpRingOffset, XdpUmemReg, XdpUmemRegFlags,
};
use rustix::net::{AddressFamily, SendFlags, SocketType};

use ring::{ADDR_BYTES, DESC_BYTES, Offsets, Ring};

pub const DEFAULT_NUM_FRAMES: u32 = 4096;
pub const DEFAULT_FRAME_SIZE: u32 = 2048;
pub const DEFAULT_RING: u32 = 2048;
pub const DEFAULT_BATCH: u32 = 64;
/// Larger batches cause latency spikes and hurt copy mode; `AF_XDP` works best
/// with modest ones.
pub const MAX_BATCH: u32 = 256;
/// The `struct xsk_tx_metadata` prepended to each TX frame when the kernel
/// accepts the registration: 8 bytes of flags, then `csum_start` and
/// `csum_offset`, then padding.
pub const TX_MD_LEN: u32 = 16;

// From linux/if_xdp.h. rustix names most of the AF_XDP ABI; these three,
// which arrived with TX metadata in 6.8, it does not yet.
const XDP_UMEM_TX_METADATA_LEN: u32 = 1 << 2;
const XDP_TXMD_FLAGS_CHECKSUM: u64 = 1 << 1;
const XDP_TX_METADATA: u32 = 1 << 1;

/// 2 MiB huge pages: `MAP_HUGE_2MB` is 21 << `MAP_HUGE_SHIFT`.
const HUGE_2MB_SHIFT: u8 = 21;

/// How to open a socket. Zero means the default, as in afxdp.SocketConfig.
#[derive(Debug, Clone, Copy, Default)]
pub struct Config {
    pub queue: u32,
    pub num_frames: u32,
    pub frame_size: u32,
    pub rx_size: u32,
    pub tx_size: u32,
    pub cq_size: u32,
    pub batch: u32,
    /// Transmit only: no RX ring, no fill-ring frames, every frame in the TX
    /// freelist. The interface it binds to must be in XDP mode all the same.
    pub tx_only: bool,
    pub prefer_zerocopy: bool,
    /// Makes a declined zero-copy bind an error, preventing a zero-copy row
    /// from recording copy-mode results. Mirrors underlay/afxdp's
    /// `SocketConfig.NoZerocopyFallback`.
    pub no_fallback: bool,
}

impl Config {
    /// afxdp.SocketConfig.ValidateAndSetDefaults.
    fn resolve(mut self) -> Result<Self> {
        if self.num_frames == 0 {
            self.num_frames = DEFAULT_NUM_FRAMES;
        }
        if self.frame_size == 0 {
            self.frame_size = DEFAULT_FRAME_SIZE;
        }
        if self.tx_only {
            self.rx_size = 0;
        } else if self.rx_size == 0 {
            self.rx_size = DEFAULT_RING;
        }
        if self.tx_size == 0 {
            self.tx_size = DEFAULT_RING;
        }
        if self.cq_size == 0 {
            self.cq_size = DEFAULT_RING;
        }
        if self.batch == 0 {
            self.batch = DEFAULT_BATCH;
        }
        self.batch = self.batch.min(MAX_BATCH);
        let page = rustix::param::page_size();
        ensure!(
            self.frame_size as usize <= page,
            "frame size {} exceeds the page size {page}",
            self.frame_size
        );
        ensure!(
            self.num_frames >= self.tx_size + self.rx_size,
            "{} frames cannot back a TX ring of {} and an RX ring of {}",
            self.num_frames,
            self.tx_size,
            self.rx_size
        );
        Ok(self)
    }
}

/// A received frame: where it is in the UMEM and how long it is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
}

/// Where the NIC should start checksumming a submitted frame and where to put
/// the result, both relative to the start of the packet.
#[derive(Debug, Clone, Copy)]
pub struct CsumOffload {
    pub start: u16,
    pub offset: u16,
}

/// The kernel's `struct xdp_statistics`: monotonic totals since the socket was created.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    pub rx_dropped: u64,
    pub rx_invalid_descs: u64,
    pub tx_invalid_descs: u64,
    pub rx_ring_full: u64,
    pub rx_fill_ring_empty_descs: u64,
    pub tx_ring_empty_descs: u64,
}

/// An `AF_XDP` socket bound to one queue of one device, with its UMEM and rings.
pub struct Socket {
    fd: OwnedFd,
    umem: MmapMut,
    conf: Config,
    /// The metadata headroom the kernel accepted: [`TX_MD_LEN`] or 0.
    tx_md_len: u32,
    zerocopy: bool,
    csum_offload: bool,
    rx: Option<Ring>,
    tx: Ring,
    fq: Ring,
    cq: Ring,
    /// The TX freelist: every frame the receive ring does not own, as a stack.
    free_frames: Vec<u64>,
}

impl Socket {
    /// Opens, registers and binds a socket on queue `conf.queue` of `ifindex`.
    /// The caller registers it in the XDP program's socket map. A receiving
    /// socket's fill ring holds frames `[0, rx_size)` before the bind, as
    /// afxdp.Open's does, so no frame redirected to it finds the ring empty.
    pub fn open(conf: Config, ifindex: u32) -> Result<Self> {
        let c = conf.resolve()?;
        // rustix opens every descriptor close-on-exec, which matters here: a
        // socket leaked into a child keeps the UMEM pinned and the queue owned.
        let fd = rustix::net::socket(AddressFamily::XDP, SocketType::RAW, None)
            .context("open an AF_XDP socket")?;

        let umem_len = c.num_frames as usize * c.frame_size as usize;
        let umem = map_umem(umem_len)?;

        // Register with TX metadata headroom; a kernel that does not know the
        // flag refuses, and the socket then lives without offload.
        let mut reg = XdpUmemReg {
            addr: umem.as_ptr() as u64,
            len: umem_len as u64,
            chunk_size: c.frame_size,
            headroom: 0,
            flags: XdpUmemRegFlags::from_bits_retain(XDP_UMEM_TX_METADATA_LEN),
            tx_metadata_len: TX_MD_LEN,
        };
        let has_md = sockopt::set_xdp_umem_reg(&fd, reg).is_ok();
        if !has_md {
            reg.flags = XdpUmemRegFlags::empty();
            reg.tx_metadata_len = 0;
            sockopt::set_xdp_umem_reg(&fd, reg).context("register the UMEM")?;
        }

        // A UMEM-owning socket must register a fill and a completion ring even
        // to transmit only; the TX-only socket's fill ring is never populated.
        let fill = if c.tx_only { c.cq_size } else { c.rx_size };
        sockopt::set_xdp_umem_fill_ring_size(&fd, fill).context("size the fill ring")?;
        sockopt::set_xdp_umem_completion_ring_size(&fd, c.cq_size)
            .context("size the completion ring")?;
        sockopt::set_xdp_tx_ring_size(&fd, c.tx_size).context("size the TX ring")?;
        if !c.tx_only {
            sockopt::set_xdp_rx_ring_size(&fd, c.rx_size).context("size the RX ring")?;
        }

        let off = sockopt::xdp_mmap_offsets(&fd).context("read the ring offsets")?;
        let tx = Ring::map(
            fd.as_fd(),
            offsets(&off.tx)?,
            XDP_PGOFF_TX_RING,
            c.tx_size,
            DESC_BYTES,
            true,
        )
        .context("map the TX ring")?;
        let rx = if c.tx_only {
            None
        } else {
            Some(
                Ring::map(
                    fd.as_fd(),
                    offsets(&off.rx)?,
                    XDP_PGOFF_RX_RING,
                    c.rx_size,
                    DESC_BYTES,
                    false,
                )
                .context("map the RX ring")?,
            )
        };
        let mut fq = Ring::map(
            fd.as_fd(),
            offsets(&off.fr)?,
            XDP_UMEM_PGOFF_FILL_RING,
            fill,
            ADDR_BYTES,
            false,
        )
        .context("map the fill ring")?;
        // Frames [0, rx_size) are the fill ring's, once; the TX freelist
        // holds the rest, so no frame is in both.
        if !c.tx_only {
            let frame = u64::from(c.frame_size);
            fq.push_addrs((0..c.rx_size).map(|i| u64::from(i) * frame));
        }
        let cq = Ring::map(
            fd.as_fd(),
            offsets(&off.cr)?,
            XDP_UMEM_PGOFF_COMPLETION_RING,
            c.cq_size,
            ADDR_BYTES,
            false,
        )
        .context("map the completion ring")?;

        // Zero-copy with need-wakeup, falling back to copy mode on the errnos
        // drivers use to decline; mlx5 says EINVAL.
        let flags = |zerocopy: bool| {
            SocketAddrXdpFlags::XDP_USE_NEED_WAKEUP
                | if zerocopy {
                    SocketAddrXdpFlags::XDP_ZEROCOPY
                } else {
                    SocketAddrXdpFlags::XDP_COPY
                }
        };
        let mut zerocopy = c.prefer_zerocopy;
        if let Err(e) =
            rustix::net::bind(&fd, &SocketAddrXdp::new(flags(zerocopy), ifindex, c.queue))
        {
            let declined = matches!(e, Errno::PROTONOSUPPORT | Errno::OPNOTSUPP | Errno::INVAL);
            ensure!(
                !(zerocopy && c.no_fallback),
                "bind the socket in zero-copy mode: {e}"
            );
            ensure!(zerocopy && declined, "bind the socket: {e}");
            zerocopy = false;
            rustix::net::bind(&fd, &SocketAddrXdp::new(flags(false), ifindex, c.queue))
                .context("bind the socket in copy mode")?;
        }

        let free_frames: Vec<u64> = (c.rx_size..c.num_frames)
            .map(|i| u64::from(i) * u64::from(c.frame_size))
            .collect();

        // Offload needs the headroom, zero-copy, and a device that says so.
        // If the device cannot be asked, stay conservative: a partial checksum
        // that escapes without completion is a corrupt packet on the wire.
        let dev_csum = has_md && crate::net::netdev_tx_checksum(ifindex).unwrap_or(false);

        Ok(Self {
            fd,
            umem,
            conf: c,
            tx_md_len: if has_md { TX_MD_LEN } else { 0 },
            zerocopy,
            csum_offload: has_md && zerocopy && dev_csum,
            rx,
            tx,
            fq,
            cq,
            free_frames,
        })
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub const fn is_zerocopy(&self) -> bool {
        self.zerocopy
    }

    /// Whether [`Socket::submit`] may ask the NIC for the checksum.
    pub const fn is_csum_offload(&self) -> bool {
        self.csum_offload
    }

    /// Blocks until the socket is readable or `timeout_ms` passes. A signal
    /// arriving in the meantime is not an error; the caller's loop checks why.
    pub fn wait(&self, timeout_ms: u32) -> Result<()> {
        let mut fds = [PollFd::from_borrowed_fd(self.fd.as_fd(), PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: i64::from(timeout_ms / 1000),
            tv_nsec: i64::from(timeout_ms % 1000) * 1_000_000,
        };
        match rustix::event::poll(&mut fds, Some(&timeout)) {
            Ok(_) | Err(Errno::INTR) => Ok(()),
            Err(e) => Err(e).context("poll"),
        }
    }

    /// Takes up to `out.len()` descriptors from the RX ring and returns the
    /// ones it filled.
    pub fn recv<'a>(&mut self, out: &'a mut [Desc]) -> &'a [Desc] {
        let n = match &mut self.rx {
            Some(rx) => rx.pop_descs(out),
            None => 0,
        };
        &out[..n]
    }

    /// The bytes of a received frame. They stay valid, and stay this frame's,
    /// until the descriptor goes back through [`Socket::release`].
    pub fn frame(&self, d: &Desc) -> &[u8] {
        let start = d.addr as usize;
        &self.umem[start..start + d.len as usize]
    }

    /// Returns received frames to the fill ring, a batch at a time.
    pub fn release(&mut self, descs: &[Desc]) {
        self.fq.push_addrs(descs.iter().map(|d| d.addr));
    }

    /// Reclaims up to `max` completed TX frames into the freelist and returns
    /// how many. The kernel completes the address it was given, which points
    /// past the metadata headroom; frames are aligned chunks, so masking the
    /// low bits recovers the base.
    pub fn poll_completions(&mut self, max: u32) -> u32 {
        let base_mask = !(u64::from(self.conf.frame_size) - 1);
        let free = &mut self.free_frames;
        self.cq.pop_addrs(max, |addr| free.push(addr & base_mask))
    }

    /// Pops a TX frame and returns its base address, or `None` if none is
    /// free even after reclaiming completions. The packet goes at
    /// [`Socket::frame_mut`].
    pub fn next_frame(&mut self) -> Option<u64> {
        if self.free_frames.is_empty() {
            self.poll_completions(self.conf.batch);
        }
        self.free_frames.pop()
    }

    /// How many bytes of packet a TX frame holds.
    pub const fn tx_frame_len(&self) -> usize {
        (self.conf.frame_size - self.tx_md_len) as usize
    }

    /// The writable packet area of a TX frame from [`Socket::next_frame`]:
    /// the frame less the metadata headroom in front of it.
    pub fn frame_mut(&mut self, addr: u64) -> &mut [u8] {
        let start = addr as usize + self.tx_md_len as usize;
        let len = self.tx_frame_len();
        &mut self.umem[start..start + len]
    }

    /// Publishes a batch of frames to the TX ring, with checksum metadata if
    /// asked. Waits for ring space if it has to; nothing reaches the NIC
    /// until [`Socket::flush_tx`].
    pub fn submit(
        &mut self,
        addrs: &[u64],
        lens: &[u32],
        offload: Option<CsumOffload>,
    ) -> Result<()> {
        debug_assert_eq!(addrs.len(), lens.len());
        let n = u32::try_from(addrs.len()).context("batch too large")?;
        let idx = loop {
            if let Some(idx) = self.tx.reserve(n) {
                break idx;
            }
            // Publish what is reserved before waiting on it, or the kernel
            // has nothing to complete and this spins forever.
            self.tx.publish();
            if self.poll_completions(self.conf.batch) == 0 {
                self.kick()?;
            }
        };
        let md = u64::from(self.tx_md_len);
        for (i, (&addr, &len)) in addrs.iter().zip(lens).enumerate() {
            let mut options = 0;
            if let Some(c) = offload {
                // In the frame's own headroom, immediately before the packet:
                // memory the caller has just written next to.
                write_tx_metadata(&mut self.umem[addr as usize..][..TX_MD_LEN as usize], c);
                options = XDP_TX_METADATA;
            }
            self.tx
                .write_desc(idx.wrapping_add(i as u32), addr + md, len, options);
        }
        Ok(())
    }

    /// Commits the producer index and rings the doorbell if the kernel asked
    /// for one. With `XDP_USE_NEED_WAKEUP` a relay that keeps the NIC busy is
    /// rarely asked.
    pub fn flush_tx(&mut self) -> Result<()> {
        self.tx.publish();
        if self.tx.needs_wakeup() {
            self.kick()?;
        }
        Ok(())
    }

    fn kick(&self) -> Result<()> {
        kick(self.fd.as_fd())
    }

    /// A mutable window into this socket's UMEM: `len` bytes at `addr`.
    ///
    /// It's how a relay that shares this UMEM with a [`SharedTx`] rewrites a
    /// received frame where it lies, and writes the TX metadata in front of
    /// it. Ordinary bounds-checked slicing: the caller is naming a frame it
    /// holds, between [`Socket::recv`] and [`Socket::release_addrs`].
    pub fn umem_mut(&mut self, addr: u64, len: usize) -> &mut [u8] {
        &mut self.umem[addr as usize..][..len]
    }

    /// Returns frames to the fill ring by address, for frames that came back
    /// through a [`SharedTx`]'s completion ring rather than from
    /// [`Socket::recv`].
    pub fn release_addrs(&mut self, addrs: &[u64]) {
        self.fq.push_addrs(addrs.iter().copied());
    }

    /// The metadata headroom the UMEM was registered with, which
    /// [`SharedTx::submit`] expects in front of every address it is given.
    pub const fn tx_metadata_len(&self) -> usize {
        self.tx_md_len as usize
    }

    pub fn stats(&self) -> Result<Stats> {
        stats(self.fd.as_fd())
    }
}

/// A zero-length send is the `AF_XDP` doorbell. `EAGAIN`, `EBUSY` and
/// `ENOBUFS` leave the descriptors in the ring for the next one, as in
/// relay-c's kick and afxdp's wakeupTxQueue.
fn kick(fd: BorrowedFd<'_>) -> Result<()> {
    match rustix::net::send(fd, &[], SendFlags::DONTWAIT) {
        Ok(_) | Err(Errno::AGAIN | Errno::BUSY | Errno::NOBUFS) => Ok(()),
        Err(e) => Err(e).context("wake the transmit ring"),
    }
}

fn stats(fd: BorrowedFd<'_>) -> Result<Stats> {
    let s = sockopt::xdp_statistics(fd).context("XDP_STATISTICS")?;
    Ok(Stats {
        rx_dropped: s.rx_dropped,
        rx_invalid_descs: s.rx_invalid_descs,
        tx_invalid_descs: s.tx_invalid_descs,
        rx_ring_full: s.rx_ring_full.unwrap_or(0),
        rx_fill_ring_empty_descs: s.rx_fill_ring_empty_descs.unwrap_or(0),
        tx_ring_empty_descs: s.tx_ring_empty_descs.unwrap_or(0),
    })
}

/// Writes the TX metadata the NIC reads when a descriptor carries
/// `XDP_TX_METADATA`, into the [`TX_MD_LEN`] bytes immediately before a
/// packet. [`Socket::submit`] calls it for a frame it handed out; a relay
/// transmitting a received frame through a [`SharedTx`] calls it itself,
/// because that memory belongs to the receiving socket and not to the
/// transmitting one.
pub fn write_tx_metadata(md: &mut [u8], c: CsumOffload) {
    md[..8].copy_from_slice(&XDP_TXMD_FLAGS_CHECKSUM.to_ne_bytes());
    md[8..10].copy_from_slice(&c.start.to_ne_bytes());
    md[10..12].copy_from_slice(&c.offset.to_ne_bytes());
}

/// A transmit-only socket bound to another [`Socket`]'s UMEM. It owns TX,
/// completion, and required fill rings, but not the UMEM or frame bytes.
pub struct SharedTx {
    fd: OwnedFd,
    conf: Config,
    frame_size: u32,
    tx_md_len: u32,
    zerocopy: bool,
    csum_offload: bool,
    tx: Ring,
    /// Registered because the kernel requires one per device and queue a umem
    /// is shared with; never written to, since this socket never receives.
    _fq: Ring,
    cq: Ring,
    /// Frames a full transmit ring made [`SharedTx::submit`] reclaim, waiting
    /// to be handed to [`SharedTx::completed`] like any other completion.
    reclaimed: Vec<u64>,
}

impl SharedTx {
    /// Opens a shared-UMEM socket after owner is bound. The bind inherits mode
    /// and need-wakeup flags and registers per-device fill and completion rings.
    pub fn open(conf: Config, ifindex: u32, owner: &Socket) -> Result<Self> {
        ensure!(
            conf.tx_only,
            "a shared-UMEM socket here is transmit-only; set tx_only"
        );
        let mut conf = conf;
        conf.num_frames = owner.conf.num_frames;
        conf.frame_size = owner.conf.frame_size;
        let c = conf.resolve()?;
        let fd = rustix::net::socket(AddressFamily::XDP, SocketType::RAW, None)
            .context("open an AF_XDP socket")?;

        sockopt::set_xdp_umem_fill_ring_size(&fd, c.cq_size).context("size the fill ring")?;
        sockopt::set_xdp_umem_completion_ring_size(&fd, c.cq_size)
            .context("size the completion ring")?;
        sockopt::set_xdp_tx_ring_size(&fd, c.tx_size).context("size the TX ring")?;

        let off = sockopt::xdp_mmap_offsets(&fd).context("read the ring offsets")?;
        let tx = Ring::map(
            fd.as_fd(),
            offsets(&off.tx)?,
            XDP_PGOFF_TX_RING,
            c.tx_size,
            DESC_BYTES,
            true,
        )
        .context("map the TX ring")?;
        let fq = Ring::map(
            fd.as_fd(),
            offsets(&off.fr)?,
            XDP_UMEM_PGOFF_FILL_RING,
            c.cq_size,
            ADDR_BYTES,
            false,
        )
        .context("map the fill ring")?;
        let cq = Ring::map(
            fd.as_fd(),
            offsets(&off.cr)?,
            XDP_UMEM_PGOFF_COMPLETION_RING,
            c.cq_size,
            ADDR_BYTES,
            false,
        )
        .context("map the completion ring")?;

        rustix::net::bind(
            &fd,
            &SocketAddrXdpWithSharedUmem {
                addr: SocketAddrXdp::new(SocketAddrXdpFlags::XDP_SHARED_UMEM, ifindex, c.queue),
                shared_umem_fd: owner.fd.as_fd(),
            },
        )
        .context("bind the socket over the shared UMEM")?;

        // The mode was inherited; ask the kernel which one rather than assume.
        let zerocopy = sockopt::xdp_options(&fd)
            .context("XDP_OPTIONS")?
            .contains(XdpOptionsFlags::XDP_OPTIONS_ZEROCOPY);
        let dev_csum =
            owner.tx_md_len > 0 && crate::net::netdev_tx_checksum(ifindex).unwrap_or(false);

        Ok(Self {
            fd,
            conf: c,
            frame_size: c.frame_size,
            tx_md_len: owner.tx_md_len,
            zerocopy,
            csum_offload: owner.tx_md_len > 0 && zerocopy && dev_csum,
            tx,
            _fq: fq,
            cq,
            reclaimed: Vec::new(),
        })
    }

    pub const fn is_zerocopy(&self) -> bool {
        self.zerocopy
    }

    /// Whether the NIC on this device will compute checksums for frames
    /// submitted with metadata. The caller writes that metadata itself, with
    /// [`write_tx_metadata`].
    pub const fn is_csum_offload(&self) -> bool {
        self.csum_offload
    }

    /// Publishes a batch of frames to the TX ring. Each address names the
    /// metadata headroom, `tx_metadata_len` bytes in front of the packet, as
    /// [`Socket::submit`]'s does, but the metadata itself has already been
    /// written by the caller, into the receiving socket's UMEM.
    pub fn submit(&mut self, addrs: &[u64], lens: &[u32], offload: bool) -> Result<()> {
        debug_assert_eq!(addrs.len(), lens.len());
        let n = u32::try_from(addrs.len()).context("batch too large")?;
        let idx = loop {
            if let Some(idx) = self.tx.reserve(n) {
                break idx;
            }
            // Publish what is reserved before waiting on it, or the kernel
            // has nothing to complete and this spins forever.
            self.tx.publish();
            if self.reclaim(self.conf.batch) == 0 {
                self.kick()?;
            }
        };
        let md = u64::from(self.tx_md_len);
        let options = if offload { XDP_TX_METADATA } else { 0 };
        for (i, (&addr, &len)) in addrs.iter().zip(lens).enumerate() {
            self.tx
                .write_desc(idx.wrapping_add(i as u32), addr + md, len, options);
        }
        Ok(())
    }

    pub fn flush_tx(&mut self) -> Result<()> {
        self.tx.publish();
        if self.tx.needs_wakeup() {
            self.kick()?;
        }
        Ok(())
    }

    /// Appends up to `max` frames the NIC has finished with to `out`, as base
    /// addresses for the owning socket's fill ring. Whatever a full transmit
    /// ring made [`SharedTx::submit`] reclaim is handed out first, so no frame
    /// is lost between the two.
    pub fn completed(&mut self, out: &mut Vec<u64>, max: u32) {
        let n = self.reclaimed.len().min(max as usize);
        out.extend(self.reclaimed.drain(..n));
        let left = max - n as u32;
        if left > 0 {
            let base_mask = !(u64::from(self.frame_size) - 1);
            self.cq.pop_addrs(left, |addr| out.push(addr & base_mask));
        }
    }

    fn reclaim(&mut self, max: u32) -> u32 {
        let base_mask = !(u64::from(self.frame_size) - 1);
        let r = &mut self.reclaimed;
        self.cq.pop_addrs(max, |addr| r.push(addr & base_mask))
    }

    fn kick(&self) -> Result<()> {
        kick(self.fd.as_fd())
    }

    pub fn stats(&self) -> Result<Stats> {
        stats(self.fd.as_fd())
    }
}

/// The UMEM: huge pages if the machine has them to give, so the TLB is not
/// the thing being measured; ordinary pages, populated, otherwise.
fn map_umem(len: usize) -> Result<MmapMut> {
    if let Ok(m) = MmapOptions::new()
        .len(len)
        .huge(Some(HUGE_2MB_SHIFT))
        .map_anon()
    {
        return Ok(m);
    }
    MmapOptions::new()
        .len(len)
        .populate()
        .map_anon()
        .context("map the UMEM")
}

fn offsets(off: &XdpRingOffset) -> Result<Offsets> {
    Ok(Offsets {
        producer: off.producer,
        consumer: off.consumer,
        desc: off.desc,
        flags: off.flags.context(
            "the kernel reports no ring flags; XDP_USE_NEED_WAKEUP needs Linux 5.4 or later",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_and_limits() {
        let c = Config {
            prefer_zerocopy: true,
            ..Config::default()
        }
        .resolve()
        .unwrap();
        assert_eq!(
            (c.num_frames, c.frame_size),
            (DEFAULT_NUM_FRAMES, DEFAULT_FRAME_SIZE)
        );
        assert_eq!(
            (c.rx_size, c.tx_size, c.cq_size, c.batch),
            (DEFAULT_RING, DEFAULT_RING, DEFAULT_RING, DEFAULT_BATCH)
        );

        let c = Config {
            tx_only: true,
            rx_size: 100,
            batch: 1000,
            ..Config::default()
        }
        .resolve()
        .unwrap();
        assert_eq!(c.rx_size, 0, "a TX-only socket has no RX ring");
        assert_eq!(c.batch, MAX_BATCH);

        assert!(
            Config {
                frame_size: 1 << 20,
                ..Config::default()
            }
            .resolve()
            .is_err(),
            "frame over a page"
        );
        assert!(
            Config {
                num_frames: 1024,
                ..Config::default()
            }
            .resolve()
            .is_err(),
            "too few frames"
        );
        // The relay's own geometry: half the frames to each ring.
        assert!(
            Config {
                num_frames: 8192,
                rx_size: 4096,
                tx_size: 4096,
                cq_size: 4096,
                ..Config::default()
            }
            .resolve()
            .is_ok()
        );
    }
}
