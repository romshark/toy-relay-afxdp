//! One `AF_XDP` ring as the kernel maps it into this process: a producer index,
//! a consumer index, a flags word and an array of slots, all of them shared
//! with the kernel, which reads and writes them concurrently.
//!
//! This is the one module in the relay that uses `unsafe`, and it uses it for
//! one thing: turning the bytes memmap2 mapped from the socket into
//! `&AtomicU32` and `&[AtomicU64]` views of that shared memory. The mapping
//! itself is a safe call (`MmapOptions::map_raw` hands out raw pointers, not
//! references), and everything after the two casts, every load, store and
//! index on the hot path, is ordinary safe code. A relaxed atomic load or
//! store compiles to the same `mov` a plain one does, so the atomics cost
//! nothing; they are what makes it well defined to share the memory with
//! another party, which plain references to it never could be.
//!
//! The indices and their orderings are the C relay's and the Go underlay's:
//! the kernel's index is loaded with acquire and this process's stored with
//! release, and the cached copies do the rest.
#![allow(unsafe_code)]

use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use anyhow::{Context, Result, ensure};
use memmap2::{MmapOptions, MmapRaw};

use super::Desc;

/// A 16-byte `struct xdp_desc` is two of the ring's u64 words: the address,
/// then the length in the low half and the options in the high half, on a
/// little-endian machine, which x86-64 and arm64 are.
const _: () = assert!(
    cfg!(target_endian = "little"),
    "descriptor slots are packed as little-endian u64 pairs"
);

/// Bytes per slot in the RX and TX rings (`struct xdp_desc`) and in the fill
/// and completion rings (a UMEM address).
pub const DESC_BYTES: usize = 16;
pub const ADDR_BYTES: usize = 8;

const XDP_RING_NEED_WAKEUP: u32 = 1 << 0;

/// Where the kernel put the pieces of a ring inside its mapping: the
/// `struct xdp_ring_offset` of `XDP_MMAP_OFFSETS`.
#[derive(Debug, Clone, Copy)]
pub struct Offsets {
    pub producer: u64,
    pub consumer: u64,
    pub desc: u64,
    pub flags: u64,
}

/// The mapping, and typed views into it.
struct RingMap {
    map: MmapRaw,
    producer: usize,
    consumer: usize,
    flags: usize,
    slots: usize,
    /// How many u64 words the slot array holds.
    nwords: usize,
}

impl RingMap {
    fn new(map: MmapRaw, off: Offsets, size: u32, slot_bytes: usize) -> Result<Self> {
        let slots = usize::try_from(off.desc)?;
        let nwords = (size as usize)
            .checked_mul(slot_bytes)
            .context("ring size overflows")?
            / 8;
        let this = Self {
            producer: usize::try_from(off.producer)?,
            consumer: usize::try_from(off.consumer)?,
            flags: usize::try_from(off.flags)?,
            slots,
            nwords,
            map,
        };
        // Everything `word32` and `words` rely on, checked once: each word is
        // inside the mapping and aligned for its type. The sums are checked
        // too, so an offset near usize::MAX cannot wrap past the test.
        let len = this.map.len();
        for off in [this.producer, this.consumer, this.flags] {
            ensure!(
                off.checked_add(4).is_some_and(|end| end <= len),
                "ring index at byte {off} lies beyond the {len}-byte mapping"
            );
            ensure!(
                this.at(off).align_offset(4) == 0,
                "ring index at byte {off} is not 4-byte aligned"
            );
        }
        ensure!(
            nwords
                .checked_mul(8)
                .and_then(|n| slots.checked_add(n))
                .is_some_and(|end| end <= len),
            "ring slots end beyond the {len}-byte mapping"
        );
        ensure!(
            this.at(slots).align_offset(8) == 0,
            "ring slots at byte {slots} are not 8-byte aligned"
        );
        Ok(this)
    }

    fn at(&self, off: usize) -> *const u8 {
        self.map.as_ptr().wrapping_add(off)
    }

    /// One of the three index words, as an atomic.
    fn word32(&self, off: usize) -> &AtomicU32 {
        let p = self.at(off).cast::<AtomicU32>();
        // SAFETY: `new` checked that `off + 4` lies inside the mapping and
        // that the address is 4-byte aligned. The mapping is MAP_SHARED with
        // the kernel, which reads and writes this word concurrently; an atomic
        // is the one kind of reference under which that is defined, and the
        // word is never touched any other way. The mapping lives as long as
        // `self`, which the returned borrow cannot outlive.
        unsafe { &*p }
    }

    /// The slot array, as atomics.
    fn words(&self) -> &[AtomicU64] {
        let p = self.at(self.slots).cast::<AtomicU64>();
        // SAFETY: `new` checked that `slots .. slots + nwords * 8` lies inside
        // the mapping and that the start is 8-byte aligned, so every element
        // is in bounds and aligned. The kernel reads and writes these slots
        // concurrently, which atomics make defined and which nothing else
        // touches. The borrow is tied to `self`, which owns the mapping.
        unsafe { std::slice::from_raw_parts(p, self.nwords) }
    }
}

/// A ring and the process's cached view of its indices.
///
/// The ring is produced on one side and consumed on the other; which side
/// this process is depends on the ring (RX and completion are consumed here,
/// fill and TX produced here), and its methods are named for the side they
/// serve.
pub struct Ring {
    map: RingMap,
    /// This process's copy of the producer index: what it last wrote for the
    /// rings it produces, what it last read for the rings it consumes.
    cached_prod: u32,
    /// Likewise for the consumer index. For a TX ring it's what free space
    /// is measured against, so it starts at `size`: every slot free.
    cached_cons: u32,
    mask: u32,
    size: u32,
}

impl Ring {
    /// Maps one of the socket's rings.
    pub fn map(
        fd: BorrowedFd<'_>,
        off: Offsets,
        pgoff: u64,
        size: u32,
        slot_bytes: usize,
        is_tx: bool,
    ) -> Result<Self> {
        ensure!(
            size.is_power_of_two(),
            "ring size {size} is not a power of two"
        );
        let len = usize::try_from(off.desc)? + size as usize * slot_bytes;
        let map = MmapOptions::new()
            .offset(pgoff)
            .len(len)
            .populate()
            .map_raw(&fd)
            .context("mmap the ring")?;
        Self::over(map, off, size, slot_bytes, is_tx)
    }

    /// Wraps memory that already has a ring's layout. Tests stand in for the
    /// kernel with an ordinary file mapping.
    fn over(map: MmapRaw, off: Offsets, size: u32, slot_bytes: usize, is_tx: bool) -> Result<Self> {
        Ok(Self {
            map: RingMap::new(map, off, size, slot_bytes)?,
            cached_prod: 0,
            cached_cons: if is_tx { size } else { 0 },
            mask: size - 1,
            size,
        })
    }

    fn producer(&self) -> &AtomicU32 {
        self.map.word32(self.map.producer)
    }

    fn consumer(&self) -> &AtomicU32 {
        self.map.word32(self.map.consumer)
    }

    const fn slot(&self, idx: u32) -> usize {
        (idx & self.mask) as usize
    }

    /// How many entries wait, re-reading the kernel's producer index only when
    /// the cached view says none.
    fn available(&mut self) -> u32 {
        let mut n = self.cached_prod.wrapping_sub(self.cached_cons);
        if n == 0 {
            self.cached_prod = self.producer().load(Ordering::Acquire);
            n = self.cached_prod.wrapping_sub(self.cached_cons);
        }
        n
    }

    /// Takes up to `out.len()` descriptors from an RX ring and returns how many.
    pub fn pop_descs(&mut self, out: &mut [Desc]) -> usize {
        let n = (self.available() as usize).min(out.len());
        if n == 0 {
            return 0;
        }
        let words = self.map.words();
        for d in &mut out[..n] {
            let i = self.slot(self.cached_cons) * 2;
            let addr = words[i].load(Ordering::Relaxed);
            let len_options = words[i + 1].load(Ordering::Relaxed);
            *d = Desc {
                addr,
                len: len_options as u32,
            };
            self.cached_cons = self.cached_cons.wrapping_add(1);
        }
        self.consumer().store(self.cached_cons, Ordering::Release);
        n
    }

    /// Takes up to `max` addresses from a completion ring, handing each to
    /// `f`, and returns how many.
    pub fn pop_addrs(&mut self, max: u32, mut f: impl FnMut(u64)) -> u32 {
        let n = self.available().min(max);
        let words = self.map.words();
        for _ in 0..n {
            f(words[self.slot(self.cached_cons)].load(Ordering::Relaxed));
            self.cached_cons = self.cached_cons.wrapping_add(1);
        }
        if n > 0 {
            self.consumer().store(self.cached_cons, Ordering::Release);
        }
        n
    }

    /// Publishes addresses to a fill ring. The ring is as large as the RX
    /// ring, and only frames taken out of that one come back through here, so
    /// there is always room.
    pub fn push_addrs(&mut self, addrs: impl IntoIterator<Item = u64>) {
        let words = self.map.words();
        for a in addrs {
            words[self.slot(self.cached_prod)].store(a, Ordering::Relaxed);
            self.cached_prod = self.cached_prod.wrapping_add(1);
        }
        self.producer().store(self.cached_prod, Ordering::Release);
    }

    /// Claims `n` consecutive TX slots and returns the index of the first, or
    /// `None` if the ring is full even after re-reading how far the kernel
    /// has consumed. Nothing is published until [`Ring::publish`].
    pub fn reserve(&mut self, n: u32) -> Option<u32> {
        if self.cached_cons.wrapping_sub(self.cached_prod) < n {
            self.cached_cons = self
                .consumer()
                .load(Ordering::Acquire)
                .wrapping_add(self.size);
            if self.cached_cons.wrapping_sub(self.cached_prod) < n {
                return None;
            }
        }
        let idx = self.cached_prod;
        self.cached_prod = self.cached_prod.wrapping_add(n);
        Some(idx)
    }

    /// Writes a descriptor into a reserved TX slot.
    pub fn write_desc(&self, idx: u32, addr: u64, len: u32, options: u32) {
        let words = self.map.words();
        let i = self.slot(idx) * 2;
        words[i].store(addr, Ordering::Relaxed);
        words[i + 1].store(u64::from(len) | u64::from(options) << 32, Ordering::Relaxed);
    }

    /// Hands everything reserved so far to the kernel.
    pub fn publish(&self) {
        self.producer().store(self.cached_prod, Ordering::Release);
    }

    /// Whether the kernel has asked for a doorbell: with `XDP_USE_NEED_WAKEUP`
    /// it sets this while idle and clears it while draining the ring.
    pub fn needs_wakeup(&self) -> bool {
        self.map.word32(self.map.flags).load(Ordering::Acquire) & XDP_RING_NEED_WAKEUP != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    // The kernel's layout, near enough: the two indices a cache line apart,
    // flags after the consumer, slots on the next line.
    const OFF: Offsets = Offsets {
        producer: 0,
        consumer: 64,
        flags: 68,
        desc: 128,
    };

    /// A file-backed mapping standing in for the kernel's, and the same views
    /// into it the ring has, to play the kernel's side.
    fn fake_ring(size: u32, slot_bytes: usize, is_tx: bool) -> (Ring, RingMap) {
        let len = OFF.desc as usize + size as usize * slot_bytes;
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(&vec![0u8; len]).unwrap();
        let ours = MmapOptions::new().len(len).map_raw(&f).unwrap();
        let theirs = MmapOptions::new().len(len).map_raw(&f).unwrap();
        let ring = Ring::over(ours, OFF, size, slot_bytes, is_tx).unwrap();
        (ring, RingMap::new(theirs, OFF, size, slot_bytes).unwrap())
    }

    #[test]
    fn rx_ring_consumes_in_batches_and_wraps() {
        let (mut ring, kernel) = fake_ring(4, DESC_BYTES, false);
        let mut out = [Desc::default(); 8];
        assert_eq!(ring.pop_descs(&mut out), 0);
        assert_eq!(
            kernel.word32(OFF.consumer as usize).load(Ordering::Relaxed),
            0
        );

        // The kernel produces six frames across the wrap.
        let produce = |from: u32, n: u32| {
            for i in from..from + n {
                let s = (i & 3) as usize * 2;
                kernel.words()[s].store(u64::from(i) * 2048, Ordering::Relaxed);
                kernel.words()[s + 1].store(u64::from(60 + i), Ordering::Relaxed);
            }
            kernel
                .word32(OFF.producer as usize)
                .store(from + n, Ordering::Release);
        };
        produce(0, 3);
        assert_eq!(ring.pop_descs(&mut out[..2]), 2);
        assert_eq!(
            out[..2],
            [
                Desc { addr: 0, len: 60 },
                Desc {
                    addr: 2048,
                    len: 61
                }
            ]
        );
        assert_eq!(
            ring.pop_descs(&mut out),
            1,
            "the cached producer still had one"
        );
        assert_eq!(
            out[0],
            Desc {
                addr: 4096,
                len: 62
            }
        );
        assert_eq!(
            kernel.word32(OFF.consumer as usize).load(Ordering::Relaxed),
            3
        );
        produce(3, 3);
        assert_eq!(ring.pop_descs(&mut out), 3);
        assert_eq!(
            out[2],
            Desc {
                addr: 5 * 2048,
                len: 65
            }
        );
        assert_eq!(
            kernel.word32(OFF.consumer as usize).load(Ordering::Relaxed),
            6
        );
        assert_eq!(ring.pop_descs(&mut out), 0);
    }

    #[test]
    fn fill_ring_publishes_where_the_kernel_reads() {
        let (mut ring, kernel) = fake_ring(4, ADDR_BYTES, false);
        ring.push_addrs([0, 2048, 4096]);
        assert_eq!(
            kernel.word32(OFF.producer as usize).load(Ordering::Acquire),
            3
        );
        ring.push_addrs([8192, 10240]);
        assert_eq!(
            kernel.word32(OFF.producer as usize).load(Ordering::Acquire),
            5
        );
        let got: Vec<u64> = (0..4)
            .map(|i| kernel.words()[i].load(Ordering::Relaxed))
            .collect();
        assert_eq!(
            got,
            [10240, 2048, 4096, 8192],
            "index 4 wrapped onto slot 0"
        );
    }

    #[test]
    fn tx_ring_reserves_against_the_kernels_consumer() {
        let (mut ring, kernel) = fake_ring(4, DESC_BYTES, true);
        assert_eq!(ring.reserve(3), Some(0));
        assert_eq!(ring.reserve(2), None, "one slot left, two asked for");
        assert_eq!(ring.reserve(1), Some(3));
        assert_eq!(ring.reserve(1), None, "full");
        assert_eq!(
            kernel.word32(OFF.producer as usize).load(Ordering::Acquire),
            0,
            "nothing published yet"
        );
        ring.write_desc(0, 16, 60, 0);
        ring.write_desc(3, 6160, 1490, 2);
        ring.publish();
        assert_eq!(
            kernel.word32(OFF.producer as usize).load(Ordering::Acquire),
            4
        );
        assert_eq!(kernel.words()[0].load(Ordering::Relaxed), 16);
        assert_eq!(kernel.words()[1].load(Ordering::Relaxed), 60);
        assert_eq!(kernel.words()[6].load(Ordering::Relaxed), 6160);
        assert_eq!(kernel.words()[7].load(Ordering::Relaxed), 1490 | 2 << 32);

        // The kernel consumes two; two slots come free, at the wrap.
        kernel
            .word32(OFF.consumer as usize)
            .store(2, Ordering::Release);
        assert_eq!(ring.reserve(3), None);
        assert_eq!(ring.reserve(2), Some(4));
        ring.write_desc(4, 1, 2, 0);
        assert_eq!(
            kernel.words()[0].load(Ordering::Relaxed),
            1,
            "index 4 is slot 0"
        );

        assert!(!ring.needs_wakeup());
        kernel
            .word32(OFF.flags as usize)
            .store(XDP_RING_NEED_WAKEUP, Ordering::Release);
        assert!(ring.needs_wakeup());
    }

    #[test]
    fn completion_ring_hands_addresses_back() {
        let (mut ring, kernel) = fake_ring(4, ADDR_BYTES, false);
        for i in 0..5u32 {
            kernel.words()[(i & 3) as usize].store(u64::from(i) * 2048 + 16, Ordering::Relaxed);
        }
        kernel
            .word32(OFF.producer as usize)
            .store(5, Ordering::Release);
        let mut got = Vec::new();
        assert_eq!(ring.pop_addrs(2, |a| got.push(a)), 2);
        assert_eq!(ring.pop_addrs(8, |a| got.push(a)), 3);
        assert_eq!(
            got,
            [
                4 * 2048 + 16,
                2048 + 16,
                2 * 2048 + 16,
                3 * 2048 + 16,
                4 * 2048 + 16
            ]
        );
        assert_eq!(
            kernel.word32(OFF.consumer as usize).load(Ordering::Relaxed),
            5
        );
        assert_eq!(ring.pop_addrs(8, |_| unreachable!()), 0);
    }

    #[test]
    fn rejects_a_layout_that_does_not_fit() {
        let len = 128 + 4 * DESC_BYTES;
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(&vec![0u8; len]).unwrap();
        let map = MmapOptions::new().len(len).map_raw(&f).unwrap();
        let bad = Offsets { desc: 130, ..OFF };
        assert!(
            Ring::over(map, bad, 4, DESC_BYTES, false).is_err(),
            "misaligned slots"
        );
        let map = MmapOptions::new().len(len).map_raw(&f).unwrap();
        assert!(
            Ring::over(map, OFF, 8, DESC_BYTES, false).is_err(),
            "more slots than mapping"
        );
    }
}
