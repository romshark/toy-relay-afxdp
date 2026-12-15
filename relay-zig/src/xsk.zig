//! One AF_XDP socket, as in underlay/afxdp and relay-c/xsk.c: the same
//! defaults, ring geometry and fallbacks, and 16 bytes of TX metadata
//! headroom in front of every transmitted packet.

const std = @import("std");
const linux = std.os.linux;
const XDP = linux.XDP;
const Allocator = std.mem.Allocator;
const sys = @import("sys.zig");
const net = @import("net.zig");
const xdp = @import("xdp.zig");

pub const default_num_frames = 4096;
pub const default_frame_size = 2048;
pub const default_ring = 2048;
pub const default_batch = 64;
pub const tx_md_len = 16;

// linux/if_xdp.h since 6.8; std.os.linux does not have them yet.
const UMEM_TX_METADATA_LEN = 1 << 2;
const TX_METADATA = 1 << 1;
const TXMD_FLAGS_CHECKSUM = 1 << 1;
const RING_NEED_WAKEUP = 1;
const MAP_HUGE_2MB = 21 << 26;

const UmemReg = extern struct {
    addr: u64,
    len: u64,
    chunk_size: u32,
    headroom: u32 = 0,
    flags: u32,
    tx_metadata_len: u32,
};

/// The request half of struct xsk_tx_metadata.
const TxMetadata = extern struct {
    flags: u64,
    csum_start: u16,
    csum_offset: u16,
    _pad: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(UmemReg) == 32);
    std.debug.assert(@sizeOf(TxMetadata) == 16);
    std.debug.assert(@sizeOf(linux.sockaddr.xdp) == 16);
}

const page = std.heap.page_size_min;

fn Ring(comptime Slot: type) type {
    return struct {
        cached_prod: u32 = 0,
        cached_cons: u32 = 0,
        mask: u32 = 0,
        size: u32 = 0,
        prod: *u32 = undefined,
        cons: *u32 = undefined,
        flags: *u32 = undefined,
        slots: [*]Slot = undefined,

        /// reserve claims n producer slots of a transmit ring, whose
        /// cached_cons runs size ahead of the consumer.
        fn reserve(r: *@This(), n: u32) ?u32 {
            if (r.cached_cons -% r.cached_prod < n) {
                r.cached_cons = @atomicLoad(u32, r.cons, .acquire) +% r.size;
                if (r.cached_cons -% r.cached_prod < n) return null;
            }
            defer r.cached_prod +%= n;
            return r.cached_prod;
        }

        fn publish(r: *@This()) void {
            @atomicStore(u32, r.prod, r.cached_prod, .release);
        }

        fn available(r: *@This()) u32 {
            if (r.cached_prod == r.cached_cons)
                r.cached_prod = @atomicLoad(u32, r.prod, .acquire);
            return r.cached_prod -% r.cached_cons;
        }
    };
}

/// Desc is a received frame: where it is in the UMEM and how long.
pub const Desc = struct {
    addr: u64,
    len: u32,
};

pub const Config = struct {
    queue: u32 = 0,
    num_frames: u32 = default_num_frames,
    frame_size: u32 = default_frame_size,
    rx_size: u32 = default_ring,
    tx_size: u32 = default_ring,
    cq_size: u32 = default_ring,
    batch: u32 = default_batch,
    tx_only: bool = false,
    prefer_zerocopy: bool = true,
    /// Fail the bind instead of falling back to copy mode,
    /// so a zero-copy row cannot record copy-mode results.
    no_fallback: bool = false,
};

pub const Socket = struct {
    fd: linux.fd_t = -1,
    umem: []align(page) u8 = &.{},
    frame_size: u32,
    num_frames: u32,
    rx_size: u32 = 0,
    batch: u32,
    /// The metadata headroom the kernel accepted: tx_md_len or 0.
    tx_md_len: u32 = 0,
    zerocopy: bool = false,
    csum_offload: bool = false,
    /// Transmits out of another socket's UMEM; see openShared.
    shared: bool = false,
    rx: Ring(linux.xdp_desc) = .{},
    tx: Ring(linux.xdp_desc) = .{},
    fq: Ring(u64) = .{},
    cq: Ring(u64) = .{},
    /// The TX freelist; its first nfree entries are free.
    free_frames: []u64 = &.{},
    nfree: u32 = 0,
    maps: [4][]align(page) u8 = undefined,
    nmaps: usize = 0,

    /// open registers a UMEM, maps the rings and binds to iface. A receiving
    /// socket's fill ring holds frames [0, rx_size) before the bind, so no
    /// frame the XDP program redirects finds it empty; the TX freelist holds the rest.
    pub fn open(gpa: Allocator, cfg: Config, iface: *const xdp.Iface) !Socket {
        var c = cfg;
        if (c.tx_only) c.rx_size = 0;
        c.batch = @min(c.batch, 256);
        if (c.frame_size > std.heap.pageSize() or c.num_frames < c.tx_size + c.rx_size)
            return error.InvalidArgument;

        var s: Socket = .{
            .frame_size = c.frame_size,
            .num_frames = c.num_frames,
            .rx_size = c.rx_size,
            .batch = c.batch,
        };
        errdefer s.close(gpa);
        s.fd = try sys.fd(linux.socket(
            linux.AF.XDP,
            linux.SOCK.RAW | linux.SOCK.CLOEXEC,
            0,
        ));
        s.umem = try mapUmem(@as(usize, c.num_frames) * c.frame_size);

        var reg: UmemReg = .{
            .addr = @intFromPtr(s.umem.ptr),
            .len = s.umem.len,
            .chunk_size = c.frame_size,
            .flags = UMEM_TX_METADATA_LEN,
            .tx_metadata_len = tx_md_len,
        };
        if (setsockopt(s.fd, XDP.UMEM_REG, &reg)) {
            s.tx_md_len = tx_md_len;
        } else |_| {
            // Before 6.8: no metadata, so no checksum offload.
            reg.flags = 0;
            reg.tx_metadata_len = 0;
            try setsockopt(s.fd, XDP.UMEM_REG, &reg);
        }

        // A UMEM owner needs fill and completion rings even to only transmit.
        const fill = if (c.tx_only) c.cq_size else c.rx_size;
        try setsockopt(s.fd, XDP.UMEM_FILL_RING, &fill);
        try setsockopt(s.fd, XDP.UMEM_COMPLETION_RING, &c.cq_size);
        try setsockopt(s.fd, XDP.TX_RING, &c.tx_size);
        if (!c.tx_only) try setsockopt(s.fd, XDP.RX_RING, &c.rx_size);

        var off: linux.xdp_mmap_offsets = undefined;
        try getsockopt(s.fd, XDP.MMAP_OFFSETS, &off);
        try s.mapRing(&s.tx, off.tx, c.tx_size, XDP.PGOFF_TX_RING);
        if (!c.tx_only) try s.mapRing(&s.rx, off.rx, c.rx_size, XDP.PGOFF_RX_RING);
        try s.mapRing(&s.fq, off.fr, fill, XDP.UMEM_PGOFF_FILL_RING);
        try s.mapRing(&s.cq, off.cr, c.cq_size, XDP.UMEM_PGOFF_COMPLETION_RING);
        s.tx.cached_cons = c.tx_size;

        if (!c.tx_only) {
            for (0..c.rx_size) |i| s.fq.slots[i] = i * c.frame_size;
            s.fq.cached_prod = c.rx_size;
            s.fq.publish();
        }

        var sa: linux.sockaddr.xdp = .{
            .flags = @as(u16, if (c.prefer_zerocopy) XDP.ZEROCOPY else XDP.COPY) |
                XDP.USE_NEED_WAKEUP,
            .ifindex = iface.ifindex,
            .queue_id = c.queue,
            .shared_umem_fd = 0,
        };
        s.zerocopy = c.prefer_zerocopy;
        bind(s.fd, &sa) catch |err| switch (err) {
            // The errnos drivers decline zero-copy with; mlx5 says EINVAL.
            error.ProtocolNotSupported,
            error.OperationNotSupported,
            error.InvalidArgument,
            => {
                if (!s.zerocopy or c.no_fallback) return err;
                sa.flags = XDP.COPY | XDP.USE_NEED_WAKEUP;
                s.zerocopy = false;
                try bind(s.fd, &sa);
            },
            else => return err,
        };
        if (!c.tx_only) try iface.registerXsk(c.queue, s.fd);

        s.free_frames = try gpa.alloc(u64, c.num_frames - c.rx_size);
        for (s.free_frames, c.rx_size..) |*f, i| f.* = i * c.frame_size;
        s.nfree = @intCast(s.free_frames.len);

        s.csum_offload = s.tx_md_len != 0 and s.zerocopy and
            (net.txChecksumOffload(iface.ifindex) catch false);
        return s;
    }

    /// openShared binds a transmit-only socket over owner's UMEM.
    /// The caller returns completed frames to owner's fill ring.
    pub fn openShared(
        gpa: Allocator,
        cfg: Config,
        iface: *const xdp.Iface,
        owner: *const Socket,
    ) !Socket {
        if (owner.fd < 0 or owner.umem.len == 0) return error.InvalidArgument;
        var s: Socket = .{
            .frame_size = owner.frame_size,
            .num_frames = owner.num_frames,
            .batch = @min(cfg.batch, 256),
            .shared = true,
            .umem = owner.umem,
            .tx_md_len = owner.tx_md_len,
        };
        errdefer s.close(gpa);
        s.fd = try sys.fd(linux.socket(
            linux.AF.XDP,
            linux.SOCK.RAW | linux.SOCK.CLOEXEC,
            0,
        ));

        // The kernel wants fill and completion rings for every device and
        // queue a UMEM is shared with.
        try setsockopt(s.fd, XDP.UMEM_FILL_RING, &cfg.cq_size);
        try setsockopt(s.fd, XDP.UMEM_COMPLETION_RING, &cfg.cq_size);
        try setsockopt(s.fd, XDP.TX_RING, &cfg.tx_size);
        var off: linux.xdp_mmap_offsets = undefined;
        try getsockopt(s.fd, XDP.MMAP_OFFSETS, &off);
        try s.mapRing(&s.tx, off.tx, cfg.tx_size, XDP.PGOFF_TX_RING);
        try s.mapRing(&s.fq, off.fr, cfg.cq_size, XDP.UMEM_PGOFF_FILL_RING);
        try s.mapRing(&s.cq, off.cr, cfg.cq_size, XDP.UMEM_PGOFF_COMPLETION_RING);
        s.tx.cached_cons = cfg.tx_size;

        // No mode or wakeup flags: the kernel refuses them on a shared bind
        // and applies owner's, so ask afterwards which mode it is.
        var sa: linux.sockaddr.xdp = .{
            .flags = XDP.SHARED_UMEM,
            .ifindex = iface.ifindex,
            .queue_id = cfg.queue,
            .shared_umem_fd = @intCast(owner.fd),
        };
        try bind(s.fd, &sa);
        var opts: linux.xdp_options = undefined;
        try getsockopt(s.fd, XDP.OPTIONS, &opts);
        s.zerocopy = opts.flags & XDP.OPTIONS_ZEROCOPY != 0;

        // Empty, but submit reclaims into it while waiting for ring space.
        s.free_frames = try gpa.alloc(u64, s.num_frames);

        s.csum_offload = s.tx_md_len != 0 and s.zerocopy and
            (net.txChecksumOffload(iface.ifindex) catch false);
        return s;
    }

    /// close takes a half-built socket as well as a whole one.
    pub fn close(s: *Socket, gpa: Allocator) void {
        if (s.fd >= 0) _ = linux.close(s.fd);
        s.fd = -1;
        if (!s.shared and s.umem.len != 0) _ = linux.munmap(s.umem.ptr, s.umem.len);
        s.umem = &.{};
        for (s.maps[0..s.nmaps]) |m| _ = linux.munmap(m.ptr, m.len);
        s.nmaps = 0;
        gpa.free(s.free_frames);
        s.free_frames = &.{};
    }

    fn mapRing(
        s: *Socket,
        ring: anytype,
        off: linux.xdp_ring_offset,
        size: u32,
        pgoff: u64,
    ) !void {
        const Slot = @typeInfo(@TypeOf(ring.slots)).pointer.child;
        const len = off.desc + @as(usize, size) * @sizeOf(Slot);
        const prot: linux.PROT = .{ .READ = true, .WRITE = true };
        const flags: linux.MAP = .{ .TYPE = .SHARED, .POPULATE = true };
        const base = try sys.check(
            linux.mmap(null, len, prot, flags, s.fd, @bitCast(pgoff)),
        );
        s.maps[s.nmaps] = @as([*]align(page) u8, @ptrFromInt(base))[0..len];
        s.nmaps += 1;
        ring.* = .{
            .size = size,
            .mask = size - 1,
            .prod = @ptrFromInt(base + off.producer),
            .cons = @ptrFromInt(base + off.consumer),
            .flags = @ptrFromInt(base + off.flags),
            .slots = @ptrFromInt(base + off.desc),
        };
    }

    /// wait blocks until the socket is readable or timeout_ms passes.
    pub fn wait(s: *Socket, timeout_ms: i32) sys.Error!void {
        var fds = [1]linux.pollfd{.{ .fd = s.fd, .events = linux.POLL.IN, .revents = 0 }};
        _ = sys.check(linux.poll(&fds, 1, timeout_ms)) catch |err| switch (err) {
            error.Interrupted => {},
            else => return err,
        };
    }

    pub fn recv(s: *Socket, out: []Desc) u32 {
        const r = &s.rx;
        const n = @min(r.available(), @as(u32, @intCast(out.len)));
        if (n == 0) return 0;
        for (out[0..n]) |*o| {
            const d = r.slots[r.cached_cons & r.mask];
            o.* = .{ .addr = d.addr, .len = d.len };
            r.cached_cons +%= 1;
        }
        @atomicStore(u32, r.cons, r.cached_cons, .release);
        return n;
    }

    /// release returns received frames to the fill ring.
    pub fn release(s: *Socket, got: []const Desc) void {
        for (got) |d| {
            s.fq.slots[s.fq.cached_prod & s.fq.mask] = d.addr;
            s.fq.cached_prod +%= 1;
        }
        s.fq.publish();
    }

    pub fn releaseAddrs(s: *Socket, addrs: []const u64) void {
        for (addrs) |a| {
            s.fq.slots[s.fq.cached_prod & s.fq.mask] = a;
            s.fq.cached_prod +%= 1;
        }
        s.fq.publish();
    }

    /// completed fills out with frames a shared socket is done with, those
    /// reclaimed while waiting for ring space first, and returns how many.
    pub fn completed(s: *Socket, out: []u64) usize {
        var n: usize = 0;
        while (n < out.len and s.nfree > 0) : (n += 1) {
            s.nfree -= 1;
            out[n] = s.free_frames[s.nfree];
        }
        const r = &s.cq;
        const entries = @min(r.available(), out.len - n);
        if (entries == 0) return n;
        for (out[n..][0..entries]) |*o| {
            o.* = r.slots[r.cached_cons & r.mask] & s.baseMask();
            r.cached_cons +%= 1;
        }
        @atomicStore(u32, r.cons, r.cached_cons, .release);
        return n + entries;
    }

    fn pollCompletions(s: *Socket, max: u32) u32 {
        const r = &s.cq;
        const entries = @min(r.available(), max);
        if (entries == 0) return 0;
        for (0..entries) |_| {
            s.free_frames[s.nfree] = r.slots[r.cached_cons & r.mask] & s.baseMask();
            s.nfree += 1;
            r.cached_cons +%= 1;
        }
        @atomicStore(u32, r.cons, r.cached_cons, .release);
        return entries;
    }

    /// The kernel completes the address it was given, which points past the
    /// metadata headroom; frames are aligned, so masking finds the frame.
    fn baseMask(s: *const Socket) u64 {
        return ~@as(u64, s.frame_size - 1);
    }

    /// nextFrame pops a TX frame. Its writable bytes start tx_md_len past
    /// the returned address and run to the end of the frame.
    pub fn nextFrame(s: *Socket) ?u64 {
        if (s.nfree == 0 and s.pollCompletions(s.batch) == 0) return null;
        s.nfree -= 1;
        return s.free_frames[s.nfree];
    }

    fn kick(s: *Socket) sys.Error!void {
        const rc = linux.sendto(s.fd, &.{}, 0, linux.MSG.DONTWAIT, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS, .AGAIN, .BUSY, .NOBUFS => {},
            else => _ = try sys.check(rc),
        }
    }

    /// submit queues frames for transmission, each placed tx_md_len past its address.
    /// With offload the caller has put the checksum request at the
    /// address with writeTxMetadata. flush publishes them.
    pub fn submit(
        s: *Socket,
        addrs: []const u64,
        lens: []const u32,
        offload: bool,
    ) sys.Error!void {
        const n: u32 = @intCast(addrs.len);
        var idx = s.tx.reserve(n);
        while (idx == null) : (idx = s.tx.reserve(n)) {
            // Publish what is reserved first, or the kernel has nothing to
            // complete and this spins forever.
            s.tx.publish();
            if (s.pollCompletions(s.batch) == 0) try s.kick();
        }
        // In locals: the stores to the ring could alias s, and the loop
        // would reload these for every descriptor.
        const slots = s.tx.slots;
        const mask = s.tx.mask;
        const md: u64 = s.tx_md_len;
        const options: u32 = if (offload) TX_METADATA else 0;
        for (addrs, lens, idx.?..) |addr, len, i| {
            slots[@as(u32, @truncate(i)) & mask] = .{
                .addr = addr + md,
                .len = len,
                .options = options,
            };
        }
    }

    /// flush publishes queued frames and wakes the kernel if it asked to be.
    pub fn flush(s: *Socket) sys.Error!void {
        s.tx.publish();
        if (@atomicLoad(u32, s.tx.flags, .acquire) & RING_NEED_WAKEUP != 0) try s.kick();
    }

    pub fn stats(s: *const Socket) ?linux.xdp_statistics {
        var st: linux.xdp_statistics = undefined;
        getsockopt(s.fd, XDP.STATISTICS, &st) catch return null;
        return st;
    }
};

/// writeTxMetadata asks the NIC to finish the UDP checksum of the packet that
/// follows md. Written in the forwarding loop, the cache line is still hot
/// from the headers next to it.
pub fn writeTxMetadata(md: *[tx_md_len]u8, csum_start: u16, csum_offset: u16) void {
    // Unaligned: with a shared UMEM it moves with the received IP header
    // length, in steps of 4.
    const m: *align(1) TxMetadata = @ptrCast(md);
    m.* = .{
        .flags = TXMD_FLAGS_CHECKSUM,
        .csum_start = csum_start,
        .csum_offset = csum_offset,
    };
}

/// mapUmem maps huge pages if the machine has them to give, so the TLB is not
/// what gets measured, and ordinary pages otherwise.
fn mapUmem(len: usize) ![]align(page) u8 {
    const prot: linux.PROT = .{ .READ = true, .WRITE = true };
    const huge: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .HUGETLB = true };
    const small: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .POPULATE = true };
    const huge_2mb: linux.MAP = @bitCast(@as(u32, @bitCast(huge)) | MAP_HUGE_2MB);
    var rc = linux.mmap(null, len, prot, huge_2mb, -1, 0);
    if (linux.errno(rc) != .SUCCESS) rc = linux.mmap(null, len, prot, small, -1, 0);
    return @as([*]align(page) u8, @ptrFromInt(try sys.check(rc)))[0..len];
}

fn setsockopt(fd: linux.fd_t, opt: u32, val: anytype) sys.Error!void {
    const bytes = std.mem.asBytes(val);
    _ = try sys.check(linux.setsockopt(fd, linux.SOL.XDP, opt, bytes.ptr, bytes.len));
}

fn getsockopt(fd: linux.fd_t, opt: u32, val: anytype) sys.Error!void {
    const bytes = std.mem.asBytes(val);
    var len: linux.socklen_t = bytes.len;
    _ = try sys.check(linux.getsockopt(fd, linux.SOL.XDP, opt, bytes.ptr, &len));
}

fn bind(fd: linux.fd_t, sa: *const linux.sockaddr.xdp) sys.Error!void {
    _ = try sys.check(linux.bind(fd, @ptrCast(sa), @sizeOf(linux.sockaddr.xdp)));
}
