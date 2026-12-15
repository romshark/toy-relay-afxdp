//! zig_afxdp mirrors cmd/go_afxdp in Zig: the same packet format, XDP
//! program, UMEM geometry, flags and deployment settings. relay-c is the
//! model for the structure.

const std = @import("std");
const linux = std.os.linux;
const Writer = std.Io.Writer;
const ether = @import("ether.zig");
const net = @import("net.zig");
const options = @import("options.zig");
const sys = @import("sys.zig");
const wire = @import("wire.zig");
const xdp = @import("xdp.zig");
const xsk = @import("xsk.zig");

const name = "zig_afxdp";

pub const std_options: std.Options = .{ .log_level = .warn, .logFn = log };

fn log(
    comptime _: std.log.Level,
    comptime _: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    var buf: [256]u8 = undefined;
    const stderr = std.debug.lockStderr(&buf);
    defer std.debug.unlockStderr();
    stderr.file_writer.interface.print(name ++ ": " ++ format ++ "\n", args) catch {};
}

fn fatal(comptime format: []const u8, args: anytype) noreturn {
    std.log.err(format, args);
    net.rssRestore();
    std.process.exit(1);
}

var stopping: std.atomic.Value(bool) = .init(false);

fn onSignal(_: std.posix.SIG) callconv(.c) void {
    stopping.store(true, .monotonic);
}

/// Counters are the counters relaystats keeps.
const Counters = struct {
    rx_packets: u64 = 0,
    rx_bytes: u64 = 0,
    tx_packets: u64 = 0,
    tx_bytes: u64 = 0,
    filtered: u64 = 0,
    malformed: u64 = 0,
    oversize: u64 = 0,
    bad_mac: u64 = 0,
    tx_errors: u64 = 0,
};

fn now() f64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(f64, @floatFromInt(ts.sec)) + @as(f64, @floatFromInt(ts.nsec)) / 1e9;
}

fn cpuTime() f64 {
    var ru: linux.rusage = undefined;
    _ = linux.getrusage(linux.rusage.SELF, &ru);
    const s: f64 = @floatFromInt(ru.utime.sec + ru.stime.sec);
    const us: f64 = @floatFromInt(ru.utime.usec + ru.stime.usec);
    return s + us / 1e6;
}

/// Si formats a rate with a metric suffix, as relaystats does.
const Si = struct {
    v: f64,

    pub fn format(s: Si, w: *Writer) Writer.Error!void {
        if (s.v >= 1e6) return w.print("{d:.2} M", .{s.v / 1e6});
        if (s.v >= 1e3) return w.print("{d:.2} k", .{s.v / 1e3});
        return w.print("{d:.0}  ", .{s.v});
    }
};

/// Reporter prints a progress line every `every` seconds. It reads the clock
/// once in 256 ticks; a loop that has just slept calls soon to read it on the next.
const Reporter = struct {
    w: *Writer,
    every: f64,
    start: f64,
    last: f64,
    last_rx: u64 = 0,
    last_tx: u64 = 0,
    last_bytes: u64 = 0,
    rounds: u32 = 0,

    fn soon(r: *Reporter) void {
        r.rounds = 255;
    }

    fn tick(r: *Reporter, c: *const Counters) void {
        r.rounds +%= 1;
        if (r.every <= 0 or r.rounds & 255 != 0) return;
        const t = now();
        const dt = t - r.last;
        if (dt < r.every) return;
        r.w.print("[{d:6.1}s] in {f} pps  out {f} pps  " ++
            "{d:.3} Gbit/s in  {d} rx total\n", .{
            t - r.start,
            Si{ .v = @as(f64, @floatFromInt(c.rx_packets - r.last_rx)) / dt },
            Si{ .v = @as(f64, @floatFromInt(c.tx_packets - r.last_tx)) / dt },
            @as(f64, @floatFromInt(c.rx_bytes - r.last_bytes)) * 8 / dt / 1e9,
            c.rx_packets,
        }) catch {};
        r.w.flush() catch {};
        r.last = t;
        r.last_rx = c.rx_packets;
        r.last_tx = c.tx_packets;
        r.last_bytes = c.rx_bytes;
    }
};

fn summary(
    w: *Writer,
    c: *const Counters,
    elapsed: f64,
    rx: *const xsk.Socket,
    tx: *const xsk.Socket,
) void {
    if (elapsed <= 0) return;
    const rx_packets: f64 = @floatFromInt(c.rx_packets);
    w.print("\n  received {d}, forwarded {d} in {d:.3}s\n", .{
        c.rx_packets, c.tx_packets, elapsed,
    }) catch {};
    w.print("  {f} pps in, {f} pps out, {d:.3} Gbit/s in\n", .{
        Si{ .v = rx_packets / elapsed },
        Si{ .v = @as(f64, @floatFromInt(c.tx_packets)) / elapsed },
        @as(f64, @floatFromInt(c.rx_bytes)) * 8 / elapsed / 1e9,
    }) catch {};
    const cpu = cpuTime();
    if (c.rx_packets != 0) {
        w.print("  {d:.0} ns of CPU per packet " ++
            "({d:.2}s CPU over {d:.3}s wall, {d:.0}% of one core)\n", .{
            cpu / rx_packets * 1e9, cpu, elapsed, cpu / elapsed * 100,
        }) catch {};
    }
    const errs = [_]struct { []const u8, u64 }{
        .{ "not addressed to this relay", c.filtered },
        .{ "malformed", c.malformed },
        .{ "oversized (could only have arrived fragmented)", c.oversize },
        .{ "MAC failures", c.bad_mac },
        .{ "send errors", c.tx_errors },
    };
    for (errs) |e| if (e[1] != 0) w.print("  {s}: {d}\n", .{ e[0], e[1] }) catch {};
    if (rx.stats()) |st| if (st.rx_dropped + st.rx_ring_full +
        st.rx_fill_ring_empty_descs + st.rx_invalid_descs != 0)
    {
        w.print("  rx socket: {d} dropped, {d} ring full, " ++
            "{d} fill ring empty, {d} invalid descs\n", .{
            st.rx_dropped,
            st.rx_ring_full,
            st.rx_fill_ring_empty_descs,
            st.rx_invalid_descs,
        }) catch {};
    };
    if (tx.stats()) |st| if (st.tx_invalid_descs + st.tx_ring_empty_descs != 0) {
        w.print("  tx socket: {d} invalid descs, {d} ring empty\n", .{
            st.tx_invalid_descs, st.tx_ring_empty_descs,
        }) catch {};
    };
    w.flush() catch {};
}

/// Relay is the dataplane's state.
const Relay = struct {
    rx: xsk.Socket,
    tx: xsk.Socket,
    builder: ether.Builder,
    verifier: wire.Verifier,
    listen: options.AddrPort,
    offload: bool,
    c: Counters = .{},
};

/// Batch is the per-batch scratch the forwarding loops reuse.
const Batch = struct {
    got: []xsk.Desc,
    addrs: []u64,
    lens: []u32,
    back: []u64,
    /// Completions arrive in bursts that need not line up with batches.
    done: []u64,

    fn init(gpa: std.mem.Allocator, n: usize) !Batch {
        return .{
            .got = try gpa.alloc(xsk.Desc, n),
            .addrs = try gpa.alloc(u64, n),
            .lens = try gpa.alloc(u32, n),
            .back = try gpa.alloc(u64, n),
            .done = try gpa.alloc(u64, 4 * n),
        };
    }
};

/// Stop is what ended a forwarding loop other than a signal.
const Stop = struct { what: []const u8, err: sys.Error };

/// forward relays batches between two UMEMs, copying each payload into a TX
/// frame. It returns instead of exiting, so main prints the counters of a
/// failed run too; those are the ones most wanted.
fn forward(r: *Relay, rep: *Reporter, b: Batch) ?Stop {
    const umem = r.rx.umem;
    const tx_umem = r.tx.umem;
    const listen = r.listen;
    const offload = r.offload;
    const md = r.tx.tx_md_len;
    const c = &r.c;
    while (!stopping.load(.monotonic)) {
        const n = r.rx.recv(b.got);
        if (n == 0) {
            // The one syscall on the receive path. A relay that keeps up
            // never reaches it.
            r.rx.wait(100) catch |err| return .{ .what = "poll", .err = err };
            rep.soon();
            rep.tick(c);
            continue;
        }

        var ntx: usize = 0;
        for (b.got[0..n]) |d| {
            const frame = umem[d.addr..][0..d.len];
            c.rx_packets += 1;
            c.rx_bytes += d.len;

            const span = ether.parse(frame, listen.ip, listen.port) orelse {
                c.filtered += 1;
                continue;
            };
            const pkt = frame[span.off..][0..span.len];
            switch (wire.check(pkt)) {
                .ok => {},
                .malformed => {
                    c.malformed += 1;
                    continue;
                },
                .oversize => {
                    c.oversize += 1;
                    continue;
                },
            }
            // Before anything in the header is believed, including where it
            // says to go.
            if (!r.verifier.ok(pkt)) {
                c.bad_mac += 1;
                continue;
            }

            const addr = r.tx.nextFrame() orelse {
                c.tx_errors += 1;
                continue;
            };
            const out = tx_umem[addr + md .. addr + r.tx.frame_size];
            const payload = pkt[wire.header_len..];
            const laid = r.builder.layout(
                out,
                wire.dstIp(pkt),
                wire.dstPort(pkt),
                payload.len,
            );
            if (offload) {
                @memcpy(out[ether.header_len..][0..payload.len], payload);
                xsk.writeTxMetadata(
                    tx_umem[addr..][0..xsk.tx_md_len],
                    ether.csum_start,
                    ether.csum_offset,
                );
                r.builder.finishOffload(out, laid);
            } else {
                r.builder.finishSum(
                    out,
                    laid,
                    ether.csumCopy(out[ether.header_len..], payload),
                );
            }
            b.addrs[ntx] = addr;
            b.lens[ntx] = @intCast(laid.len);
            ntx += 1;
            c.tx_bytes += laid.len;
        }

        r.rx.release(b.got[0..n]);
        if (ntx != 0) {
            r.tx.submit(b.addrs[0..ntx], b.lens[0..ntx], offload) catch |err|
                return .{ .what = "submit", .err = err };
            r.tx.flush() catch |err| return .{ .what = "flush", .err = err };
            c.tx_packets += ntx;
        }
        rep.tick(c);
    }
    return null;
}

/// recycle returns frames the egress NIC is done with to the ingress fill ring,
/// before receive can starve.
fn recycle(r: *Relay, done: []u64) void {
    while (true) {
        const n = r.tx.completed(done);
        if (n == 0) return;
        r.rx.releaseAddrs(done[0..n]);
        if (n < done.len) return;
    }
}

/// forwardShared relays batches through one UMEM, rewriting the headers in
/// front of each received payload and transmitting the frame where it lies.
/// Rejected frames go back to the fill ring at once, sent ones once the
/// egress NIC completes them.
fn forwardShared(r: *Relay, rep: *Reporter, b: Batch) ?Stop {
    const umem = r.rx.umem;
    const listen = r.listen;
    const offload = r.offload;
    const md = r.tx.tx_md_len;
    const c = &r.c;
    while (!stopping.load(.monotonic)) {
        const n = r.rx.recv(b.got);
        if (n == 0) {
            recycle(r, b.done);
            r.rx.wait(100) catch |err| return .{ .what = "poll", .err = err };
            rep.soon();
            rep.tick(c);
            continue;
        }

        var ntx: usize = 0;
        var nback: usize = 0;
        for (b.got[0..n]) |d| {
            const frame = umem[d.addr..][0..d.len];
            c.rx_packets += 1;
            c.rx_bytes += d.len;

            const span = ether.parse(frame, listen.ip, listen.port) orelse {
                c.filtered += 1;
                b.back[nback] = d.addr;
                nback += 1;
                continue;
            };
            const pkt = frame[span.off..][0..span.len];
            switch (wire.check(pkt)) {
                .ok => {},
                .malformed => {
                    c.malformed += 1;
                    b.back[nback] = d.addr;
                    nback += 1;
                    continue;
                },
                .oversize => {
                    c.oversize += 1;
                    b.back[nback] = d.addr;
                    nback += 1;
                    continue;
                },
            }
            if (!r.verifier.ok(pkt)) {
                c.bad_mac += 1;
                b.back[nback] = d.addr;
                nback += 1;
                continue;
            }

            // Read before layout overwrites them.
            const dst_ip = wire.dstIp(pkt);
            const dst_port = wire.dstPort(pkt);
            const payload = pkt[wire.header_len..];
            // The new headers end where the payload starts.
            const out_off = span.off + wire.header_len - ether.header_len;
            const out = frame[out_off..];
            const laid = r.builder.layout(out, dst_ip, dst_port, payload.len);
            if (offload) {
                // In what was the old Ethernet header.
                xsk.writeTxMetadata(
                    frame[out_off - md ..][0..xsk.tx_md_len],
                    ether.csum_start,
                    ether.csum_offset,
                );
                r.builder.finishOffload(out, laid);
            } else {
                r.builder.finishSum(out, laid, ether.csumSum(payload));
            }
            // submit places the packet tx_md_len past the address.
            b.addrs[ntx] = d.addr + out_off - md;
            b.lens[ntx] = @intCast(laid.len);
            ntx += 1;
            c.tx_bytes += laid.len;
        }

        if (nback != 0) r.rx.releaseAddrs(b.back[0..nback]);
        if (ntx != 0) {
            r.tx.submit(b.addrs[0..ntx], b.lens[0..ntx], offload) catch |err|
                return .{ .what = "submit", .err = err };
            r.tx.flush() catch |err| return .{ .what = "flush", .err = err };
            c.tx_packets += ntx;
        }
        recycle(r, b.done);
        rep.tick(c);
    }
    return null;
}

pub fn main(init: std.process.Init) !void {
    // Before the RSS table is collapsed: a signal's default action ends the
    // process without restoring it. One during setup fails a syscall with
    // EINTR, which exits through fatal.
    const act: std.posix.Sigaction = .{
        .handler = .{ .handler = onSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &act, null);
    std.posix.sigaction(.TERM, &act, null);

    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var diag: options.Diagnostic = .{};
    const o = options.parse(args[1..], &diag) catch |err| switch (err) {
        error.Usage => {
            if (diag.msg.len != 0) std.log.err("{s}", .{diag.msg});
            std.debug.print("{s}", .{options.usage});
            std.process.exit(2);
        },
        error.Invalid => fatal("{s}", .{diag.msg}),
    };

    const keyhex = init.environ_map.get(wire.key_env) orelse "";
    const key = wire.parseKey(arena, keyhex) catch |err| switch (err) {
        error.NoKey => fatal("no MAC key: set {s}", .{wire.key_env}),
        error.NotHex => fatal("MAC key is not hex", .{}),
        error.TooShort => fatal("MAC key is {d} bytes, want at least {d}", .{
            keyhex.len / 2, wire.key_min_len,
        }),
        error.OutOfMemory => return err,
    };
    const listen = options.parseAddrPort(o.listen) orelse
        fatal("-listen: {s} is not IPv4 ip:port", .{o.listen});
    var egress = options.parseAddrPort(o.egress) orelse
        fatal("-egress: {s} is not IPv4 ip:port", .{o.egress});
    if (egress.port == 0) egress.port = listen.port;

    const src_mac = net.ifaceMac(o.out) catch |err|
        fatal("interface {s}: {t}", .{ o.out, err });
    const peer = net.nextHop(init.io, arena, o.out, o.next_hop) orelse
        fatal("no next hop on {s}", .{o.out});

    // A clean exit closes these in reverse order and restores the RSS table.
    // fatal restores the table and leaves the fds and links to the kernel.
    if (o.rss) {
        if (o.queue != 0) fatal("-rss can only steer onto queue 0, not {d}; " ++
            "pass -rss=false and steer it yourself", .{o.queue});
        net.rssCollapse(arena, o.in) catch |err|
            fatal("collapse the RSS table of {s}: {t}", .{ o.in, err });
    }
    var xin = xdp.Iface.attachFilter(o.in) catch |err|
        fatal("attach the XDP program to {s}: {t}", .{ o.in, err });
    xin.addAddrPort(listen.ip, listen.port) catch |err|
        fatal("tell the XDP program about {s}: {t}", .{ o.listen, err });

    const gpa = init.gpa;
    const queue: u32 = @bitCast(o.queue);
    const frames: u32 = @intCast(o.frames);
    const batch: u32 = @intCast(o.batch);
    const cfg: xsk.Config = .{
        .queue = queue,
        .num_frames = frames,
        .rx_size = frames / 2,
        .tx_size = frames / 2,
        .cq_size = frames / 2,
        .batch = batch,
        .prefer_zerocopy = o.mode != .copy,
        .no_fallback = o.mode == .zerocopy,
    };
    var rx = xsk.Socket.open(gpa, cfg, &xin) catch |err|
        fatal("open queue {d} on {s}: {t}", .{ o.queue, o.in, err });
    var xout = xdp.Iface.attachPass(o.out) catch |err|
        fatal("prepare {s} for AF_XDP TX: {t}", .{ o.out, err });
    var txc = cfg;
    txc.tx_only = true;
    const opened = if (o.shared_umem)
        xsk.Socket.openShared(gpa, txc, &xout, &rx)
    else
        xsk.Socket.open(gpa, txc, &xout);
    const tx = opened catch |err|
        fatal("open TX queue {d} on {s}: {t}", .{ o.queue, o.out, err });

    var r: Relay = .{
        .rx = rx,
        .tx = tx,
        .builder = .init(
            src_mac,
            peer.mac,
            egress.ip,
            egress.port,
            @intCast(o.ttl),
            o.csum,
        ),
        .verifier = .init(key),
        .listen = listen,
        .offload = o.csum_offload and o.csum and tx.csum_offload,
    };
    const b = Batch.init(arena, batch) catch |err| fatal("{t}", .{err});

    var stdout_buf: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &stdout_buf);
    const w = &stdout.interface;
    const e = egress.ip;
    const m = peer.mac;
    w.print("{s}: receiving on {s} ({s} queue {d}), " ++
        "sending from {d}.{d}.{d}.{d}:{d} ({s})\n", .{
        name, o.listen, o.in, o.queue, e[0], e[1], e[2], e[3], egress.port, o.out,
    }) catch {};
    w.print("  AF_XDP in Zig, one thread{s}; rx zerocopy={}, tx zerocopy={}, " ++
        "batch {d} (-xdp-mode {t})\n", .{
        if (o.shared_umem) ", one UMEM shared by both sockets" else "",
        r.rx.zerocopy,
        r.tx.zerocopy,
        o.batch,
        o.mode,
    }) catch {};
    w.print("  {d} UMEM frames{s}; next hop {s} is " ++
        "{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}; UDP checksums {}\n", .{
        o.frames,
        if (o.shared_umem) "" else " per socket",
        peer.ip,
        m[0],
        m[1],
        m[2],
        m[3],
        m[4],
        m[5],
        o.csum,
    }) catch {};
    if (r.offload and o.shared_umem) {
        w.writeAll("  UDP checksum offloaded to the NIC: " ++
            "the payload is read once, for the MAC, and never copied\n") catch {};
    } else if (o.csum and o.shared_umem) {
        w.writeAll("  UDP checksum on the CPU: " ++
            "the payload is read twice, and never copied\n") catch {};
    } else if (r.offload) {
        w.writeAll("  UDP checksum offloaded to the NIC: " ++
            "the payload is walked once, for the MAC\n") catch {};
    } else if (o.csum) {
        w.writeAll("  UDP checksum folded into the copy: " ++
            "two walks over the payload, not three\n") catch {};
    }
    if (o.csum and !r.offload and o.csum_offload)
        w.writeAll("  note: the device does not offer checksum offload " ++
            "on this queue\n") catch {};
    if (o.rss) {
        w.print("  RSS collapsed onto queue {d} for the run\n\n", .{o.queue}) catch {};
    } else {
        w.writeAll("  RSS left alone: this socket sees only " ++
            "its share of the hash\n\n") catch {};
    }
    if (!r.rx.zerocopy and o.mode != .copy)
        w.writeAll("  note: the receive queue fell back to copy mode\n\n") catch {};
    w.flush() catch {};

    if (o.cpu >= 0) {
        var set: linux.cpu_set_t = @splat(0);
        const word = @bitSizeOf(usize);
        const cpu: usize = @intCast(o.cpu);
        if (cpu >= set.len * word) fatal("-cpu {d} is past the last CPU " ++
            "a CPU set can name ({d})", .{ o.cpu, set.len * word - 1 });
        set[cpu / word] |= @as(usize, 1) << @intCast(cpu % word);
        linux.sched_setaffinity(0, &set) catch |err|
            fatal("pin to CPU {d}: {t}", .{ o.cpu, err });
    }

    const start = now();
    var rep: Reporter = .{ .w = w, .every = o.stats, .start = start, .last = start };
    const stop = if (o.shared_umem) forwardShared(&r, &rep, b) else forward(&r, &rep, b);
    summary(w, &r.c, now() - start, &r.rx, &r.tx);
    if (stop) |s| fatal("{s}: {t}", .{ s.what, s.err });

    r.tx.close(gpa);
    xout.close();
    r.rx.close(gpa);
    xin.close();
    net.rssRestore();
}

test {
    _ = ether;
    _ = net;
    _ = options;
    _ = wire;
}
