//! The flags of internal/xdprelay, parsed by the rules of Go's flag package
//! so a command line one relay accepts is one the others accept.

const std = @import("std");

pub const Mode = enum { auto, zerocopy, copy };

pub const Options = struct {
    in: []const u8 = "",
    out: []const u8 = "",
    listen: []const u8 = "10.0.1.2:40000",
    egress: []const u8 = "10.0.2.1:0",
    next_hop: []const u8 = "",
    queue: i32 = 0,
    mode: Mode = .auto,
    cpu: i32 = -1,
    batch: i32 = 64,
    frames: i32 = 8192,
    ttl: i32 = 64,
    rss: bool = true,
    csum: bool = true,
    csum_offload: bool = true,
    shared_umem: bool = false,
    /// -stats in seconds; 0 turns the progress lines off.
    stats: f64 = 1,
};

pub const usage =
    \\usage: zig_afxdp -in IFACE [-out IFACE] [-listen IP:PORT] [-egress IP:PORT]
    \\    [-next-hop IP] [-queue N] [-rss=false] [-xdp-mode auto|zerocopy|copy]
    \\    [-shared-umem] [-cpu N] [-batch N] [-frames N]
    \\    [-ttl N] [-csum=false] [-csum-offload=false] [-stats DURATION]
    \\
;

pub const Error = error{
    /// Print the message, if any, then the usage, and exit 2.
    Usage,
    /// Print the message and exit 1.
    Invalid,
};

pub const Diagnostic = struct {
    buf: [256]u8 = undefined,
    msg: []const u8 = "",

    fn fail(d: *Diagnostic, err: Error, comptime fmt: []const u8, args: anytype) Error {
        d.msg = std.fmt.bufPrint(&d.buf, fmt, args) catch &d.buf;
        return err;
    }
};

const Flag = enum {
    in,
    out,
    listen,
    egress,
    @"next-hop",
    queue,
    @"xdp-mode",
    cpu,
    batch,
    frames,
    ttl,
    stats,
    cpuprofile,
    rss,
    csum,
    @"csum-offload",
    @"shared-umem",
    h,
    help,
};

/// parse reads args, the command line without the program name: one or two dashes,
/// -flag value or -flag=value, a boolean true when it stands alone,
/// and -- to end the flags. Where Go would stop at a positional argument and
/// ignore the rest, which turns -rss false into -rss, it fails.
pub fn parse(args: []const [:0]const u8, diag: *Diagnostic) Error!Options {
    var o: Options = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--")) {
            if (i + 1 < args.len)
                return diag.fail(error.Usage, "unexpected argument {q}", .{args[i + 1]});
            break;
        }
        if (arg.len < 2 or arg[0] != '-')
            return diag.fail(error.Usage, "unexpected argument {q}; " ++
                "a boolean flag takes its value as -flag=value", .{arg});
        var name: []const u8 = if (arg[1] == '-') arg[2..] else arg[1..];
        if (name.len == 0 or name[0] == '-' or name[0] == '=')
            return diag.fail(error.Usage, "bad flag syntax: {s}", .{arg});
        var value: ?[]const u8 = null;
        if (std.mem.cutScalar(u8, name, '=')) |kv| name, value = kv;

        const flag = std.meta.stringToEnum(Flag, name) orelse
            return diag.fail(error.Usage, "flag provided but not defined: -{s}", .{name});
        switch (flag) {
            .h, .help => return error.Usage,
            .rss, .csum, .@"csum-offload", .@"shared-umem" => {
                const v = if (value) |s|
                    parseGoBool(s) orelse return diag.fail(
                        error.Invalid,
                        "-{s}: {s} is not a boolean",
                        .{ name, s },
                    )
                else
                    true;
                switch (flag) {
                    .rss => o.rss = v,
                    .csum => o.csum = v,
                    .@"csum-offload" => o.csum_offload = v,
                    .@"shared-umem" => o.shared_umem = v,
                    else => unreachable,
                }
                continue;
            },
            else => {},
        }

        const v = value orelse next: {
            i += 1;
            if (i == args.len)
                return diag.fail(error.Usage, "flag needs an argument: -{s}", .{name});
            break :next args[i];
        };
        switch (flag) {
            .in => o.in = v,
            .out => o.out = v,
            .listen => o.listen = v,
            .egress => o.egress = v,
            .@"next-hop" => o.next_hop = v,
            .queue => o.queue = try parseInt(v, name, diag),
            .@"xdp-mode" => o.mode = std.meta.stringToEnum(Mode, v) orelse
                return diag.fail(error.Invalid, "-xdp-mode: {s} is not one of " ++
                    "auto, zerocopy, copy", .{v}),
            .cpu => o.cpu = try parseInt(v, name, diag),
            .batch => o.batch = try parseInt(v, name, diag),
            .frames => o.frames = try parseInt(v, name, diag),
            .ttl => o.ttl = try parseInt(v, name, diag),
            .stats => o.stats = parseGoDuration(v) orelse
                return diag.fail(error.Invalid, "-stats: {s} is not a duration", .{v}),
            .cpuprofile => std.log.warn("-cpuprofile: no profiler here; ignored", .{}),
            else => unreachable,
        }
    }

    if (o.in.len == 0) return diag.fail(error.Invalid, "-in is required", .{});
    if (o.out.len == 0) o.out = o.in;
    if (o.frames < 4 or !std.math.isPowerOfTwo(o.frames)) return diag.fail(
        error.Invalid,
        "-frames must be a power of two, got {d}",
        .{o.frames},
    );
    if (o.batch < 1) return diag.fail(
        error.Invalid,
        "-batch must be at least 1, got {d}",
        .{o.batch},
    );
    if (o.ttl < 0 or o.ttl > 255) return diag.fail(
        error.Invalid,
        "-ttl must be between 0 and 255, got {d}",
        .{o.ttl},
    );
    return o;
}

fn parseInt(s: []const u8, name: []const u8, diag: *Diagnostic) Error!i32 {
    return std.fmt.parseInt(i32, s, 10) catch
        diag.fail(error.Invalid, "-{s}: {s} is not a number", .{ name, s });
}

/// parseGoBool is strconv.ParseBool.
pub fn parseGoBool(s: []const u8) ?bool {
    const map = std.StaticStringMap(bool).initComptime(.{
        .{ "1", true },      .{ "t", true },      .{ "T", true },
        .{ "TRUE", true },   .{ "true", true },   .{ "True", true },
        .{ "0", false },     .{ "f", false },     .{ "F", false },
        .{ "FALSE", false }, .{ "false", false }, .{ "False", false },
    });
    return map.get(s);
}

/// parseGoDuration is time.ParseDuration, in seconds: an optional sign,
/// then "0" or decimal numbers with units, such as "1m30s".
pub fn parseGoDuration(s: []const u8) ?f64 {
    const units = std.StaticStringMap(f64).initComptime(.{
        .{ "ns", 1e-9 }, .{ "us", 1e-6 }, .{ "\u{b5}s", 1e-6 }, .{ "\u{3bc}s", 1e-6 },
        .{ "ms", 1e-3 }, .{ "s", 1 },     .{ "m", 60 },         .{ "h", 3600 },
    });
    var p = s;
    var neg = false;
    if (p.len > 0 and (p[0] == '-' or p[0] == '+')) {
        neg = p[0] == '-';
        p = p[1..];
    }
    if (std.mem.eql(u8, p, "0")) return 0;
    if (p.len == 0) return null;
    var total: f64 = 0;
    while (p.len > 0) {
        var v: f64 = 0;
        var digits = false;
        while (p.len > 0 and std.ascii.isDigit(p[0])) : (p = p[1..]) {
            v = v * 10 + @as(f64, @floatFromInt(p[0] - '0'));
            digits = true;
        }
        if (p.len > 0 and p[0] == '.') {
            p = p[1..];
            var scale: f64 = 1;
            while (p.len > 0 and std.ascii.isDigit(p[0])) : (p = p[1..]) {
                scale /= 10;
                v += @as(f64, @floatFromInt(p[0] - '0')) * scale;
                digits = true;
            }
        }
        if (!digits) return null;
        var n: usize = 0;
        while (n < p.len and p[n] != '.' and !std.ascii.isDigit(p[n])) n += 1;
        total += v * (units.get(p[0..n]) orelse return null);
        p = p[n..];
    }
    return if (neg) -total else total;
}

/// parseIp4 parses a dotted quad as netip.ParseAddr does:
/// four decimal fields of at most 255, no sign, no space, no leading zero.
pub fn parseIp4(s: []const u8) ?[4]u8 {
    var ip: [4]u8 = undefined;
    var fields = std.mem.splitScalar(u8, s, '.');
    for (&ip) |*b| {
        const f = fields.next() orelse return null;
        if (f.len == 0 or f.len > 3 or (f.len > 1 and f[0] == '0')) return null;
        var v: u16 = 0;
        for (f) |ch| {
            if (!std.ascii.isDigit(ch)) return null;
            v = v * 10 + (ch - '0');
        }
        b.* = std.math.cast(u8, v) orelse return null;
    }
    return if (fields.next() == null) ip else null;
}

pub const AddrPort = struct { ip: [4]u8, port: u16 };

/// parseAddrPort parses a.b.c.d:port as netip.ParseAddrPort does for IPv4.
pub fn parseAddrPort(s: []const u8) ?AddrPort {
    const colon = std.mem.findScalarLast(u8, s, ':') orelse return null;
    const ip = parseIp4(s[0..colon]) orelse return null;
    const digits = s[colon + 1 ..];
    if (digits.len == 0) return null;
    var port: u32 = 0;
    for (digits) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
        port = port * 10 + (ch - '0');
        if (port > 65535) return null;
    }
    return .{ .ip = ip, .port = @intCast(port) };
}

const t = std.testing;

test parseAddrPort {
    try t.expectEqual(
        AddrPort{ .ip = .{ 10, 0, 1, 2 }, .port = 40000 },
        parseAddrPort("10.0.1.2:40000").?,
    );
    try t.expectEqual(0, parseAddrPort("10.0.2.1:0").?.port);
    try t.expectEqual(65535, parseAddrPort("1.2.3.4:65535").?.port);
    for ([_][]const u8{
        "10.0.1.2:",
        "10.0.1.2:4000x",
        "10.0.1.2: 40000",
        "10.0.1.2:+40000",
        "10.0.1.2:-1",
        "10.0.1.2:65536",
        "10.0.1.2:99999999999999999999",
        "10.0.1.2",
        "10.0.1:40000",
        ":40000",
        "10.0.1.256:40000",
        "10.0.01.2:40000", // netip refuses a leading zero
        "10.0.1.2.3:40000",
    }) |s| try t.expectEqual(null, parseAddrPort(s));
}

test parseGoBool {
    for ([_][]const u8{ "1", "t", "T", "TRUE", "true", "True" }) |s|
        try t.expectEqual(true, parseGoBool(s).?);
    for ([_][]const u8{ "0", "f", "F", "FALSE", "false", "False" }) |s|
        try t.expectEqual(false, parseGoBool(s).?);
    for ([_][]const u8{ "", "maybe", "yes", "tRUE", "true ", "2" }) |s|
        try t.expectEqual(null, parseGoBool(s));
}

test parseGoDuration {
    const cases = [_]struct { []const u8, f64 }{
        .{ "0", 0 },          .{ "+0", 0 },              .{ "-0", 0 },
        .{ "1s", 1 },         .{ "500ms", 0.5 },         .{ "1m30s", 90 },
        .{ "1.5s", 1.5 },     .{ ".5s", 0.5 },           .{ "1.s", 1 },
        .{ "250us", 250e-6 }, .{ "250\u{b5}s", 250e-6 }, .{ "250\u{3bc}s", 250e-6 },
        .{ "2h", 7200 },      .{ "-1s", -1 },            .{ "1ns", 1e-9 },
    };
    for (cases) |c| try t.expectApproxEqAbs(c[1], parseGoDuration(c[0]).?, 1e-12);
    for ([_][]const u8{
        "", "5", "5parsecs", ".", "s", "-", "1s2", "1 s", "+", "0x1s",
    }) |s| try t.expectEqual(null, parseGoDuration(s));
}

test "parse accepts the registry's command line and Go's forms" {
    var d: Diagnostic = .{};
    var o = try parse(&.{
        "-next-hop",    "10.0.2.2",   "-in",       "bottom_1",
        "-out",         "bottom_2",   "-listen",   "10.0.1.2:40000",
        "-egress",      "10.0.2.1:0", "-stats",    "0",
        "-cpu",         "4",          "-xdp-mode", "zerocopy",
        "-shared-umem",
    }, &d);
    try t.expectEqualStrings("bottom_1", o.in);
    try t.expectEqualStrings("bottom_2", o.out);
    try t.expectEqualStrings("10.0.2.2", o.next_hop);
    try t.expectEqual(4, o.cpu);
    try t.expectEqual(0, o.stats);
    try t.expectEqual(.zerocopy, o.mode);
    try t.expect(o.shared_umem and o.rss and o.csum);

    o = try parse(&.{
        "--in", "x",  "-rss=false",   "-csum=F", "-csum-offload=0",
        "-cpu", "-1", "-stats=250ms",
    }, &d);
    try t.expectEqualStrings("x", o.out);
    try t.expect(!o.rss and !o.csum and !o.csum_offload);
    try t.expectEqual(-1, o.cpu);
    try t.expectEqual(0.25, o.stats);
    try t.expectEqual(64, o.batch);
    try t.expectEqual(8192, o.frames);
    try t.expectEqual(64, o.ttl);

    o = try parse(&.{ "-in=y", "-shared-umem=true", "--" }, &d);
    try t.expect(std.mem.eql(u8, o.in, "y") and o.shared_umem);
}

test "parse refuses what Go refuses, and a positional argument" {
    const cases = [_]struct { []const [:0]const u8, Error }{
        .{ &.{}, error.Invalid },
        .{ &.{ "-in", "x", "-rss", "false" }, error.Usage },
        .{ &.{ "-in", "x", "--", "y" }, error.Usage },
        .{ &.{ "-in", "x", "-nope" }, error.Usage },
        .{ &.{ "-in", "x", "---rss" }, error.Usage },
        .{ &.{ "-in", "x", "-=1" }, error.Usage },
        .{ &.{"-in"}, error.Usage },
        .{ &.{"-h"}, error.Usage },
        .{ &.{ "-in", "x", "-rss=maybe" }, error.Invalid },
        .{ &.{ "-in", "x", "-cpu", "four" }, error.Invalid },
        .{ &.{ "-in", "x", "-cpu", "4294967296" }, error.Invalid },
        .{ &.{ "-in", "x", "-frames", "1000" }, error.Invalid },
        .{ &.{ "-in", "x", "-frames", "2" }, error.Invalid },
        .{ &.{ "-in", "x", "-batch", "0" }, error.Invalid },
        .{ &.{ "-in", "x", "-ttl", "256" }, error.Invalid },
        .{ &.{ "-in", "x", "-xdp-mode", "fast" }, error.Invalid },
        .{ &.{ "-in", "x", "-stats", "1" }, error.Invalid },
    };
    for (cases) |c| {
        var d: Diagnostic = .{};
        try t.expectError(c[1], parse(c[0], &d));
    }
}
