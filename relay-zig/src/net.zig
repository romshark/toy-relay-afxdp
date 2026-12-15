const std = @import("std");
const linux = std.os.linux;
const Allocator = std.mem.Allocator;
const sys = @import("sys.zig");

fn ifreqIoctl(name: []const u8, request: u32, ifr: *linux.ifreq) !void {
    if (name.len >= linux.IFNAMESIZE) return error.NameTooLong;
    const fd = try sys.fd(linux.socket(
        linux.AF.INET,
        linux.SOCK.DGRAM | linux.SOCK.CLOEXEC,
        0,
    ));
    defer _ = linux.close(fd);
    @memcpy(ifr.ifrn.name[0..name.len], name);
    ifr.ifrn.name[name.len] = 0;
    _ = try sys.check(linux.ioctl(fd, request, @intFromPtr(ifr)));
}

pub fn ifaceIndex(name: []const u8) !u32 {
    var ifr = std.mem.zeroes(linux.ifreq);
    try ifreqIoctl(name, linux.SIOCGIFINDEX, &ifr);
    return @intCast(ifr.ifru.ivalue);
}

pub fn ifaceMac(name: []const u8) ![6]u8 {
    var ifr = std.mem.zeroes(linux.ifreq);
    try ifreqIoctl(name, linux.SIOCGIFHWADDR, &ifr);
    return ifr.ifru.hwaddr.data[0..6].*;
}

pub const Neighbour = struct {
    ip: []const u8,
    mac: [6]u8,
};

pub const Lookup = union(enum) {
    found: Neighbour,
    none,
    ambiguous: usize,
};

/// lookupNeighbour is ether.NextHop over the text of /proc/net/arp: the one
/// complete entry on iface, or the one at want if want is not empty.
pub fn lookupNeighbour(table: []const u8, iface: []const u8, want: []const u8) Lookup {
    var lines = std.mem.splitScalar(u8, table, '\n');
    _ = lines.next(); // column names
    var matches: usize = 0;
    var last: Neighbour = undefined;
    while (lines.next()) |line| {
        const f = arpFields(line) orelse continue;
        const ip, const hw, const dev = .{ f[0], f[3], f[5] };
        if (!std.mem.eql(u8, dev, iface)) continue;
        if (want.len != 0 and !std.mem.eql(u8, ip, want)) continue;
        const mac = parseMac(hw) orelse continue;
        // An incomplete entry.
        if (std.mem.allEqual(u8, &mac, 0)) continue;
        matches += 1;
        last = .{ .ip = ip, .mac = mac };
    }
    return switch (matches) {
        0 => .none,
        1 => .{ .found = last },
        else => .{ .ambiguous = matches },
    };
}

fn arpFields(line: []const u8) ?[6][]const u8 {
    var fields: [6][]const u8 = undefined;
    var it = std.mem.tokenizeAny(u8, line, " \t");
    for (&fields) |*f| f.* = it.next() orelse return null;
    return fields;
}

/// parseMac parses the colon-separated form /proc/net/arp prints.
pub fn parseMac(s: []const u8) ?[6]u8 {
    var mac: [6]u8 = undefined;
    var parts = std.mem.splitScalar(u8, s, ':');
    for (&mac) |*b| {
        const part = parts.next() orelse return null;
        if (part.len < 1 or part.len > 2) return null;
        b.* = 0;
        for (part) |ch| b.* = b.* << 4 | (std.fmt.charToDigit(ch, 16) catch return null);
    }
    return if (parts.next() == null) mac else null;
}

pub fn nextHop(
    io: std.Io,
    gpa: Allocator,
    iface: []const u8,
    want: []const u8,
) ?Neighbour {
    const table = readProc(io, gpa, "/proc/net/arp") catch |err| {
        std.log.warn("read /proc/net/arp: {t}", .{err});
        return null;
    };
    switch (lookupNeighbour(table, iface, want)) {
        .found => |n| return n,
        .none => if (want.len != 0)
            std.log.warn("no neighbour entry for {s} on {s}; add one with " ++
                "`ip neigh replace {s} lladdr <mac> dev {s}`", .{
                want, iface, want, iface,
            })
        else
            std.log.warn("no neighbours on {s} to forward to; pass -next-hop", .{iface}),
        .ambiguous => |n| std.log.warn(
            "{s} has {d} neighbours; pass -next-hop to choose",
            .{ iface, n },
        ),
    }
    return null;
}

/// readProc reads a procfs file. Dir.readFileAlloc reads positionally and
/// stops at the size stat reports, which is 0 for these files.
fn readProc(io: std.Io, gpa: Allocator, path: []const u8) ![]u8 {
    const file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var r = file.readerStreaming(io, &.{});
    return r.interface.allocRemaining(gpa, .limited(1 << 20)) catch |err| switch (err) {
        error.ReadFailed => r.err.?,
        else => |e| e,
    };
}

// The ioctl under `ethtool -X`, as in relay-c/net.c.
// The Go and Rust relays run ethtool itself.
const ETHTOOL_GRXRINGS = 0x2d;
const ETHTOOL_GRXFHINDIR = 0x38;
const ETHTOOL_SRXFHINDIR = 0x39;

/// struct ethtool_rxnfc. ETHTOOL_GRXRINGS fills in only data,
/// but the kernel copies the whole struct both ways.
const EthtoolRxnfc = extern struct {
    cmd: u32,
    flow_type: u32 = 0,
    data: u64 = 0,
    rest: [176]u8 = @splat(0),
};

comptime {
    std.debug.assert(@sizeOf(EthtoolRxnfc) == 192);
}

/// What rssRestore puts back: struct ethtool_rxfh_indir as words,
/// the command, the size, then the ring of each entry.
var rss_saved: ?struct { iface: []const u8, table: []u32 } = null;

fn rssIoctl(iface: []const u8, data: *anyopaque) !void {
    var ifr = std.mem.zeroes(linux.ifreq);
    ifr.ifru.data = @ptrCast(data);
    try ifreqIoctl(iface, linux.SIOCETHTOOL, &ifr);
}

/// rssCollapse steers all RSS traffic to queue 0 and saves the table for rssRestore.
/// Like the other relays it refuses a table that is not the even
/// spread `ethtool -X equal N` writes, the one table ethtool can put back.
pub fn rssCollapse(arena: Allocator, iface: []const u8) !void {
    var rings: EthtoolRxnfc = .{ .cmd = ETHTOOL_GRXRINGS };
    try rssIoctl(iface, &rings);
    var probe = [2]u32{ ETHTOOL_GRXFHINDIR, 0 };
    try rssIoctl(iface, &probe);
    const size = probe[1];

    const saved = try arena.alloc(u32, 2 + size);
    saved[0..2].* = .{ ETHTOOL_GRXFHINDIR, size };
    try rssIoctl(iface, saved.ptr);
    for (saved[2..], 0..) |ring, i| {
        if (rings.data == 0 or ring != i % rings.data) {
            std.log.warn("the RSS table of {s} is not the even spread " ++
                "over its {d} receive rings, which is the one table " ++
                "the Go and Rust relays can put back; " ++
                "pass -rss=false and steer it yourself", .{ iface, rings.data });
            return error.UnevenRssTable;
        }
    }
    const name = try arena.dupe(u8, iface);

    const zero = try arena.alloc(u32, 2 + size);
    @memset(zero, 0);
    zero[0..2].* = .{ ETHTOOL_SRXFHINDIR, size };
    try rssIoctl(iface, zero.ptr);
    saved[0] = ETHTOOL_SRXFHINDIR;
    rss_saved = .{ .iface = name, .table = saved };
}

/// rssRestore puts back the table rssCollapse saved, once. SIGKILL cannot
/// restore it in any implementation.
pub fn rssRestore() void {
    const saved = rss_saved orelse return;
    rss_saved = null;
    rssIoctl(saved.iface, saved.table.ptr) catch |err|
        std.log.warn("restore the RSS table of {s}: {t}", .{ saved.iface, err });
}

// The AF_XDP TX checksum capability, as underlay/afxdp/netdev.go reads it:
// resolve the "netdev" generic-netlink family, then NETDEV_CMD_DEV_GET.
const NLM_F_REQUEST = 1;
const NLMSG_ERROR = 2;
const GENL_ID_CTRL = 0x10;
const CTRL_CMD_GETFAMILY = 3;
const CTRL_ATTR_FAMILY_ID = 1;
const CTRL_ATTR_FAMILY_NAME = 2;
const NETDEV_CMD_DEV_GET = 1;
const NETDEV_A_DEV_IFINDEX = 1;
const NETDEV_A_DEV_XSK_FEATURES = 6;
const NETDEV_XSK_FLAGS_TX_CHECKSUM = 2;
const NLA_TYPE_MASK = 0x3fff;

const NlMsgHdr = extern struct {
    len: u32,
    type: u16,
    flags: u16,
    seq: u32,
    pid: u32 = 0,
};

const GenlMsgHdr = extern struct {
    cmd: u8,
    version: u8 = 1,
    reserved: u16 = 0,
};

const NlAttr = packed struct(u32) {
    len: u16,
    type: u16,
};

const nl_hdr_len = @sizeOf(NlMsgHdr) + @sizeOf(GenlMsgHdr);

const GenlRequest = extern struct {
    nh: NlMsgHdr,
    gh: GenlMsgHdr,
    attrs: [256]u8 align(4) = undefined,

    fn init(family: u16, cmd: u8, seq: u32) GenlRequest {
        return .{
            .nh = .{
                .len = nl_hdr_len,
                .type = family,
                .flags = NLM_F_REQUEST,
                .seq = seq,
            },
            .gh = .{ .cmd = cmd },
        };
    }

    fn put(req: *GenlRequest, attr_type: u16, data: []const u8) void {
        const bytes = std.mem.asBytes(req);
        const off = std.mem.alignForward(usize, req.nh.len, 4);
        const len = @sizeOf(NlAttr) + data.len;
        bytes[off..][0..@sizeOf(NlAttr)].* = @bitCast(NlAttr{
            .len = @intCast(len),
            .type = attr_type,
        });
        @memcpy(bytes[off + @sizeOf(NlAttr) ..][0..data.len], data);
        req.nh.len = @intCast(off + std.mem.alignForward(usize, len, 4));
    }
};

/// genlTalk sends one request and returns its reply. NLM_F_ACK is left out:
/// a GET answers with data and then an ACK, and the unread ACK would be taken
/// for the next request's reply.
fn genlTalk(
    fd: linux.fd_t,
    req: *const GenlRequest,
    buf: *align(4) [4096]u8,
) ![]const u8 {
    _ = try sys.check(linux.sendto(fd, std.mem.asBytes(req).ptr, req.nh.len, 0, null, 0));
    const n = try sys.check(linux.recvfrom(fd, buf, buf.len, 0, null, null));
    const nh: *const NlMsgHdr = @ptrCast(buf);
    if (n < @sizeOf(NlMsgHdr) or nh.len < @sizeOf(NlMsgHdr) or nh.len > n)
        return error.BadMessage;
    if (nh.type == NLMSG_ERROR) {
        if (nh.len < @sizeOf(NlMsgHdr) + 4) return error.BadMessage;
        const code = std.mem.readInt(i32, buf[@sizeOf(NlMsgHdr)..][0..4], .little);
        _ = try sys.check(@bitCast(@as(isize, code)));
        return error.BadMessage;
    }
    return buf[0..nh.len];
}

/// findAttr returns the payload of the first attribute of type after the
/// genl header, if it holds at least min bytes.
fn findAttr(msg: []const u8, attr_type: u16, min: usize) ?[]const u8 {
    var p: usize = nl_hdr_len;
    while (p + @sizeOf(NlAttr) <= msg.len) {
        const a: NlAttr = @bitCast(msg[p..][0..@sizeOf(NlAttr)].*);
        if (a.len < @sizeOf(NlAttr) or p + a.len > msg.len) return null;
        if (a.type & NLA_TYPE_MASK == attr_type)
            return if (a.len >= @sizeOf(NlAttr) + min)
                msg[p + @sizeOf(NlAttr) .. p + a.len]
            else
                null;
        p += std.mem.alignForward(usize, a.len, 4);
    }
    return null;
}

pub fn txChecksumOffload(ifindex: u32) !bool {
    const fd = try sys.fd(linux.socket(
        linux.AF.NETLINK,
        linux.SOCK.RAW | linux.SOCK.CLOEXEC,
        linux.NETLINK.GENERIC,
    ));
    defer _ = linux.close(fd);
    var buf: [4096]u8 align(4) = undefined;

    var req: GenlRequest = .init(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1);
    req.put(CTRL_ATTR_FAMILY_NAME, "netdev\x00");
    const id = findAttr(
        try genlTalk(fd, &req, &buf),
        CTRL_ATTR_FAMILY_ID,
        2,
    ) orelse return error.FileNotFound;

    req = .init(std.mem.readInt(u16, id[0..2], .little), NETDEV_CMD_DEV_GET, 2);
    req.put(NETDEV_A_DEV_IFINDEX, std.mem.asBytes(&ifindex));
    const feats = findAttr(
        try genlTalk(fd, &req, &buf),
        NETDEV_A_DEV_XSK_FEATURES,
        8,
    ) orelse return false;
    return std.mem.readInt(u64, feats[0..8], .little) & NETDEV_XSK_FLAGS_TX_CHECKSUM != 0;
}

test parseMac {
    try std.testing.expectEqual(
        [6]u8{ 0x58, 0xa2, 0xe1, 0x04, 0xa9, 0x9b },
        parseMac("58:a2:e1:04:a9:9b").?,
    );
    for ([_][]const u8{
        "",
        "58:a2:e1:04:a9",
        "58:a2:e1:04:a9:9b:00",
        "58:a2:e1:04:a9:9bb",
        "58:a2:e1:04:a9:zz",
        "58::e1:04:a9:9b",
    }) |s| {
        try std.testing.expectEqual(null, parseMac(s));
    }
}

// The fixture relay-c and relay-rs use in their next-hop tests.
const arp =
    \\IP address       HW type     Flags       HW address            Mask     Device
    \\10.0.2.2         0x1         0x2         58:a2:e1:04:a9:9b     *        bottom_2
    \\10.0.1.1         0x1         0x2         58:a2:e1:04:a9:da     *        bottom_1
    \\10.0.9.9         0x1         0x0         00:00:00:00:00:00     *        bottom_2
    \\
;

const two =
    \\IP address       HW type     Flags       HW address            Mask     Device
    \\10.0.2.2         0x1         0x2         58:a2:e1:04:a9:9b     *        bottom_2
    \\10.0.2.3         0x1         0x2         58:a2:e1:04:a9:9b     *        bottom_2
    \\
;

test lookupNeighbour {
    const t = std.testing;
    // Without skipping the incomplete entry bottom_2 would look ambiguous.
    const n = lookupNeighbour(arp, "bottom_2", "").found;
    try t.expectEqualStrings("10.0.2.2", n.ip);
    try t.expectEqual([6]u8{ 0x58, 0xa2, 0xe1, 0x04, 0xa9, 0x9b }, n.mac);

    try t.expectEqualStrings(
        "10.0.1.1",
        lookupNeighbour(arp, "bottom_1", "10.0.1.1").found.ip,
    );
    try t.expectEqual(.none, lookupNeighbour(arp, "bottom_3", ""));
    try t.expectEqual(.none, lookupNeighbour(arp, "bottom_2", "10.0.2.7"));
    try t.expectEqual(Lookup{ .ambiguous = 2 }, lookupNeighbour(two, "bottom_2", ""));
    try t.expectEqualStrings(
        "10.0.2.3",
        lookupNeighbour(two, "bottom_2", "10.0.2.3").found.ip,
    );
    try t.expectEqual(.none, lookupNeighbour("", "bottom_2", ""));
}
