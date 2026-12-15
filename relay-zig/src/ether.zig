//! The underlay headers of internal/ether: Ethernet, IPv4 without options on
//! the way out, and UDP.

const std = @import("std");
const wire = @import("wire.zig");

pub const eth_len = 14;
pub const ip_len = 20;
pub const udp_len = 8;
pub const header_len = eth_len + ip_len + udp_len;
pub const max_frame = header_len + wire.max_packet;
pub const csum_start = eth_len + ip_len;
pub const csum_offset = 6;

pub const Ip4 = [4]u8;

fn be16(b: []const u8) u16 {
    return std.mem.readInt(u16, b[0..2], .big);
}

fn put16(b: []u8, v: u16) void {
    std.mem.writeInt(u16, b[0..2], v, .big);
}

pub const Span = struct { off: usize, len: usize };

/// parse finds the checked datagram in an unfragmented IPv4 UDP frame
/// addressed to ip:port. Like ether.Parse it verifies neither checksum.
pub fn parse(frame: []const u8, ip: Ip4, port: u16) ?Span {
    if (frame.len < header_len or be16(frame[12..]) != 0x0800) return null;
    const hdr = frame[eth_len..];
    if (hdr[0] >> 4 != 4) return null;
    const ihl = @as(usize, hdr[0] & 0x0f) * 4;
    if (ihl < ip_len or frame.len < eth_len + ihl + udp_len) return null;
    if (hdr[9] != 17) return null;
    // A fragment, first or later: forwarding one is how a frame-level relay
    // would disagree with a socket-level one.
    if (be16(hdr[6..]) & 0x3fff != 0) return null;
    if (!std.mem.eql(u8, hdr[16..20], &ip)) return null;
    // Short frames are padded to 60 bytes; the IP length says where the
    // packet ends.
    const total: usize = be16(hdr[2..]);
    if (total < ihl + udp_len or eth_len + total > frame.len) return null;
    const udp = frame[eth_len + ihl ..];
    if (be16(udp[2..]) != port) return null;
    const ulen: usize = be16(udp[4..]);
    if (ulen < udp_len or ulen > total - ihl) return null;
    return .{ .off = eth_len + ihl + udp_len, .len = ulen - udp_len };
}

fn sum16(b: []const u8, seed: u32) u32 {
    var sum = seed;
    var i: usize = 0;
    while (i + 2 <= b.len) : (i += 2) sum += be16(b[i..]);
    if (i < b.len) sum += @as(u32, b[i]) << 8;
    return sum;
}

fn fold16(sum: u32) u32 {
    var s = sum;
    while (s >> 16 != 0) s = (s & 0xffff) + (s >> 16);
    return s;
}

fn fold64(sum: u64, carries: u64) u32 {
    const r = @addWithOverflow(sum, carries);
    var s = (r[0] >> 32) + (r[0] & 0xffffffff) + r[1];
    s = (s >> 32) + (s & 0xffffffff);
    s = (s >> 16) + (s & 0xffff);
    s = (s >> 16) + (s & 0xffff);
    return @intCast(s);
}

fn pseudoHeader(src: Ip4, dst: Ip4, udp_length: usize) u32 {
    return sum16(&src, 0) + sum16(&dst, 0) + 17 + @as(u32, @intCast(udp_length));
}

/// csumSum returns the folded ones-complement sum of src:
/// csumCopy without the copy, for a payload that stays where it is.
pub fn csumSum(src: []const u8) u32 {
    var sum: u64 = 0;
    var carries: u64 = 0;
    var i: usize = 0;
    while (i + 8 <= src.len) : (i += 8) {
        const r = @addWithOverflow(sum, std.mem.readInt(u64, src[i..][0..8], .big));
        sum = r[0];
        carries += r[1];
    }
    return fold16(sum16(src[i..], fold64(sum, carries)));
}

/// csumCopy copies src to the start of dst and returns the folded
/// ones-complement sum of it, in the one pass over the payload.
pub fn csumCopy(dst: []u8, src: []const u8) u32 {
    std.debug.assert(dst.len >= src.len);
    var sum: u64 = 0;
    var carries: u64 = 0;
    var i: usize = 0;
    while (i + 8 <= src.len) : (i += 8) {
        const v = src[i..][0..8];
        dst[i..][0..8].* = v.*;
        const r = @addWithOverflow(sum, std.mem.readInt(u64, v, .big));
        sum = r[0];
        carries += r[1];
    }
    const tail = src[i..];
    @memcpy(dst[i..][0..tail.len], tail);
    return fold16(sum16(tail, fold64(sum, carries)));
}

/// Builder writes egress frames from a template, like ether.Builder.
pub const Builder = struct {
    template: [header_len]u8,
    /// The template's IP header words, summed: the part of the IP checksum
    /// that is the same for every packet.
    ip_sum: u32 = 0,
    src_ip: Ip4,
    src_port: u16,
    id: u16 = 0,
    csum: bool,

    /// Laid carries what layout wrote to finishOffload or finishSum,
    /// so they need not read the new headers back.
    pub const Laid = struct {
        len: usize,
        pseudo: u32,
        /// The UDP header's words with the checksum field zero.
        udp_header: u32,
    };

    pub fn init(
        src_mac: [6]u8,
        dst_mac: [6]u8,
        src_ip: Ip4,
        src_port: u16,
        ttl: u8,
        csum: bool,
    ) Builder {
        var b: Builder = .{
            .template = @splat(0),
            .src_ip = src_ip,
            .src_port = src_port,
            .csum = csum,
        };
        const tpl = &b.template;
        tpl[0..6].* = dst_mac;
        tpl[6..12].* = src_mac;
        put16(tpl[12..], 0x0800);
        const ip = tpl[eth_len..];
        ip[0] = 0x45;
        put16(ip[6..], 0x4000); // Don't Fragment
        ip[8] = ttl;
        ip[9] = 17;
        ip[12..16].* = src_ip;
        put16(tpl[eth_len + ip_len ..], src_port);
        b.ip_sum = sum16(tpl[eth_len..][0..ip_len], 0);
        return b;
    }

    /// layout writes the headers for a payload of paylen bytes, which goes
    /// at out[header_len..]. The IP checksum is summed from the values: read
    /// back right after the narrow stores, the header stalls on store forwarding.
    pub fn layout(
        b: *Builder,
        out: []u8,
        dst_ip: Ip4,
        dst_port: u16,
        paylen: usize,
    ) Laid {
        const udp_length: u16 = @intCast(udp_len + paylen);
        const ip_length = ip_len + udp_length;
        b.id +%= 1;
        const ip_sum = b.ip_sum + ip_length + b.id + sum16(&dst_ip, 0);

        out[0..header_len].* = b.template;
        const ip = out[eth_len..];
        put16(ip[2..], ip_length);
        put16(ip[4..], b.id);
        put16(ip[10..], ~@as(u16, @intCast(fold16(ip_sum))));
        ip[16..20].* = dst_ip;
        const udp = out[csum_start..];
        put16(udp[2..], dst_port);
        put16(udp[4..], udp_length);
        return .{
            .len = header_len + paylen,
            .pseudo = pseudoHeader(b.src_ip, dst_ip, udp_length),
            .udp_header = @as(u32, b.src_port) + dst_port + udp_length,
        };
    }

    /// finishOffload seeds the UDP checksum with the pseudo-header sum for
    /// the NIC to finish: the CHECKSUM_PARTIAL contract.
    pub fn finishOffload(b: *const Builder, frame: []u8, laid: Laid) void {
        if (!b.csum) return;
        put16(frame[csum_start + csum_offset ..], @intCast(fold16(laid.pseudo)));
    }

    /// finishSum completes the UDP checksum from the payload sum csumCopy or
    /// csumSum returned.
    pub fn finishSum(b: *const Builder, frame: []u8, laid: Laid, paysum: u32) void {
        if (!b.csum) return;
        const c = ~@as(u16, @intCast(fold16(laid.pseudo + laid.udp_header + paysum)));
        // Zero means no checksum in UDP.
        put16(frame[csum_start + csum_offset ..], if (c == 0) 0xffff else c);
    }
};

const t = std.testing;

/// plainSum is an independent 16-bit reference for csumCopy and csumSum.
fn plainSum(b: []const u8) u32 {
    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 2 <= b.len) : (i += 2) sum += @as(u32, b[i]) << 8 | b[i + 1];
    if (i < b.len) sum += @as(u32, b[i]) << 8;
    while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
    return sum;
}

test "csumCopy and csumSum at every length and alignment" {
    var src: [300]u8 = undefined;
    for (&src, 0..) |*b, i| b.* = @truncate(i * 31 + 7);
    var dst: [300]u8 = undefined;
    for (0..src.len + 1) |n| {
        @memset(&dst, 0xcc);
        const want = plainSum(src[0..n]);
        try t.expectEqual(want, csumCopy(&dst, src[0..n]));
        try t.expectEqualSlices(u8, src[0..n], dst[0..n]);
        try t.expect(std.mem.allEqual(u8, dst[n..], 0xcc));
        try t.expectEqual(want, csumSum(src[0..n]));
    }

    // All ones sums to 0xffff, which must not fold to zero.
    try t.expectEqual(0xffff, csumSum(&(@as([64]u8, @splat(0xff)))));

    // Two all-ones words then a 1 leave the 64-bit sum at its maximum with a
    // carry counted, so fold64's first addition carries out.
    var edge: [24]u8 = @splat(0);
    @memset(edge[0..16], 0xff);
    edge[23] = 1;
    try t.expectEqual(plainSum(&edge), csumSum(&edge));
    try t.expectEqual(plainSum(&edge), csumCopy(&dst, &edge));
}

const test_src_mac = [6]u8{ 0x02, 0, 0, 0, 0, 1 };
const test_dst_mac = [6]u8{ 0x02, 0, 0, 0, 0, 2 };
const test_src_ip = Ip4{ 10, 0, 2, 1 };
const test_dst_ip = Ip4{ 10, 0, 2, 2 };

test "Builder writes the bytes internal/ether.Builder writes" {
    const gold = [_]u8{
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x44, 0x00, 0x01, 0x40, 0x00, 0x40, 0x11,
        0x22, 0xa6, 0x0a, 0x00, 0x02, 0x01, 0x0a, 0x00, 0x02, 0x02, 0x9c, 0x40,
        0x9c, 0x41, 0x00, 0x30, 0x4c, 0x93, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
        0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x61, 0x62, 0x63, 0x64,
        0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e,
    };
    var payload: [40]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = 'a' + @as(u8, @intCast(i % 26));
    var b: Builder = .init(test_src_mac, test_dst_mac, test_src_ip, 40000, 64, true);
    var frame: [max_frame]u8 = undefined;
    const laid = b.layout(&frame, test_dst_ip, 40001, payload.len);
    b.finishSum(&frame, laid, csumCopy(frame[header_len..], &payload));
    try t.expectEqualSlices(u8, &gold, frame[0..laid.len]);
}

// A UDP checksum is right when the sum over the pseudo-header,
// the UDP header and the payload comes to 0xffff.
test "Builder checksums verify, by software and by offload" {
    var payload: [wire.max_packet]u8 = undefined;
    for (&payload, 0..) |*p, i| p.* = @truncate(i * 17 + 3);
    var b: Builder = .init(test_src_mac, test_dst_mac, test_src_ip, 40000, 64, true);
    var frame: [max_frame]u8 = undefined;

    for ([_]usize{ 0, 1, 7, 8, 9, 63, 64, 65, 1448, wire.max_packet }) |paylen| {
        const laid = b.layout(&frame, test_dst_ip, 40001, paylen);
        const n = laid.len;
        b.finishSum(&frame, laid, csumCopy(frame[header_len..], payload[0..paylen]));
        try t.expectEqual(0xffff, plainSum(frame[eth_len..][0..ip_len]));
        const udp_length = udp_len + paylen;
        const len_hi: u8 = @intCast(udp_length >> 8);
        const len_lo: u8 = @truncate(udp_length);
        const pseudo = [_]u8{ 10, 0, 2, 1, 10, 0, 2, 2, 0, 17, len_hi, len_lo };
        try t.expectEqual(
            0xffff,
            fold16(plainSum(&pseudo) + plainSum(frame[csum_start..n])),
        );

        // The NIC sums from csum_start to the end, seed included, and stores
        // the complement at csum_offset: that must match the software path.
        const want = be16(frame[csum_start + csum_offset ..]);
        const m = b.layout(&frame, test_dst_ip, 40001, paylen);
        @memcpy(frame[header_len..][0..paylen], payload[0..paylen]);
        b.finishOffload(&frame, m);
        var done = ~@as(u16, @intCast(plainSum(frame[csum_start..m.len])));
        if (done == 0) done = 0xffff;
        try t.expectEqual(want, done);
    }

    // With csum off neither finish touches the field.
    b = .init(test_src_mac, test_dst_mac, test_src_ip, 40000, 64, false);
    const laid = b.layout(&frame, test_dst_ip, 40001, 16);
    @memset(frame[header_len..][0..16], 0xa5);
    b.finishSum(&frame, laid, csumSum(frame[header_len..][0..16]));
    b.finishOffload(&frame, laid);
    try t.expectEqual(0, be16(frame[csum_start + csum_offset ..]));
}

// layout sums the IP header from values instead of the bytes it wrote;
// large words and the ID wrapping must still fold to a valid checksum.
test "Builder IP checksum across the ID wrap" {
    var b: Builder = .init(
        test_src_mac,
        test_dst_mac,
        .{ 255, 255, 255, 254 },
        65535,
        255,
        true,
    );
    b.id = 0xfffd;
    var frame: [max_frame]u8 = undefined;
    for (0..4) |_| {
        _ = b.layout(&frame, .{ 255, 255, 255, 255 }, 65535, wire.max_packet);
        try t.expectEqual(0xffff, plainSum(frame[eth_len..][0..ip_len]));
    }
    try t.expectEqual(1, be16(frame[eth_len + 4 ..]));
}

test parse {
    var payload: [64]u8 = undefined;
    for (&payload, 1..) |*p, i| p.* = @intCast(i);
    var b: Builder = .init(test_src_mac, test_dst_mac, test_src_ip, 40000, 64, true);
    var frame: [max_frame]u8 = undefined;
    const laid = b.layout(&frame, test_dst_ip, 40001, payload.len);
    const n = laid.len;
    b.finishSum(&frame, laid, csumCopy(frame[header_len..], &payload));

    const s = parse(frame[0..n], test_dst_ip, 40001).?;
    try t.expectEqual(header_len, s.off);
    try t.expectEqualSlices(u8, &payload, frame[s.off..][0..s.len]);

    // Padded to the Ethernet minimum: the padding is not payload.
    var small: [max_frame]u8 = undefined;
    try t.expect(b.layout(&small, test_dst_ip, 40001, 4).len < 60);
    try t.expectEqual(4, parse(small[0..60], test_dst_ip, 40001).?.len);

    // A word of IP options moves the payload, and the zero-copy rewrite offset with it.
    var opt: [max_frame]u8 = undefined;
    @memcpy(opt[0 .. eth_len + ip_len], frame[0 .. eth_len + ip_len]);
    @memcpy(
        opt[eth_len + ip_len + 4 ..][0 .. n - eth_len - ip_len],
        frame[eth_len + ip_len .. n],
    );
    opt[eth_len] = 0x46;
    put16(opt[eth_len + 2 ..], be16(frame[eth_len + 2 ..]) + 4);
    const o = parse(opt[0 .. n + 4], test_dst_ip, 40001).?;
    try t.expectEqual(header_len + 4, o.off);
    try t.expectEqualSlices(u8, &payload, opt[o.off..][0..o.len]);

    const bad = [_]struct { []const u8, usize, u8 }{
        .{ "not IPv4", 12, 0x86 },
        .{ "IP version 6", eth_len, 0x65 },
        .{ "an IHL below the minimum", eth_len, 0x44 },
        .{ "TCP", eth_len + 9, 6 },
        .{ "a first fragment", eth_len + 6, 0x20 },
        .{ "a later fragment", eth_len + 7, 0x01 },
        .{ "another address", eth_len + 19, 9 },
        .{ "another port", eth_len + ip_len + 3, 0x42 },
        .{ "an IP length past the frame", eth_len + 2, 0xff },
        .{ "a UDP length below its header", eth_len + ip_len + 5, 1 },
        .{ "a UDP length past the IP length", eth_len + ip_len + 4, 0xff },
    };
    for (bad) |c| {
        var broken = frame;
        broken[c[1]] = c[2];
        if (parse(broken[0..n], test_dst_ip, 40001) != null) {
            std.debug.print("{s} was accepted\n", .{c[0]});
            return error.TestUnexpectedResult;
        }
    }
    for (0..header_len) |len|
        try t.expectEqual(null, parse(frame[0..len], test_dst_ip, 40001));
}
