//! The checked-datagram format of wire/wire.go and the key of internal/key.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const mac_len = 16;
pub const header_len = 24;
pub const version = 1;
pub const max_packet = 1472;
pub const off_dst_ip = 16;
pub const off_dst_port = 20;
pub const off_version = 22;
pub const off_reserved = 23;

pub const key_env = "WIRE_KEY";
pub const key_min_len = 16;

pub const Check = enum { ok, malformed, oversize };

/// check applies wire.ParseHeader's rules in its order, so a packet that
/// breaks two lands in the same counter as in Go. It does not check the MAC.
pub fn check(pkt: []const u8) Check {
    if (pkt.len < header_len) return .malformed;
    if (pkt.len > max_packet) return .oversize;
    if (pkt[off_version] != version or pkt[off_reserved] != 0) return .malformed;
    return .ok;
}

pub fn dstIp(pkt: []const u8) [4]u8 {
    return pkt[off_dst_ip..][0..4].*;
}

pub fn dstPort(pkt: []const u8) u16 {
    return std.mem.readInt(u16, pkt[off_dst_port..][0..2], .big);
}

/// Verifier is HMAC-SHA256 with both pads absorbed once.
/// std.crypto.auth.hmac hashes the outer pad again for every message,
/// one more SHA-256 block per packet.
pub const Verifier = struct {
    inner: Sha256,
    outer: Sha256,

    pub fn init(key: []const u8) Verifier {
        var k: [Sha256.block_length]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &k);
        if (key.len > k.len)
            Sha256.hash(key, k[0..Sha256.digest_length], .{})
        else
            @memcpy(k[0..key.len], key);

        var pad: [Sha256.block_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &pad);
        var v: Verifier = .{ .inner = .init(.{}), .outer = .init(.{}) };
        for (&pad, k) |*p, b| p.* = b ^ 0x36;
        v.inner.update(&pad);
        for (&pad, k) |*p, b| p.* = b ^ 0x5c;
        v.outer.update(&pad);
        return v;
    }

    /// ok reports in constant time whether pkt starts with the MAC of the
    /// rest of it. pkt must hold at least a header.
    pub fn ok(v: *const Verifier, pkt: []const u8) bool {
        var sum: [Sha256.digest_length]u8 = undefined;
        var h = v.inner;
        h.update(pkt[mac_len..]);
        h.final(&sum);
        h = v.outer;
        h.update(&sum);
        h.final(&sum);
        return std.crypto.timing_safe.eql(
            [mac_len]u8,
            sum[0..mac_len].*,
            pkt[0..mac_len].*,
        );
    }
};

pub const KeyError = error{ NoKey, NotHex, TooShort };

/// parseKey is key.Parse: hex as encoding/hex decodes it, at least
/// key_min_len bytes. The relays must agree, or a run looks like a relay
/// silently forwarding nothing.
pub fn parseKey(
    gpa: std.mem.Allocator,
    s: []const u8,
) (KeyError || std.mem.Allocator.Error)![]u8 {
    if (s.len == 0) return error.NoKey;
    const key = try gpa.alloc(u8, s.len / 2);
    errdefer gpa.free(key);
    _ = std.fmt.hexToBytes(key, s) catch return error.NotHex;
    if (key.len < key_min_len) return error.TooShort;
    return key;
}

const t = std.testing;

test check {
    var pkt: [max_packet + 1]u8 = @splat(0);
    pkt[off_version] = version;
    try t.expectEqual(.ok, check(pkt[0..header_len]));
    try t.expectEqual(.ok, check(pkt[0..max_packet]));
    try t.expectEqual(.malformed, check(pkt[0 .. header_len - 1]));
    try t.expectEqual(.oversize, check(&pkt));
    pkt[off_version] = version + 1;
    try t.expectEqual(.malformed, check(pkt[0..header_len]));
    // Too long is checked first, as in Go.
    try t.expectEqual(.oversize, check(&pkt));
    pkt[off_version] = version;
    pkt[off_reserved] = 1;
    try t.expectEqual(.malformed, check(pkt[0..header_len]));
}

// wire.NewSigner(key).Sign over a header for 10.0.2.2:40001 plus "hello",
// with the acceptance suite's key. wire_test.go and relay-c pin the same.
const signed = [_]u8{
    0x86, 0xb9, 0xa9, 0x7d, 0xb0, 0xbb, 0x6d, 0x21, 0xed, 0x75, 0x11, 0x0c,
    0x14, 0x8e, 0x87, 0x39, 0x0a, 0x00, 0x02, 0x02, 0x9c, 0x41, 0x01, 0x00,
    0x68, 0x65, 0x6c, 0x6c, 0x6f,
};
const test_key = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

test Verifier {
    const key = try parseKey(t.allocator, test_key);
    defer t.allocator.free(key);
    var v: Verifier = .init(key);
    try t.expect(v.ok(&signed));
    for (0..signed.len) |i| {
        var bad = signed;
        bad[i] ^= 1;
        try t.expect(!v.ok(&bad));
    }

    // A key longer than a block is hashed first. The tag is crypto/hmac's
    // for the same packet under a 100-byte key of 0xaa.
    v = .init(&(@as([100]u8, @splat(0xaa))));
    var long = signed;
    long[0..mac_len].* = .{
        0xee, 0x7d, 0xd0, 0x75, 0x61, 0x3d, 0x18, 0x56,
        0xd3, 0x3c, 0xf4, 0x81, 0xf8, 0xe3, 0x3f, 0x13,
    };
    try t.expect(v.ok(&long));
}

test parseKey {
    // internal/key's TestParse list.
    const reject = [_]struct { []const u8, KeyError }{
        .{ "", error.NoKey },
        .{ "zz", error.NotHex },
        .{ "abc", error.NotHex },
        .{ "0f1e2d3c", error.TooShort },
        .{ "+1223344556677889900aabbccddeeff", error.NotHex },
        .{ "-1223344556677889900aabbccddeeff", error.NotHex },
        .{ " 1223344556677889900aabbccddeeff", error.NotHex },
        .{ "00112233445566778899aabbccddeef ", error.NotHex },
        .{ "0x112233445566778899aabbccddeeff", error.NotHex },
        .{ "00112233445566778899aabbccdd\tff", error.NotHex },
        .{ "00112233445566778899aabbccddee", error.TooShort },
    };
    for (reject) |c| try t.expectError(c[1], parseKey(t.allocator, c[0]));

    for ([_][]const u8{
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "0F1E2D3C4B5A69788796A5B4C3D2E1F0",
    }) |s| {
        const key = try parseKey(t.allocator, s);
        defer t.allocator.free(key);
        try t.expectEqual(key_min_len, key.len);
        try t.expectEqual(0x0f, key[0]);
        try t.expectEqual(0xf0, key[15]);
    }
}
