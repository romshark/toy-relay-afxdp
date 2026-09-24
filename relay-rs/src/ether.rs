//! Ethernet, IPv4, and UDP framing equivalent to internal/ether.

use std::net::SocketAddrV4;

use crate::wire;

pub const ETH_LEN: usize = 14;
pub const IP_LEN: usize = 20;
pub const UDP_LEN: usize = 8;

/// Everything in front of the checked datagram.
pub const HEADER_LEN: usize = ETH_LEN + IP_LEN + UDP_LEN;

/// The largest frame a relay has to hold: a full packet plus the headers
/// around it.
pub const MAX_FRAME: usize = HEADER_LEN + wire::MAX_PACKET;

/// Checksum offload offsets, for handing the UDP checksum to the NIC through
/// `AF_XDP` TX metadata: where the NIC starts summing, from the start of the
/// frame, and where the result goes, from there.
pub const CSUM_START: u16 = (ETH_LEN + IP_LEN) as u16;
pub const CSUM_OFFSET: u16 = 6;

/// Where the UDP checksum sits in a frame.
const CSUM_FIELD: usize = ETH_LEN + IP_LEN + 6;

const ETHERTYPE_IPV4: u16 = 0x0800;
const PROTO_UDP: u8 = 17;

const fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn put16(b: &mut [u8], v: u16) {
    b[..2].copy_from_slice(&v.to_be_bytes());
}

/// Returns the checked datagram and its frame offset from an unfragmented
/// IPv4 UDP frame addressed to `ip:port`. Like `ether.Parse`, it verifies
/// neither the IP nor the UDP checksum; the Go doc comment says why and what
/// it means for the socket relays.
pub fn parse(frame: &[u8], ip: [u8; 4], port: u16) -> Option<(&[u8], usize)> {
    if frame.len() < HEADER_LEN {
        return None;
    }
    if be16(&frame[12..]) != ETHERTYPE_IPV4 {
        return None;
    }
    let hdr = &frame[ETH_LEN..];
    if hdr[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(hdr[0] & 0x0f) * 4;
    if ihl < IP_LEN || frame.len() < ETH_LEN + ihl + UDP_LEN {
        return None;
    }
    if hdr[9] != PROTO_UDP {
        return None;
    }
    // A fragment is dropped whether it is the first or a later one: forwarding
    // either is how a frame-level relay ends up disagreeing with a
    // socket-level one about what arrived.
    if be16(&hdr[6..]) & 0x3fff != 0 {
        return None;
    }
    if hdr[16..20] != ip {
        return None;
    }
    // The IP header's length over the frame's: a short frame is padded to the
    // 60-byte Ethernet minimum, and the padding is not payload.
    let total = usize::from(be16(&hdr[2..]));
    if total < ihl + UDP_LEN || ETH_LEN + total > frame.len() {
        return None;
    }
    let udp = &frame[ETH_LEN + ihl..ETH_LEN + total];
    if be16(&udp[2..]) != port {
        return None;
    }
    let ulen = usize::from(be16(&udp[4..]));
    if ulen < UDP_LEN || ulen > udp.len() {
        return None;
    }
    Some((&udp[UDP_LEN..ulen], ETH_LEN + ihl + UDP_LEN))
}

/// Writes egress frames from a template, like ether.Builder: everything that
/// does not change between packets is written once, here, so forwarding a
/// packet touches the addresses, the lengths and the two checksums.
pub struct Builder {
    template: [u8; HEADER_LEN],
    /// The template's IP header, summed once: every word the checksum covers
    /// that does not change per packet.
    ip_template_sum: u32,
    src_ip: [u8; 4],
    src_port: u16,
    csum: bool,
    id: u16,
}

/// Carries frame length and partial checksums from [`Builder::layout`] to a
/// finishing method without reading the new header back.
#[derive(Debug, Clone, Copy)]
pub struct Laid {
    pub len: usize,
    /// The UDP pseudo-header, summed.
    pseudo: u32,
    /// The UDP header's words, summed, with the checksum field zero.
    udp_header: u32,
}

impl Builder {
    pub fn new(src_mac: [u8; 6], dst_mac: [u8; 6], src: SocketAddrV4, ttl: u8, csum: bool) -> Self {
        let src_ip = src.ip().octets();
        let mut t = [0u8; HEADER_LEN];
        t[0..6].copy_from_slice(&dst_mac);
        t[6..12].copy_from_slice(&src_mac);
        put16(&mut t[12..], ETHERTYPE_IPV4);

        let ip = &mut t[ETH_LEN..ETH_LEN + IP_LEN];
        // IPv4, no options, and Don't Fragment.
        ip[0] = 0x45;
        put16(&mut ip[6..], 0x4000);
        ip[8] = ttl;
        ip[9] = PROTO_UDP;
        ip[12..16].copy_from_slice(&src_ip);

        put16(&mut t[ETH_LEN + IP_LEN..], src.port());
        Self {
            template: t,
            ip_template_sum: words(&t[ETH_LEN..ETH_LEN + IP_LEN]),
            src_ip,
            src_port: src.port(),
            csum,
            id: 0,
        }
    }

    /// Writes everything around a payload of `payload_len` bytes going to
    /// `dst_ip:dst_port` into `out`, and returns what was laid out and the
    /// region the payload goes in. The caller fills that region and then calls
    /// [`Builder::finish_sum`] or [`Builder::finish_offload`].
    pub fn layout<'a>(
        &mut self,
        out: &'a mut [u8],
        dst_ip: [u8; 4],
        dst_port: u16,
        payload_len: usize,
    ) -> (Laid, &'a mut [u8]) {
        let total = HEADER_LEN + payload_len;
        let udp_len = (UDP_LEN + payload_len) as u16;
        let ip_len = IP_LEN as u16 + udp_len;
        self.id = self.id.wrapping_add(1);

        // The IP checksum from the values, not the bytes: the template's
        // constant words were summed once, and these four change. See Laid.
        let ip_sum = self.ip_template_sum
            + u32::from(ip_len)
            + u32::from(self.id)
            + u32::from(be16(&dst_ip[0..]))
            + u32::from(be16(&dst_ip[2..]));

        let (head, body) = out[..total].split_at_mut(HEADER_LEN);
        head.copy_from_slice(&self.template);
        let (ip, udp) = head[ETH_LEN..].split_at_mut(IP_LEN);
        put16(&mut ip[2..], ip_len);
        put16(&mut ip[4..], self.id);
        put16(&mut ip[10..], !fold(ip_sum));
        ip[16..20].copy_from_slice(&dst_ip);
        put16(&mut udp[2..], dst_port);
        put16(&mut udp[4..], udp_len);

        let laid = Laid {
            len: total,
            pseudo: pseudo_header(self.src_ip, dst_ip, usize::from(udp_len)),
            udp_header: u32::from(self.src_port) + u32::from(dst_port) + u32::from(udp_len),
        };
        (laid, body)
    }

    /// Seeds the UDP checksum of a laid-out frame with the pseudo-header sum,
    /// for a NIC that will finish it: the same contract as the kernel's
    /// `CHECKSUM_PARTIAL`. The payload is never read. A frame finished this
    /// way is only correct once it is submitted with checksum offload.
    pub fn finish_offload(&self, frame: &mut [u8], laid: &Laid) {
        if !self.csum {
            return;
        }
        put16(&mut frame[CSUM_FIELD..], fold(laid.pseudo));
    }

    /// Completes the UDP checksum from the payload's folded ones-complement
    /// sum, as [`copy_checksum`] returns it, so the payload is never read again.
    pub fn finish_sum(&self, frame: &mut [u8], laid: &Laid, payload_sum: u32) {
        if !self.csum {
            return;
        }
        // A computed zero is sent as 0xffff, because zero means "no checksum".
        let c = !fold(laid.pseudo + laid.udp_header + payload_sum);
        put16(&mut frame[CSUM_FIELD..], if c == 0 { 0xffff } else { c });
    }

    /// Builder.Finish: the checksum over the whole datagram, the payload read
    /// back. The relay never does this; the tests check the one-walk paths
    /// against it.
    #[cfg(test)]
    pub fn finish(&self, frame: &mut [u8]) {
        if !self.csum {
            return;
        }
        let dst_ip: [u8; 4] = frame[ETH_LEN + 16..ETH_LEN + 20]
            .try_into()
            .expect("four bytes of address");
        let udp = &mut frame[ETH_LEN + IP_LEN..];
        let c = udp_checksum(self.src_ip, dst_ip, udp);
        put16(&mut udp[6..], c);
    }

    /// Builder.Build: layout, a copy, and finish.
    #[cfg(test)]
    pub fn build(
        &mut self,
        out: &mut [u8],
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> usize {
        let (laid, body) = self.layout(out, dst_ip, dst_port, payload.len());
        body.copy_from_slice(payload);
        self.finish(&mut out[..laid.len]);
        laid.len
    }
}

/// Copies `src` to `dst` and returns its folded ones-complement sum.
pub fn copy_checksum(dst: &mut [u8], src: &[u8]) -> u32 {
    let dst = &mut dst[..src.len()];
    let (words, tail) = src.as_chunks::<8>();
    let (dwords, dtail) = dst.as_chunks_mut::<8>();

    let mut sum: u64 = 0;
    let mut carries: u64 = 0;
    for (d, s) in dwords.iter_mut().zip(words) {
        *d = *s;
        let (next, carry) = sum.overflowing_add(u64::from_be_bytes(*s));
        sum = next;
        carries += u64::from(carry);
    }
    let (next, carry) = sum.overflowing_add(carries);
    sum = next;
    carries = u64::from(carry);

    // Fold to 16 bits, carries included, before the tail adds to it.
    sum = (sum >> 32) + (sum & 0xffff_ffff) + carries;
    sum = (sum >> 32) + (sum & 0xffff_ffff);
    sum = (sum >> 16) + (sum & 0xffff);
    sum = (sum >> 16) + (sum & 0xffff);
    // The four folds leave at most 17 bits, so the tail cannot overflow u32.
    let mut total = sum as u32;

    let (pairs, odd) = tail.as_chunks::<2>();
    let (dpairs, dodd) = dtail.as_chunks_mut::<2>();
    for (d, s) in dpairs.iter_mut().zip(pairs) {
        *d = *s;
        total += u32::from(u16::from_be_bytes(*s));
    }
    if let (Some(&b), Some(d)) = (odd.first(), dodd.first_mut()) {
        *d = b;
        total += u32::from(b) << 8;
    }
    u32::from(fold(total))
}

/// The part of the UDP checksum that is not in the datagram.
fn pseudo_header(src: [u8; 4], dst: [u8; 4], udp_len: usize) -> u32 {
    [src, dst]
        .iter()
        .map(|a| u32::from(be16(&a[0..])) + u32::from(be16(&a[2..])))
        .sum::<u32>()
        + u32::from(PROTO_UDP)
        + udp_len as u32
}

/// The folded ones-complement sum of `b`: what [`copy_checksum`] returns, for
/// a relay whose payload already sits where it has to be and so has nothing to
/// copy. [`Builder::finish_sum`] takes it the same way.
pub fn sum(b: &[u8]) -> u32 {
    u32::from(fold(words(b)))
}

/// The big-endian 16-bit words of `b`, summed; a trailing odd byte is the
/// high half of its word.
fn words(b: &[u8]) -> u32 {
    let (pairs, odd) = b.as_chunks::<2>();
    let sum = pairs
        .iter()
        .fold(0, |acc, p| acc + u32::from(u16::from_be_bytes(*p)));
    match odd.first() {
        Some(&b) => sum + (u32::from(b) << 8),
        None => sum,
    }
}

/// The internet checksum (RFC 1071) over `b`, seeded. The field it will land
/// in must be zero on entry. The relay computes its checksums from values (see
/// [`Laid`]); the tests use this to check them against the bytes.
#[cfg(test)]
fn checksum(b: &[u8], seed: u32) -> u16 {
    !fold(seed + words(b))
}

/// Folds a ones-complement sum into 16 bits, carries and all.
const fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The checksum over the pseudo-header and the datagram. A computed zero is
/// sent as 0xffff, because zero means "no checksum".
#[cfg(test)]
fn udp_checksum(src: [u8; 4], dst: [u8; 4], udp: &[u8]) -> u16 {
    match checksum(udp, pseudo_header(src, dst, udp.len())) {
        0 => 0xffff,
        c => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
    const DST_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 2];
    const DST_IP: [u8; 4] = [10, 0, 2, 2];
    const DST_PORT: u16 = 40001;

    fn src() -> SocketAddrV4 {
        "10.0.2.1:40000".parse().unwrap()
    }

    fn builder(csum: bool) -> Builder {
        Builder::new(SRC_MAC, DST_MAC, src(), 64, csum)
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| b'a' + (i % 26) as u8).collect()
    }

    fn noise(n: usize, seed: u64) -> Vec<u8> {
        // The LCG produces non-uniform bytes without another dependency.
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (x >> 33) as u8
            })
            .collect()
    }

    /// Build and parse are each other's inverse, which is the property that
    /// makes a relay below the socket API forward anything at all.
    #[test]
    fn build_parse_round_trip() {
        for n in [0, 1, 63, 64, 500, wire::MAX_PAYLOAD] {
            let payload = pattern(n);
            let mut out = [0u8; MAX_FRAME];
            let got = builder(true).build(&mut out, DST_IP, DST_PORT, &payload);
            assert_eq!(got, HEADER_LEN + n);
            let (back, off) =
                parse(&out[..got], DST_IP, DST_PORT).expect("parse rejected a frame build wrote");
            assert_eq!(off, HEADER_LEN, "payload offset");
            assert_eq!(
                back,
                &payload[..],
                "payload {n}: round trip changed the bytes"
            );
        }
    }

    /// The UDP checksum has to be right, or the sink's kernel discards the
    /// packet and the relay looks like it's dropping traffic it forwarded.
    #[test]
    fn udp_checksum_verifies() {
        let mut out = [0u8; MAX_FRAME];
        let n = builder(true).build(&mut out, DST_IP, DST_PORT, b"checksum me");
        let udp = &out[ETH_LEN + IP_LEN..n];
        assert_ne!(be16(&udp[6..]), 0, "no checksum was written");
        let got = udp_checksum(src().ip().octets(), DST_IP, udp);
        assert!(
            got == 0 || got == 0xffff,
            "checksum does not verify: {got:#06x}"
        );
        assert_eq!(
            checksum(&out[ETH_LEN..ETH_LEN + IP_LEN], 0),
            0,
            "IPv4 header checksum"
        );
    }

    #[test]
    fn parse_rejects() {
        let mut good = [0u8; MAX_FRAME];
        let n = builder(true).build(&mut good, DST_IP, DST_PORT, b"hello");
        let good = &good[..n];
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut c = good.to_vec();
            f(&mut c);
            c
        };
        // The same cases as relay-c/test.c's test_parse and
        // internal/ether's TestParseRejects.
        let cases: [(&str, Vec<u8>); 11] = [
            ("not IPv4", with(&|f| f[12] = 0x86)),
            ("an IP version that is not 4", with(&|f| f[ETH_LEN] = 0x65)),
            ("an IHL below the minimum", with(&|f| f[ETH_LEN] = 0x44)),
            ("not UDP", with(&|f| f[ETH_LEN + 9] = 6)),
            (
                "a first fragment",
                with(&|f| put16(&mut f[ETH_LEN + 6..], 0x2000)),
            ),
            ("a later fragment", with(&|f| f[ETH_LEN + 7] = 0x01)),
            ("someone else's address", with(&|f| f[ETH_LEN + 19] += 1)),
            (
                "someone else's port",
                with(&|f| put16(&mut f[HEADER_LEN - 6..], DST_PORT + 1)),
            ),
            (
                "IP length longer than the frame",
                with(&|f| put16(&mut f[ETH_LEN + 2..], 2000)),
            ),
            (
                "a UDP length below its own header",
                with(&|f| put16(&mut f[ETH_LEN + IP_LEN + 4..], 1)),
            ),
            (
                "a UDP length past the IP total length",
                with(&|f| put16(&mut f[ETH_LEN + IP_LEN + 4..], 0xff00)),
            ),
        ];
        for (name, frame) in &cases {
            assert!(
                parse(frame, DST_IP, DST_PORT).is_none(),
                "{name}: accepted, want rejected"
            );
        }
        for len in 0..HEADER_LEN {
            assert!(
                parse(&good[..len], DST_IP, DST_PORT).is_none(),
                "a {len}-byte frame was accepted"
            );
        }
        assert!(
            parse(good, DST_IP, DST_PORT).is_some(),
            "the unmodified frame was rejected"
        );
    }

    /// An IP header with one word of options moves the payload, and the
    /// offset the zero-copy rewrite starts from, 4 bytes on.
    #[test]
    fn parse_follows_ip_options() {
        let mut good = [0u8; MAX_FRAME];
        let n = builder(true).build(&mut good, DST_IP, DST_PORT, b"hello");
        let mut opt = Vec::with_capacity(n + 4);
        opt.extend_from_slice(&good[..ETH_LEN + IP_LEN]);
        opt.extend_from_slice(&[0; 4]);
        opt.extend_from_slice(&good[ETH_LEN + IP_LEN..n]);
        opt[ETH_LEN] = 0x46;
        let total = be16(&opt[ETH_LEN + 2..]) + 4;
        put16(&mut opt[ETH_LEN + 2..], total);
        let (payload, off) = parse(&opt, DST_IP, DST_PORT).expect("an IHL of 6 was rejected");
        assert_eq!(payload, b"hello");
        assert_eq!(off, HEADER_LEN + 4);
    }

    /// A short frame padded to the 60-byte Ethernet minimum must not have its
    /// padding handed on as payload.
    #[test]
    fn parse_ignores_ethernet_padding() {
        let mut out = [0u8; MAX_FRAME];
        let n = builder(true).build(&mut out, DST_IP, DST_PORT, &[]);
        let padded = &out[..n.max(60)];
        let (got, _) = parse(padded, DST_IP, DST_PORT).expect("padded frame rejected");
        assert!(
            got.is_empty(),
            "{} bytes of padding returned as payload",
            got.len()
        );
    }

    /// The fused path has to produce byte-identical frames to the plain one,
    /// at every length up to the MTU: the word loop, its tail and the odd
    /// trailing byte are three separate opportunities to be wrong.
    #[test]
    fn fused_matches_build() {
        let mut plain = builder(true);
        let mut fused = builder(true);
        let mut want = [0u8; MAX_FRAME];
        let mut got = [0u8; MAX_FRAME];
        for n in 0..=wire::MAX_PAYLOAD {
            let payload = noise(n, n as u64 + 1);
            // Both builders number their IP IDs, so they only agree while they
            // are asked for the same packet the same number of times.
            let wn = plain.build(&mut want, DST_IP, DST_PORT, &payload);
            let (laid, body) = fused.layout(&mut got, DST_IP, DST_PORT, n);
            let sum = copy_checksum(body, &payload);
            fused.finish_sum(&mut got, &laid, sum);
            let gn = laid.len;
            assert_eq!(gn, wn);
            if got[..gn] != want[..wn] {
                let i = (0..wn).find(|&i| got[i] != want[i]).unwrap();
                panic!(
                    "payload {n}: frames differ at byte {i}: fused {:#x}, plain {:#x}",
                    got[i], want[i]
                );
            }
        }
    }

    /// The offload path seeds the field with the folded pseudo-header sum and
    /// nothing else; the NIC adds the datagram. Finishing the sum by hand from
    /// that seed has to land on the plain checksum.
    #[test]
    fn offload_seed_completes_to_the_plain_checksum() {
        let mut plain = builder(true);
        let mut seeded = builder(true);
        let mut want = [0u8; MAX_FRAME];
        let mut got = [0u8; MAX_FRAME];
        for n in [0, 1, 7, 8, 9, 100, wire::MAX_PAYLOAD] {
            let payload = noise(n, 99);
            let wn = plain.build(&mut want, DST_IP, DST_PORT, &payload);
            let (laid, body) = seeded.layout(&mut got, DST_IP, DST_PORT, n);
            body.copy_from_slice(&payload);
            seeded.finish_offload(&mut got, &laid);
            let gn = laid.len;
            let udp = &mut got[ETH_LEN + IP_LEN..gn];
            let seed = u32::from(be16(&udp[6..]));
            udp[6] = 0;
            udp[7] = 0;
            let finished = match checksum(udp, seed) {
                0 => 0xffff,
                c => c,
            };
            assert_eq!(finished, be16(&want[ETH_LEN + IP_LEN + 6..]), "payload {n}");
            assert_eq!(gn, wn);
        }
    }

    /// A builder with checksums off must leave the field alone on every path.
    #[test]
    fn no_checksum_leaves_the_field_zero() {
        let payload = noise(1448, 5);
        let mut out = [0u8; MAX_FRAME];
        for finish in [0, 1, 2] {
            let mut b = builder(false);
            let (laid, body) = b.layout(&mut out, DST_IP, DST_PORT, payload.len());
            let sum = copy_checksum(body, &payload);
            match finish {
                0 => b.finish_sum(&mut out, &laid, sum),
                1 => b.finish_offload(&mut out, &laid),
                _ => b.finish(&mut out[..laid.len]),
            }
            assert_eq!(be16(&out[CSUM_FIELD..]), 0);
        }
    }

    /// `copy_checksum` must move the bytes as well as sum them.
    #[test]
    fn copy_checksum_copies_and_sums() {
        for n in [0, 1, 2, 7, 8, 9, 15, 16, 17, 1447, 1448] {
            let src = noise(n, 7);
            let mut dst = vec![0u8; n];
            let sum = copy_checksum(&mut dst, &src);
            assert_eq!(dst, src, "length {n}: the bytes were not copied");
            assert_eq!(!(sum as u16), checksum(&src, 0), "length {n}: sums differ");
        }
    }
}
