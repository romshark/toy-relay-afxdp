//! The checked-datagram format of wire/wire.go, and its MAC.
//!
//! A packet is a 16-byte truncated HMAC-SHA256 over everything after it, a
//! 4-byte destination address, a 2-byte port, a version byte, a reserved byte
//! that must be zero, and the payload.

use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const MAC_LEN: usize = 16;
pub const HEADER_LEN: usize = 24;
pub const VERSION: u8 = 1;

/// The largest packet the format allows: one unfragmented IPv4 UDP datagram
/// at a 1500-byte MTU, 1500 - 20 - 8. A relay drops anything longer.
pub const MAX_PACKET: usize = 1472;
/// The largest payload a packet can carry.
#[cfg(test)]
pub const MAX_PAYLOAD: usize = MAX_PACKET - HEADER_LEN;

const OFF_DST_IP: usize = 16;
const OFF_DST_PORT: usize = 20;
const OFF_VERSION: usize = 22;
const OFF_RESERVED: usize = 23;

/// The environment variable the key arrives in, as internal/key names it.
pub const KEY_ENV: &str = "WIRE_KEY";
const KEY_MIN_LEN: usize = 16;

/// The decoded fixed part of a packet: where it asks to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub dst_ip: [u8; 4],
    pub dst_port: u16,
}

/// Why a header was rejected. [`HeaderError::TooLong`] is counted apart from
/// the rest by the relay, because over-length means fragments were
/// reassembled somewhere, which is worth telling apart from garbage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    Short,
    TooLong,
    Version,
    Reserved,
}

/// Decodes and validates the fixed header, wire.ParseHeader to the letter. It
/// does not check the MAC.
pub fn parse_header(pkt: &[u8]) -> Result<Header, HeaderError> {
    if pkt.len() < HEADER_LEN {
        return Err(HeaderError::Short);
    }
    if pkt.len() > MAX_PACKET {
        return Err(HeaderError::TooLong);
    }
    if pkt[OFF_VERSION] != VERSION {
        return Err(HeaderError::Version);
    }
    if pkt[OFF_RESERVED] != 0 {
        return Err(HeaderError::Reserved);
    }
    Ok(Header {
        dst_ip: pkt[OFF_DST_IP..OFF_DST_IP + 4]
            .try_into()
            .expect("four bytes of address"),
        dst_port: u16::from_be_bytes([pkt[OFF_DST_PORT], pkt[OFF_DST_PORT + 1]]),
    })
}

/// The payload of a packet whose header has been parsed,
/// so that it is at least [`HEADER_LEN`] long.
pub fn payload(pkt: &[u8]) -> &[u8] {
    &pkt[HEADER_LEN..]
}

/// HMAC-SHA256 with the key absorbed once: the inner and outer states are
/// computed here, and a packet costs two state copies and one pass over its bytes.
/// It's what Go's `hmac.New` plus `Reset` amounts to and what the C
/// relay's two `SHA256_CTX`s are; `hmac::Hmac` keeps exactly those two states,
/// so a clone of it is the same two copies.
#[derive(Clone)]
pub struct Verifier {
    mac: Hmac<Sha256>,
}

impl Verifier {
    pub fn new(key: &[u8]) -> Self {
        Self {
            mac: Hmac::new_from_slice(key).expect("HMAC accepts a key of any length"),
        }
    }

    /// Reports whether the first [`MAC_LEN`] bytes of `pkt` are the MAC of the
    /// rest. The comparison is constant time.
    pub fn verify(&self, pkt: &[u8]) -> bool {
        if pkt.len() < HEADER_LEN {
            return false;
        }
        let (tag, msg) = pkt.split_at(MAC_LEN);
        let sum = self.mac.clone().chain_update(msg).finalize().into_bytes();
        tags_equal(
            sum[..MAC_LEN]
                .try_into()
                .expect("a SHA-256 sum is longer than a tag"),
            tag,
        )
    }

    /// Writes the MAC of everything after the first [`MAC_LEN`] bytes into them.
    #[cfg(test)]
    pub fn sign(&self, pkt: &mut [u8]) {
        let tag = self.mac.clone().chain_update(&pkt[MAC_LEN..]).finalize();
        pkt[..MAC_LEN].copy_from_slice(&tag.into_bytes()[..MAC_LEN]);
    }
}

/// Compares a computed tag with the one on the wire in constant time: no
/// branch depends on the bytes, so the time does not either. It's what Go's
/// `hmac.Equal` and OpenSSL's `CRYPTO_memcmp` do, folded into two words
/// instead of sixteen bytes. `hmac`'s own `verify_truncated_left` does the
/// same through `subtle`, one non-inlined call per byte, which is a tenth of
/// the per-packet budget at 66-byte frames, measured.
fn tags_equal(want: &[u8; MAC_LEN], got: &[u8]) -> bool {
    let Ok(got) = <&[u8; MAC_LEN]>::try_from(got) else {
        return false;
    };
    let (w0, w1) = want.split_at(8);
    let (g0, g1) = got.split_at(8);
    let diff = (u64::from_ne_bytes(w0.try_into().expect("8 bytes"))
        ^ u64::from_ne_bytes(g0.try_into().expect("8 bytes")))
        | (u64::from_ne_bytes(w1.try_into().expect("8 bytes"))
            ^ u64::from_ne_bytes(g1.try_into().expect("8 bytes")));
    diff == 0
}

/// The MAC key, from the environment, which is the only way it reaches a
/// relay.
pub fn key_from_env() -> Result<Vec<u8>> {
    parse_key(&std::env::var(KEY_ENV).unwrap_or_default())
}

/// Decodes and checks a hex-encoded key, with key.Parse's messages.
pub fn parse_key(hex: &str) -> Result<Vec<u8>> {
    if hex.is_empty() {
        bail!("no MAC key: set {KEY_ENV}");
    }
    let key = decode_hex(hex).context("MAC key is not hex")?;
    if key.len() < KEY_MIN_LEN {
        bail!(
            "MAC key is {} bytes, want at least {KEY_MIN_LEN}",
            key.len()
        );
    }
    Ok(key)
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("odd number of hex digits");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            let pair = s.get(i..i + 2).context("not ASCII")?;
            // from_str_radix accepts a leading sign, so "+1" would parse as 1
            // here and be rejected by key.Parse on the Go side. The three
            // relays have to agree on the key.
            if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("{pair:?} is not hex");
            }
            u8::from_str_radix(pair, 16).with_context(|| format!("{pair:?} is not hex"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC-free but well known: HMAC-SHA256("key", "The quick brown fox jumps
    // over the lazy dog") is f7bc83f4...2d1a3cd8.
    const MSG: &[u8] = b"The quick brown fox jumps over the lazy dog";
    const TAG: [u8; MAC_LEN] = [
        0xf7, 0xbc, 0x83, 0xf4, 0x30, 0x53, 0x84, 0x24, 0xb1, 0x32, 0x98, 0xe6, 0xaa, 0x6f, 0xb1,
        0x43,
    ];

    fn packet() -> Vec<u8> {
        let mut pkt = TAG.to_vec();
        pkt.extend_from_slice(MSG);
        pkt
    }

    #[test]
    fn verifier_is_truncated_hmac_sha256() {
        let v = Verifier::new(b"key");
        assert!(v.verify(&packet()));

        let mut signed = vec![0u8; MAC_LEN + MSG.len()];
        signed[MAC_LEN..].copy_from_slice(MSG);
        v.sign(&mut signed);
        assert_eq!(signed, packet());
    }

    #[test]
    fn verifier_rejects_tampering_and_short_packets() {
        let v = Verifier::new(b"key");
        for off in [0, MAC_LEN - 1, MAC_LEN, MAC_LEN + 5] {
            let mut pkt = packet();
            pkt[off] ^= 1;
            assert!(!v.verify(&pkt), "byte {off} flipped and still accepted");
        }
        assert!(!v.verify(&packet()[..HEADER_LEN - 1]));
        assert!(!Verifier::new(b"other key").verify(&packet()));
    }

    /// The packet relay-c/test.c pins: wire.NewSigner over the 24-byte
    /// header plus "hello", with the acceptance suite's key.
    #[test]
    fn verifier_accepts_what_go_signed() {
        let key =
            parse_key("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90").unwrap();
        let pkt: [u8; 29] = [
            0x86, 0xb9, 0xa9, 0x7d, 0xb0, 0xbb, 0x6d, 0x21, 0xed, 0x75, 0x11, 0x0c, 0x14, 0x8e,
            0x87, 0x39, 0x0a, 0x00, 0x02, 0x02, 0x9c, 0x41, 0x01, 0x00, 0x68, 0x65, 0x6c, 0x6c,
            0x6f,
        ];
        let v = Verifier::new(&key);
        assert!(v.verify(&pkt), "a packet Go signed did not verify");
        for i in 0..pkt.len() {
            let mut bad = pkt;
            bad[i] ^= 1;
            assert!(!v.verify(&bad), "byte {i} flipped and still accepted");
        }
    }

    #[test]
    fn verifier_is_reusable() {
        let v = Verifier::new(b"key");
        for _ in 0..3 {
            assert!(v.verify(&packet()));
        }
    }

    #[test]
    fn header_parsing() {
        let mut pkt = vec![0u8; HEADER_LEN + 3];
        pkt[OFF_DST_IP..OFF_DST_IP + 4].copy_from_slice(&[10, 0, 2, 2]);
        pkt[OFF_DST_PORT..OFF_DST_PORT + 2].copy_from_slice(&40001u16.to_be_bytes());
        pkt[OFF_VERSION] = VERSION;
        let h = parse_header(&pkt).unwrap();
        assert_eq!(h.dst_ip, [10, 0, 2, 2]);
        assert_eq!(h.dst_port, 40001);
        assert_eq!(payload(&pkt).len(), 3);

        assert_eq!(
            parse_header(&pkt[..HEADER_LEN - 1]),
            Err(HeaderError::Short)
        );
        let mut long = pkt.clone();
        long.resize(MAX_PACKET + 1, 0);
        assert_eq!(parse_header(&long), Err(HeaderError::TooLong));
        long.truncate(MAX_PACKET);
        assert!(parse_header(&long).is_ok());
        let mut bad = pkt.clone();
        bad[OFF_VERSION] = VERSION + 1;
        assert_eq!(parse_header(&bad), Err(HeaderError::Version));
        let mut bad = pkt;
        bad[OFF_RESERVED] = 1;
        assert_eq!(parse_header(&bad), Err(HeaderError::Reserved));
    }

    #[test]
    fn key_parsing() {
        let key =
            parse_key("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90").unwrap();
        assert_eq!(key.len(), 32);
        assert_eq!(key[0], 0xa1);
        assert_eq!(key[31], 0x90);
        assert!(parse_key("").unwrap_err().to_string().contains(KEY_ENV));
        assert!(parse_key("zz").is_err());
        assert!(parse_key("abc").is_err());
        assert!(
            parse_key("+1223344556677889900aabbccddeeff").is_err(),
            "leading +"
        );
        assert!(
            parse_key("-1223344556677889900aabbccddeeff").is_err(),
            "leading -"
        );
        assert!(
            parse_key(" 1223344556677889900aabbccddeeff").is_err(),
            "leading space"
        );
        // The rest of relay-c/test.c's test_hex_decode list.
        for bad in [
            "00112233445566778899aabbccddeef ",
            "0x112233445566778899aabbccddeeff",
            "00112233445566778899aabbccdd\tff",
        ] {
            assert!(parse_key(bad).is_err(), "{bad:?} accepted");
        }
        assert!(
            parse_key("00112233445566778899AABBCCDDEEFF").is_ok(),
            "upper case"
        );
        assert!(
            parse_key("00112233445566778899aabbccddee").is_err(),
            "15 bytes"
        );
        assert!(
            parse_key("00112233445566778899aabbccddeeff").is_ok(),
            "16 bytes"
        );
    }
}
