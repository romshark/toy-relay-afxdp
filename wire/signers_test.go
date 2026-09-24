package wire_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/romshark/toy-relay-afxdp/wire"
	"github.com/romshark/toy-relay-afxdp/wire/fastsigner"
)

// signer is the MAC engine both implementations provide.
//
// It exists for these tests and nowhere else: a relay calls a concrete type,
// because an interface on the per-packet path is a dispatch the measurement
// would charge to the wrong thing.
type signer interface {
	Sign(b []byte)
	Verify(b []byte) bool
}

// signers is every implementation of the packet MAC in this repository,
// each bound to key.
//
// What a signer has to do is said once here and run against all of them,
// rather than in each package, where a case added to one would never reach the other.
// They have to agree in deployment and not only in principle:
// [loadgen] signs with [wire.Signer] and cmd/go_afxdp_o verifies with
// [fastsigner.Signer], so a disagreement is a relay that forwards nothing.
//
// Each package keeps the tests that are its own: wire the header and the size rule,
// fastsigner the compression backends and the generic fallback.
func signers(key []byte) map[string]signer {
	return map[string]signer{
		"wire.Signer":       wire.NewSigner(key),
		"fastsigner.Signer": fastsigner.New(key),
	}
}

var testKey = []byte("0123456789abcdef0123456789abcdef")

// keys covers the lengths that take different paths through an HMAC:
// under a block, exactly a block, and over one, which FIPS 198-1 hashes first.
var keys = [][]byte{
	bytes.Repeat([]byte{0x07}, 16),
	testKey,
	bytes.Repeat([]byte{0xa5}, 64),
	bytes.Repeat([]byte{0x01, 0x02, 0x03}, 30),
}

// packet returns an unsigned packet carrying n payload bytes.
// Each implementation under test signs it itself.
func packet(n int) []byte {
	b := make([]byte, wire.HeaderLen+n)
	wire.PutHeader(b, wire.Header{
		DstIP: [4]byte{10, 0, 2, 2}, DstPort: 40001, Version: wire.Version,
	})
	for i := range b[wire.HeaderLen:] {
		b[wire.HeaderLen+i] = byte(i)
	}
	return b
}

// referenceMAC computes the MAC with a fresh standard-library state,
// which is what every implementation has to match.
func referenceMAC(key, pkt []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(pkt[wire.MACLen:])
	return m.Sum(nil)[:wire.MACLen]
}

// TestSignerIsCanonicalHMAC tests that every implementation writes the bytes
// crypto/hmac writes, at every length the format allows and every key length
// that takes a different path. It walks all 1,449 lengths rather than sampling
// because the padding and the block boundaries are where a hand-written MAC goes wrong.
func TestSignerIsCanonicalHMAC(t *testing.T) {
	for _, key := range keys {
		for name, s := range signers(key) {
			t.Run(fmt.Sprintf("%s/key=%dB", name, len(key)), func(t *testing.T) {
				for n := 0; n <= wire.MaxPayload; n++ {
					pkt := packet(n)
					s.Sign(pkt)
					if want := referenceMAC(key, pkt); !bytes.Equal(pkt[:wire.MACLen], want) {
						t.Fatalf("payload %d: wrote %x, crypto/hmac says %x",
							n, pkt[:wire.MACLen], want)
					}
					if !s.Verify(pkt) {
						t.Fatalf("payload %d: rejected the packet it had just signed", n)
					}
				}
			})
		}
	}
}

// TestSignersAgreeWithEachOther tests that what one implementation signs every
// other accepts, at every length. This is the one the deployment rests on:
// the generator signs with one engine and go_afxdp_o verifies with another.
func TestSignersAgreeWithEachOther(t *testing.T) {
	for signerName, s := range signers(testKey) {
		for verifierName, v := range signers(testKey) {
			t.Run(signerName+"/"+verifierName, func(t *testing.T) {
				for n := 0; n <= wire.MaxPayload; n++ {
					pkt := packet(n)
					s.Sign(pkt)
					if !v.Verify(pkt) {
						t.Fatalf("payload %d: %s rejected what %s signed",
							n, verifierName, signerName)
					}
				}
			})
		}
	}
}

// TestSignerRejectsTampering tests that a flipped bit anywhere in a packet is
// caught: in the tag, in the destination the MAC covers, in the version and
// reserved bytes, and in the payload.
func TestSignerRejectsTampering(t *testing.T) {
	for name, s := range signers(testKey) {
		t.Run(name, func(t *testing.T) {
			for _, n := range []int{0, 1, 31, 32, 33, 55, 56, 63, 64, 100, wire.MaxPayload} {
				pkt := packet(n)
				s.Sign(pkt)
				for _, off := range []int{
					0, wire.MACLen - 1, wire.MACLen, wire.MACLen + 5,
					wire.HeaderLen - 2, wire.HeaderLen - 1, len(pkt) - 1,
				} {
					bad := bytes.Clone(pkt)
					bad[off] ^= 0x80
					if s.Verify(bad) {
						t.Errorf("payload %d: byte %d flipped and still accepted", n, off)
					}
				}
			}
		})
	}
}

// TestSignerRejectsAnotherKey tests that a correctly formed packet signed by
// someone else is refused. Every other negative here is a damaged packet;
// this one's well formed, which is what an attacker sends.
func TestSignerRejectsAnotherKey(t *testing.T) {
	other := bytes.Clone(testKey)
	other[0] ^= 0xff
	wrong := signers(other)
	for name, s := range signers(testKey) {
		t.Run(name, func(t *testing.T) {
			pkt := packet(64)
			s.Sign(pkt)
			for wrongName, w := range wrong {
				if w.Verify(pkt) {
					t.Errorf("%s accepted a MAC made under another key", wrongName)
				}
			}
		})
	}
}

// TestSignerRejectsShortPacket tests that anything too short to hold a header
// is refused rather than read past its end. A relay is handed runts by
// whoever is on the wire.
func TestSignerRejectsShortPacket(t *testing.T) {
	for name, s := range signers(testKey) {
		t.Run(name, func(t *testing.T) {
			for n := range wire.HeaderLen {
				if s.Verify(make([]byte, n)) {
					t.Errorf("accepted a %d-byte packet", n)
				}
			}
		})
	}
}

// TestSignerIsReusable tests that one engine carries no state between packets.
// A relay gives each worker one engine for its whole life, so an engine that
// leaked would verify the first packet and reject the rest.
func TestSignerIsReusable(t *testing.T) {
	for name, s := range signers(testKey) {
		t.Run(name, func(t *testing.T) {
			packets := make([][]byte, 0, 8)
			for n := range 8 {
				p := packet(n * 200)
				s.Sign(p)
				packets = append(packets, p)
			}
			for round := range 3 {
				for i, p := range packets {
					if !s.Verify(p) {
						t.Fatalf("round %d, packet %d: rejected", round, i)
					}
				}
			}
		})
	}
}

// TestSignerVerifyAllocFree tests that Verify allocates nothing per call,
// which is what lets an engine sit in a per-core dataplane loop.
func TestSignerVerifyAllocFree(t *testing.T) {
	for name, s := range signers(testKey) {
		t.Run(name, func(t *testing.T) {
			pkt := packet(100)
			s.Sign(pkt)
			if n := testing.AllocsPerRun(1000, func() {
				if !s.Verify(pkt) {
					t.Fatal("verify failed")
				}
			}); n != 0 {
				t.Errorf("Verify allocates %v times per call", n)
			}
		})
	}
}
