package wire

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func mkPacket(payloadLen int) []byte {
	b := make([]byte, HeaderLen+payloadLen)
	PutHeader(b, Header{DstIP: [4]byte{10, 0, 2, 2}, DstPort: 40001, Version: Version})
	for i := range b[HeaderLen:] {
		b[HeaderLen+i] = byte(i)
	}
	NewSigner(testKey).Sign(b)
	return b
}

// referenceMAC computes the canonical MAC with a fresh standard-library state.
func referenceMAC(key, pkt []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(pkt[MACLen:])
	return m.Sum(nil)[:MACLen]
}

func TestRoundTrip(t *testing.T) {
	s := NewSigner(testKey)
	for _, n := range []int{0, 1, 16, 64, 1400, MaxPayload} {
		b := mkPacket(n)
		if !s.Verify(b) {
			t.Fatalf("payload %d: Verify rejected a packet it signed", n)
		}
		h, err := ParseHeader(b)
		if err != nil {
			t.Fatalf("payload %d: Parse: %v", n, err)
		}
		if h.DstIP != [4]byte{10, 0, 2, 2} || h.DstPort != 40001 {
			t.Fatalf("payload %d: bad header %+v", n, h)
		}
		if len(Payload(b)) != n {
			t.Fatalf("payload %d: got %d", n, len(Payload(b)))
		}
	}
}

// TestParseRejectsOverLength tests the format's maximum packet size.
func TestParseRejectsOverLength(t *testing.T) {
	if _, err := ParseHeader(mkPacket(MaxPayload)); err != nil {
		t.Errorf("a packet of exactly MaxPacket was rejected: %v", err)
	}
	for _, extra := range []int{1, 28, 2000} {
		b := mkPacket(MaxPayload + extra)
		if _, err := ParseHeader(b); !errors.Is(err, ErrTooLong) {
			t.Errorf("%d-byte packet: got %v, want %v", len(b), err, ErrTooLong)
		}
	}
}

// TestParseErrors tests each header rule and, for a packet that breaks two,
// which error comes first: the order relay-c's wire_check and relay-rs's
// parse_header follow, so the three count the packet in the same bucket.
func TestParseErrors(t *testing.T) {
	if _, err := ParseHeader(make([]byte, HeaderLen-1)); !errors.Is(err, ErrShort) {
		t.Errorf("short: got %v, want %v", err, ErrShort)
	}
	b := mkPacket(0)
	b[offsetVersion] = Version + 1
	if _, err := ParseHeader(b); !errors.Is(err, ErrVersion) {
		t.Errorf("version: got %v, want %v", err, ErrVersion)
	}
	b = mkPacket(0)
	b[offsetReserved] = 1
	if _, err := ParseHeader(b); !errors.Is(err, ErrReserved) {
		t.Errorf("reserved: got %v, want %v", err, ErrReserved)
	}
	b = mkPacket(MaxPayload + 1)
	b[offsetVersion] = Version + 1
	if _, err := ParseHeader(b); !errors.Is(err, ErrTooLong) {
		t.Errorf("too long with a bad version: got %v, want %v", err, ErrTooLong)
	}
}

// TestSignerMatchesPinnedPacket tests the signer against the packet relay-c
// and relay-rs pin in their tests: the 24-byte header for 10.0.2.2:40001 plus
// "hello", under the acceptance suite's key. A change to how the key or the
// message is fed to HMAC fails here and in both of theirs.
func TestSignerMatchesPinnedPacket(t *testing.T) {
	key := []byte{
		0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
		0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
	}
	want := []byte{
		0x86, 0xb9, 0xa9, 0x7d, 0xb0, 0xbb, 0x6d, 0x21, 0xed, 0x75, 0x11, 0x0c,
		0x14, 0x8e, 0x87, 0x39, 0x0a, 0x00, 0x02, 0x02, 0x9c, 0x41, 0x01, 0x00,
		0x68, 0x65, 0x6c, 0x6c, 0x6f,
	}
	b := make([]byte, HeaderLen+len("hello"))
	PutHeader(b, Header{DstIP: [4]byte{10, 0, 2, 2}, DstPort: 40001, Version: Version})
	copy(b[HeaderLen:], "hello")
	NewSigner(key).Sign(b)
	if string(b) != string(want) {
		t.Errorf("signed packet\n %x\nwant\n %x", b, want)
	}
}

// BenchmarkVerifyFreshHMAC measures a fresh HMAC state
// per packet as the baseline for the reusable signer.
func BenchmarkVerifyFreshHMAC(b *testing.B) {
	for _, n := range []int{16, 1400} {
		p := mkPacket(n)
		b.Run(fmt.Sprintf("payload=%d", n), func(b *testing.B) {
			b.SetBytes(int64(len(p)))
			for b.Loop() {
				if !hmac.Equal(referenceMAC(testKey, p), p[:MACLen]) {
					b.Fatal("verify failed")
				}
			}
		})
	}
}

// BenchmarkVerifyReusedHMAC measures Signer,
// which is what every implementation uses.
func BenchmarkVerifyReusedHMAC(b *testing.B) {
	for _, n := range []int{16, 1400} {
		p := mkPacket(n)
		s := NewSigner(testKey)
		b.Run(fmt.Sprintf("payload=%d", n), func(b *testing.B) {
			b.SetBytes(int64(len(p)))
			for b.Loop() {
				if !s.Verify(p) {
					b.Fatal("verify failed")
				}
			}
		})
	}
}
