package fastsigner

import (
	"fmt"
	"testing"

	"github.com/romshark/toy-relay-afxdp/wire"
)

// What this signer has to do as a signer is in wire's signers_test.go,
// which runs the same cases against every implementation. What is left here
// is what only this package has: the compression backends underneath it.

var testKey = []byte("0123456789abcdef0123456789abcdef")

func mkPacket(payloadLen int) []byte {
	b := make([]byte, wire.HeaderLen+payloadLen)
	wire.PutHeader(b, wire.Header{
		DstIP: [4]byte{10, 0, 2, 2}, DstPort: 40001, Version: wire.Version,
	})
	for i := range b[wire.HeaderLen:] {
		b[wire.HeaderLen+i] = byte(i)
	}
	return b
}

func mkSigned(payloadLen int) []byte {
	pkt := mkPacket(payloadLen)
	New(testKey).Sign(pkt)
	return pkt
}

// TestBlockGenericMatchesAssembly tests that the generic Go loop produces the
// same bytes as the assembly. It's what a CPU without the instructions gets,
// and what every architecture but amd64 gets, and the assembly it's compared
// against is itself checked against crypto/hmac by wire's signer cases.
func TestBlockGenericMatchesAssembly(t *testing.T) {
	for _, n := range []int{64, 128, 1472 &^ 63} {
		p := make([]byte, n)
		for i := range p {
			p[i] = byte(i*13 + n)
		}
		a, g := initState, initState
		block(&a, p)
		blockGeneric(&g, p)
		if a != g {
			t.Fatalf("%d bytes: %s gives %x, generic %x", n, Backend(), a.h, g.h)
		}
	}
}

// BenchmarkVerify is wire's BenchmarkVerifyReusedHMAC with the HMAC unwrapped:
// the same two compressions, none of the packaging.
func BenchmarkVerify(b *testing.B) {
	s := New(testKey)
	for _, n := range []int{0, 16, 1400} {
		pkt := mkSigned(n)
		b.Run(fmt.Sprintf("payload=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if !s.Verify(pkt) {
					b.Fatal("verify failed")
				}
			}
		})
	}
}
