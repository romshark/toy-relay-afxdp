package ether

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/romshark/toy-relay-afxdp/wire"
)

// These benchmarks measure the AF_XDP payload passes over a 16 MiB UMEM.
// The relay writes the new headers into the received frame. The benchmarks write
// them to a second arena, which keeps the input valid for the next cycle.
// Cycling all frames avoids an L1-resident result that does not model NIC DMA.
const (
	benchFrames    = 8192
	benchFrameSize = 2048
)

// arena is a UMEM-shaped block of frames.
type arena struct {
	mem []byte
}

func newArena() *arena {
	return &arena{mem: make([]byte, benchFrames*benchFrameSize)}
}

func (a *arena) frame(i int) []byte {
	off := (i % benchFrames) * benchFrameSize
	return a.mem[off : off+benchFrameSize]
}

// fill writes a valid signed packet of payloadLen bytes into every frame,
// the way the generator would have sent it and the XDP program delivered it.
func (a *arena) fill(tb testing.TB, signer *wire.Signer, payloadLen int) {
	tb.Helper()
	b := NewBuilder(srcMAC, dstMAC, src, 64, true)
	pkt := make([]byte, wire.HeaderLen+payloadLen)
	for i := range pkt[wire.HeaderLen:] {
		pkt[wire.HeaderLen+i] = byte(i)
	}
	wire.PutHeader(pkt, wire.Header{
		DstIP:   dst.Addr().As4(),
		DstPort: dst.Port(),
		Version: wire.Version,
	})
	signer.Sign(pkt)
	for i := range benchFrames {
		b.Build(a.frame(i), dst, pkt)
	}
}

// benchPayloads are the two ends of the profile range: a small frame, where a
// relay is bound by per-packet work, and the MTU, where it is bound by bytes.
var benchPayloads = []int{86, 1448}

// BenchmarkRelayAfxdpSoftware measures a MAC pass plus a checksum pass.
func BenchmarkRelayAfxdpSoftware(b *testing.B) {
	forEachPayload(b, func(
		b *testing.B, rx, tx *arena, signer *wire.Signer, build *Builder,
	) {
		for i := 0; b.Loop(); i++ {
			pkt, ok := Parse(rx.frame(i), dst.Addr().As4(), dst.Port())
			if !ok {
				b.Fatal("Parse rejected a frame the builder wrote")
			}
			if !signer.Verify(pkt) {
				b.Fatal("MAC did not verify")
			}
			payload := wire.Payload(pkt)
			out := tx.frame(i)
			l, _ := build.Layout(out, dst.Addr().As4(), dst.Port(), len(payload))
			build.FinishSum(out[:l.Len], l, Sum(payload))
		}
	})
}

// BenchmarkRelayAfxdpOffload measures a MAC pass with the checksum on the NIC.
func BenchmarkRelayAfxdpOffload(b *testing.B) {
	forEachPayload(b, func(
		b *testing.B, rx, tx *arena, signer *wire.Signer, build *Builder,
	) {
		for i := 0; b.Loop(); i++ {
			pkt, ok := Parse(rx.frame(i), dst.Addr().As4(), dst.Port())
			if !ok {
				b.Fatal("Parse rejected a frame the builder wrote")
			}
			if !signer.Verify(pkt) {
				b.Fatal("MAC did not verify")
			}
			payload := wire.Payload(pkt)
			out := tx.frame(i)
			l, _ := build.Layout(out, dst.Addr().As4(), dst.Port(), len(payload))
			build.FinishOffload(out[:l.Len], l)
		}
	})
}

func forEachPayload(
	b *testing.B, run func(*testing.B, *arena, *arena, *wire.Signer, *Builder),
) {
	key := make([]byte, 32)
	for _, n := range benchPayloads {
		b.Run(fmt.Sprintf("payload=%d", n), func(b *testing.B) {
			signer := wire.NewSigner(key)
			rx, tx := newArena(), newArena()
			rx.fill(b, signer, n)
			build := NewBuilder(
				srcMAC, dstMAC, netip.AddrPortFrom(src.Addr(), src.Port()), 64, true,
			)
			b.SetBytes(int64(HeaderLen + n))
			b.ReportAllocs()
			b.ResetTimer()
			run(b, rx, tx, signer, build)
		})
	}
}
