package ether

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"

	"github.com/romshark/toy-relay-afxdp/wire"
)

// TestFusedMatchesBuild tests every supported payload length against Builder.Build.
func TestFusedMatchesBuild(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	plain := NewBuilder(srcMAC, dstMAC, src, 64, true)
	fused := NewBuilder(srcMAC, dstMAC, src, 64, true)
	want := make([]byte, MaxFrame)
	got := make([]byte, MaxFrame)

	for n := range wire.MaxPayload + 1 {
		payload := make([]byte, n)
		for i := range payload {
			payload[i] = byte(rng.Uint32())
		}

		// Both builders increment IP IDs, so calls must remain paired.
		wn := plain.Build(want, dst, payload)

		l, body := fused.Layout(got, dst.Addr().As4(), dst.Port(), n)
		gn := l.Len
		fused.FinishSum(got[:gn], l, CopyChecksum(body, payload))

		if gn != wn {
			t.Fatalf("payload %d: fused length %d, plain %d", n, gn, wn)
		}
		if string(got[:gn]) != string(want[:wn]) {
			for i := range wn {
				if got[i] != want[i] {
					t.Fatalf(
						"payload %d: frames differ at byte %d: fused %#x, plain %#x",
						n, i, got[i], want[i])
				}
			}
		}
	}
}

// TestFusedNoChecksum tests both build paths with checksum generation disabled.
func TestFusedNoChecksum(t *testing.T) {
	plain := NewBuilder(srcMAC, dstMAC, src, 64, false)
	fused := NewBuilder(srcMAC, dstMAC, src, 64, false)
	payload := make([]byte, 1448)
	want := make([]byte, MaxFrame)
	got := make([]byte, MaxFrame)

	wn := plain.Build(want, dst, payload)
	l, body := fused.Layout(got, dst.Addr().As4(), dst.Port(), len(payload))
	gn := l.Len
	fused.FinishSum(got[:gn], l, CopyChecksum(body, payload))

	if string(got[:gn]) != string(want[:wn]) {
		t.Error("fused and plain disagree with checksums off")
	}
}

// TestCopyChecksumCopies tests the copy and checksum results at boundary lengths.
func TestCopyChecksumCopies(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for _, n := range []int{0, 1, 2, 7, 8, 9, 15, 16, 17, 1447, 1448} {
		src := make([]byte, n)
		for i := range src {
			src[i] = byte(rng.Uint32())
		}
		dst := make([]byte, n)
		sum := CopyChecksum(dst, src)
		if string(dst) != string(src) {
			t.Errorf("length %d: CopyChecksum did not copy the bytes", n)
		}
		if want := checksum(src, 0); ^uint16(sum) != want {
			t.Errorf("length %d: sum %#x folds to %#x, want %#x",
				n, sum, ^uint16(sum), want)
		}
	}
}

// TestSumMatchesWordSum tests Sum against the 16-bit reference at every payload length.
// All-ones and all-zero data cover the carries and the two forms of a
// ones-complement zero.
func TestSumMatchesWordSum(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	random := make([]byte, wire.MaxPayload)
	for i := range random {
		random[i] = byte(rng.Uint32())
	}
	for name, src := range map[string][]byte{
		"random": random,
		"ones":   bytes.Repeat([]byte{0xff}, wire.MaxPayload),
		"zeros":  make([]byte, wire.MaxPayload),
	} {
		t.Run(name, func(t *testing.T) {
			for n := range len(src) + 1 {
				if got, want := Sum(src[:n]), uint32(fold(sumWords(src[:n]))); got != want {
					t.Fatalf("length %d: Sum = %#x, want %#x", n, got, want)
				}
			}
		})
	}
}

// TestFinishOffloadSeedsTheHardwareSum tests that the offload seed produces the
// same frame as software checksum calculation after simulated NIC completion.
func TestFinishOffloadSeedsTheHardwareSum(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	plain := NewBuilder(srcMAC, dstMAC, src, 64, true)
	offload := NewBuilder(srcMAC, dstMAC, src, 64, true)
	want := make([]byte, MaxFrame)
	got := make([]byte, MaxFrame)

	for _, n := range []int{0, 1, 2, 7, 8, 63, 64, 512, 1447, wire.MaxPayload} {
		payload := make([]byte, n)
		for i := range payload {
			payload[i] = byte(rng.Uint32())
		}

		wn := plain.Build(want, dst, payload)

		l, body := offload.Layout(got, dst.Addr().As4(), dst.Port(), n)
		gn := l.Len
		copy(body, payload)
		offload.FinishOffload(got[:gn], l)
		nicChecksum(got[:gn])

		if string(got[:gn]) != string(want[:wn]) {
			t.Errorf("payload %d: offloaded frame differs from the software one", n)
		}
	}
}

// nicChecksum simulates XDP_TXMD_FLAGS_CHECKSUM completion.
func nicChecksum(frame []byte) {
	region := frame[CsumStart:]
	c := checksum(region, 0)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(region[CsumOffset:], c)
}
