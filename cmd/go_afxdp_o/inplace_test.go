package main

import (
	"net/netip"
	"testing"

	"github.com/romshark/toy-relay-afxdp/internal/ether"
	"github.com/romshark/toy-relay-afxdp/wire"
	"github.com/romshark/toy-relay-afxdp/wire/fastsigner"
)

// TestRewriteMatchesBuild tests that the frame rewritten in place is
// byte-identical to the one go_afxdp_o would have built in a fresh transmit
// frame, at every payload length, and that the payload is where rewrite says
// it is: a wrong offset would forward the right bytes from the wrong place.
func TestRewriteMatchesBuild(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	signer := fastsigner.New(key)
	genMAC := []byte{0x58, 0xa2, 0xe1, 0x04, 0xa9, 0xda}
	inMAC := []byte{0x58, 0xa2, 0xe1, 0x04, 0xa9, 0xba}
	outMAC := []byte{0x58, 0xa2, 0xe1, 0x04, 0xa9, 0xbb}
	sinkMAC := []byte{0x58, 0xa2, 0xe1, 0x04, 0xa9, 0x9b}
	listen := netip.MustParseAddrPort("10.0.1.2:40000")
	egress := netip.MustParseAddrPort("10.0.2.1:40000")
	dst := wire.Header{DstIP: [4]byte{10, 0, 2, 2}, DstPort: 40001, Version: wire.Version}

	ingress := ether.NewBuilder(genMAC, inMAC, netip.MustParseAddrPort("10.0.1.1:12345"), 64, true)
	inPlace := ether.NewBuilder(outMAC, sinkMAC, egress, 64, true)
	fresh := ether.NewBuilder(outMAC, sinkMAC, egress, 64, true)

	// The UMEM stand-in: frames with room after them, as a real one has, so
	// that the capacities rewrite reads are not the lengths.
	umem := make([]byte, 4*ether.MaxFrame)
	want := make([]byte, ether.MaxFrame)
	for n := range wire.MaxPayload + 1 {
		// The packet on the wire: a signed header and n bytes of payload.
		pkt := make([]byte, wire.HeaderLen+n)
		wire.PutHeader(pkt, dst)
		for i := range pkt[wire.HeaderLen:] {
			pkt[wire.HeaderLen+i] = byte(i + n)
		}
		signer.Sign(pkt)
		// Not at the start of the UMEM: an offset must not come out zero by
		// luck.
		buf := umem[ether.MaxFrame:]
		rxLen := ingress.Build(buf, listen, pkt)
		buf = buf[:rxLen]

		got, ok := ether.Parse(buf, listen.Addr().As4(), listen.Port())
		if !ok {
			t.Fatalf("payload %d: Parse rejected the frame the builder wrote", n)
		}
		h, err := wire.ParseHeader(got)
		if err != nil || !signer.Verify(got) {
			t.Fatalf("payload %d: header or MAC rejected: %v", n, err)
		}
		payload := wire.Payload(got)

		off, l, frame := rewrite(inPlace, buf, payload, h)
		inPlace.FinishSum(frame[:l.Len], l, ether.Sum(payload))

		wn := fresh.Build(want, netip.AddrPortFrom(netip.AddrFrom4(h.DstIP), h.DstPort), payload)
		if l.Len != wn {
			t.Fatalf("payload %d: in-place length %d, fresh %d", n, l.Len, wn)
		}
		if off != wire.HeaderLen {
			t.Fatalf("payload %d: frame starts %d bytes in, want %d", n, off, wire.HeaderLen)
		}
		if string(frame[:l.Len]) != string(want[:wn]) {
			for i := range wn {
				if frame[i] != want[i] {
					t.Fatalf("payload %d: frames differ at byte %d: in place %#x, fresh %#x",
						n, i, frame[i], want[i])
				}
			}
		}
	}
}
