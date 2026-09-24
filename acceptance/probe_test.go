package acceptance

import (
	"encoding/binary"
	"net"
	"testing"
)

// TestReadersDiscardProbes tests that a readiness probe arriving after
// waitReady has returned is discarded rather than counted.
//
// waitReady may leave several probes in flight and relies on a quiet sink to
// absorb them. One that outlasts that window reaches whichever reader the test
// uses next, where it is the suite's own traffic being reported as the
// implementation's: an oversized packet that got through in
// TestFragmentsAreDropped, or a chunk index of 1633903461 in TestFileRoundTrip.
func TestReadersDiscardProbes(t *testing.T) {
	sink := listen(t, "", "127.0.0.1:0")
	sender, err := net.DialUDP("udp4", nil, sink.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })

	t.Run("drain", func(t *testing.T) {
		if _, err := sender.Write([]byte(probePayload)); err != nil {
			t.Fatal(err)
		}
		if got := drain(t, sink); len(got) != 0 {
			t.Errorf("drain returned %d packets, want none: %q", len(got), got)
		}
	})

	t.Run("drain keeps real packets", func(t *testing.T) {
		if _, err := sender.Write([]byte(probePayload)); err != nil {
			t.Fatal(err)
		}
		if _, err := sender.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		got := drain(t, sink)
		if len(got) != 1 || got[0] != "hello" {
			t.Errorf("drain returned %q, want [hello]", got)
		}
	})

	t.Run("collect", func(t *testing.T) {
		if _, err := sender.Write([]byte(probePayload)); err != nil {
			t.Fatal(err)
		}
		chunks := [][]byte{[]byte("zero")}
		pkt := make([]byte, seqLen+len(chunks[0]))
		binary.BigEndian.PutUint32(pkt, 0)
		copy(pkt[seqLen:], chunks[0])
		if _, err := sender.Write(pkt); err != nil {
			t.Fatal(err)
		}
		got := map[uint32][]byte{}
		collect(t, sink, got, chunks)
		if len(got) != 1 {
			t.Errorf("collect recorded %d chunks, want 1", len(got))
		}
	})
}
