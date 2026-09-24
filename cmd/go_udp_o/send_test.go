package main

import (
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/romshark/toy-relay-afxdp/internal/relaystats"
)

func TestSendMatchesUnbatched(t *testing.T) {
	// Equal, short-tail, long, empty, and maximum-length cases.
	lens := []int{100, 100, 100, 40, 100, 1448, 1448, 0, 7, 7, 7, 7, 1, 1448, 0, 0, 200}

	for _, gso := range []bool{false, true} {
		t.Run(fmt.Sprintf("gso=%v", gso), func(t *testing.T) {
			got := sendThrough(t, lens, gso)
			want := make([]string, len(lens))
			for i, n := range lens {
				want[i] = payload(i, n)
			}
			if len(got) != len(want) {
				t.Fatalf("sink received %d datagrams, want %d\n got %s\nwant %s",
					len(got), len(want), summarise(got), summarise(want))
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("datagram %d is %d bytes %q..., want %d bytes %q...",
						i, len(got[i]), first(got[i]), len(want[i]), first(want[i]))
				}
			}
		})
	}
}

func TestGroupsMergeWhenTheyCan(t *testing.T) {
	r := newRelay(nil, nil, nil, 64, false, true)
	dst := addrOf(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
	body := make([]byte, 1500)

	var c relaystats.Local
	for range 8 {
		r.enqueue(&c, body[:200], dst)
	}
	if r.nMsg != 1 || r.nIov != 8 {
		t.Fatalf("eight equal datagrams became %d messages over %d iovecs, want 1 over 8",
			r.nMsg, r.nIov)
	}
	if got := r.txSegs[0]; got != 8 {
		t.Errorf("message carries %d segments, want 8", got)
	}
	// Only the final segment may differ from the initial length.
	r.enqueue(&c, body[:300], dst)
	if r.nMsg != 2 {
		t.Fatalf("a longer datagram joined the run: %d messages, want 2", r.nMsg)
	}
	r.enqueue(&c, body[:100], dst)
	r.enqueue(&c, body[:100], dst)
	if r.nMsg != 3 || r.txSegs[1] != 2 {
		t.Fatalf("short-tail handling is wrong: %d messages, second carries %d segments;"+
			" want 3 and 2", r.nMsg, r.txSegs[1])
	}
	other := addrOf(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10})
	r.enqueue(&c, body[:100], other)
	if r.nMsg != 4 {
		t.Fatalf("a different destination joined the run: %d messages, want 4", r.nMsg)
	}
}

func sendThrough(t *testing.T, lens []int, gso bool) []string {
	t.Helper()

	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("open sink: %v", err)
	}
	defer func() { _ = sink.Close() }()
	// Avoid drops caused by a slow test reader.
	_ = sink.SetReadBuffer(4 << 20)

	out, err := openSock("127.0.0.1:0")
	if err != nil {
		t.Fatalf("open egress socket: %v", err)
	}
	defer func() { _ = out.Close() }()
	if gso && !out.hasGSO() {
		t.Skip("this kernel has no UDP_SEGMENT")
	}

	r := newRelay(nil, out, nil, 64, false, gso)
	dst := addrOf(t, sink.LocalAddr().(*net.UDPAddr))

	// Use slab-backed payloads, as the forwarding loop does.
	var c relaystats.Local
	off := 0
	for i, n := range lens {
		copy(r.slab[off:], payload(i, n))
		r.enqueue(&c, r.slab[off:off+n], dst)
		off += r.bufLen
	}
	r.flush(&c)
	if c.TxErrors != 0 {
		t.Fatalf("%d datagrams failed to send", c.TxErrors)
	}
	if want := uint64(len(lens)); c.TxPackets != want {
		t.Errorf("counted %d datagrams sent, want %d", c.TxPackets, want)
	}

	var got []string
	buf := make([]byte, 2048)
	for {
		_ = sink.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := sink.Read(buf)
		if err != nil {
			return got
		}
		got = append(got, string(buf[:n]))
	}
}

// payload makes reordered or merged datagrams distinct.
func payload(i, n int) string {
	b := make([]byte, n)
	for j := range b {
		b[j] = byte('a'+i%26) + byte(j%7)
	}
	return string(b)
}

func addrOf(t *testing.T, a *net.UDPAddr) unix.RawSockaddrInet4 {
	t.Helper()
	var sa unix.RawSockaddrInet4
	sa.Family = unix.AF_INET
	copy(sa.Addr[:], a.IP.To4())
	putPort(&sa, uint16(a.Port))
	return sa
}

func summarise(s []string) string {
	lens := make([]int, len(s))
	for i := range s {
		lens[i] = len(s[i])
	}
	return fmt.Sprint(lens)
}

func first(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
