package ether

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/romshark/toy-relay-afxdp/wire"
)

var (
	srcMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	dstMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 2}
	src    = netip.MustParseAddrPort("10.0.2.1:40000")
	dst    = netip.MustParseAddrPort("10.0.2.2:40001")
)

// TestBuildParseRoundTrip tests that Build and Parse are each other's inverse,
// which is the property that makes a relay below the socket API forward
// anything at all.
func TestBuildParseRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 63, 64, 500, wire.MaxPayload} {
		payload := make([]byte, n)
		for i := range payload {
			payload[i] = byte('a' + i%26)
		}
		out := make([]byte, MaxFrame)
		b := NewBuilder(srcMAC, dstMAC, src, 64, true)
		got := b.Build(out, dst, payload)
		if want := HeaderLen + n; got != want {
			t.Fatalf("payload %d: Build returned %d, want %d", n, got, want)
		}

		back, ok := Parse(out[:got], dst.Addr().As4(), dst.Port())
		if !ok {
			t.Fatalf("payload %d: Parse rejected a frame Build wrote", n)
		}
		if string(back) != string(payload) {
			t.Errorf("payload %d: round trip changed the bytes", n)
		}
	}
}

// TestUDPChecksumVerifies tests that the UDP checksum is correct.
// A wrong one is discarded by the sink's kernel,
// and the relay then looks like it's dropping traffic it forwarded.
func TestUDPChecksumVerifies(t *testing.T) {
	out := make([]byte, MaxFrame)
	n := NewBuilder(srcMAC, dstMAC, src, 64, true).Build(out, dst, []byte("checksum me"))

	// Summing a datagram that already carries its checksum gives zero.
	udp := out[EthLen+IPLen : n]
	if binary.BigEndian.Uint16(udp[6:8]) == 0 {
		t.Fatal("no checksum was written")
	}
	if got := udpChecksum(
		src.Addr().As4(), dst.Addr().As4(), udp,
	); got != 0 && got != 0xffff {
		t.Errorf("checksum does not verify: %#04x", got)
	}

	// The IPv4 header checksum likewise.
	if got := checksum(out[EthLen:EthLen+IPLen], 0); got != 0 {
		t.Errorf("IPv4 header checksum does not verify: %#04x", got)
	}
}

// TestParseRejects tests the frames a relay below the socket API must drop:
// the same cases as relay-c/test.c's test_parse and relay-rs's parse_rejects.
func TestParseRejects(t *testing.T) {
	good := make([]byte, MaxFrame)
	n := NewBuilder(srcMAC, dstMAC, src, 64, true).Build(good, dst, []byte("hello"))
	good = good[:n]
	ip, port := dst.Addr().As4(), dst.Port()

	with := func(f func([]byte)) []byte {
		c := append([]byte(nil), good...)
		f(c)
		return c
	}
	put16 := func(off int, v uint16) []byte {
		return with(func(f []byte) { binary.BigEndian.PutUint16(f[off:], v) })
	}

	for name, frame := range map[string][]byte{
		"not IPv4":                     with(func(f []byte) { f[12] = 0x86 }),
		"an IP version that is not 4":  with(func(f []byte) { f[EthLen] = 0x65 }),
		"an IHL below the minimum":     with(func(f []byte) { f[EthLen] = 0x44 }),
		"not UDP":                      with(func(f []byte) { f[EthLen+9] = 6 }),
		"a first fragment":             put16(EthLen+6, 0x2000),
		"a later fragment":             with(func(f []byte) { f[EthLen+7] = 0x01 }),
		"someone else's address":       with(func(f []byte) { f[EthLen+19]++ }),
		"someone else's port":          put16(HeaderLen-6, port+1),
		"IP length longer than frame":  put16(EthLen+2, 2000),
		"UDP length below its header":  put16(EthLen+IPLen+4, 1),
		"UDP length past the IP total": put16(EthLen+IPLen+4, 0xff00),
	} {
		if _, ok := Parse(frame, ip, port); ok {
			t.Errorf("%s: accepted, want rejected", name)
		}
	}
	for l := range HeaderLen {
		if _, ok := Parse(good[:l], ip, port); ok {
			t.Errorf("a %d-byte frame was accepted", l)
		}
	}

	if _, ok := Parse(good, ip, port); !ok {
		t.Error("the unmodified frame was rejected")
	}
}

// TestParseFollowsIPOptions tests that an IP header with one word of options
// moves the payload 4 bytes on, which is where the zero-copy relays start
// rewriting the frame.
func TestParseFollowsIPOptions(t *testing.T) {
	good := make([]byte, MaxFrame)
	n := NewBuilder(srcMAC, dstMAC, src, 64, true).Build(good, dst, []byte("hello"))
	opt := append([]byte(nil), good[:EthLen+IPLen]...)
	opt = append(opt, 0, 0, 0, 0)
	opt = append(opt, good[EthLen+IPLen:n]...)
	opt[EthLen] = 0x46
	binary.BigEndian.PutUint16(opt[EthLen+2:], binary.BigEndian.Uint16(opt[EthLen+2:])+4)

	pkt, ok := Parse(opt, dst.Addr().As4(), dst.Port())
	if !ok {
		t.Fatal("an IHL of 6 was rejected")
	}
	if string(pkt) != "hello" {
		t.Errorf("payload %q, want %q", pkt, "hello")
	}
	if off := cap(opt) - cap(pkt); off != HeaderLen+4 {
		t.Errorf("payload starts at byte %d, want %d", off, HeaderLen+4)
	}
}

// TestParseIgnoresEthernetPadding tests that the padding of a short frame
// padded to the 60-byte Ethernet minimum is not handed on as payload.
func TestParseIgnoresEthernetPadding(t *testing.T) {
	out := make([]byte, MaxFrame)
	n := NewBuilder(srcMAC, dstMAC, src, 64, true).Build(out, dst, nil)
	padded := out[:max(n, 60)]

	got, ok := Parse(padded, dst.Addr().As4(), dst.Port())
	if !ok {
		t.Fatal("Parse rejected a padded frame")
	}
	if len(got) != 0 {
		t.Errorf("Parse returned %d bytes of padding as payload", len(got))
	}
}
