package loadgen

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/romshark/toy-relay-afxdp/internal/rig"
	"github.com/romshark/toy-relay-afxdp/wire"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

// buildPattern reproduces what prefill writes into the UMEM, without needing a
// UMEM. prefill itself is the plumbing that walks a socket's frame freelist
// and needs a bound AF_XDP socket, so what actually goes on the wire is
// exercised here through writeFrame directly.
func buildPattern(t *testing.T, cfg Config, wireOverhead int) (*resolved, [][]byte, []uint32) {
	t.Helper()
	res, err := cfg.resolve(testKey)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	seq := weightedSequence(res.streams)
	signer := wire.NewSigner(res.key)

	n := patternLen(res)
	frames := make([][]byte, 0, n)
	bits := make([]uint32, 0, n)
	for i := range n {
		s := &res.streams[seq[i%len(seq)]]
		srcPort := res.srcPort(0, i, len(seq))
		buf := make([]byte, 2048)
		got := writeFrame(buf, res, s, srcPort, uint16(i+1), signer)
		frames = append(frames, buf[:got])
		bits = append(bits, uint32(got+wireOverhead)*8)
	}
	return res, frames, bits
}

// TestQueuesSendDisjointFlows tests that queues given the portShifts the
// generator gives them send from disjoint source-port ranges, so RSS on the
// relay side can tell their flows apart.
func TestQueuesSendDisjointFlows(t *testing.T) {
	res, err := DefaultConfig().resolve(testKey)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	const queues = 3
	owner := map[uint16]int{}
	for q := range queues {
		for i := range 4 * res.cfg.SrcPortCount {
			p := res.srcPort(q*res.cfg.SrcPortCount, i, 1)
			if prev, ok := owner[p]; ok && prev != q {
				t.Fatalf("port %d is sent by queue %d and queue %d", p, prev, q)
			}
			owner[p] = q
		}
	}
	if want := queues * res.cfg.SrcPortCount; len(owner) != want {
		t.Errorf("%d queues used %d ports, want %d", queues, len(owner), want)
	}
}

// TestProfilesMatchRig tests that every committed traffic profile forwards
// to the rig's sink, as the measurements that use them assume.
func TestProfilesMatchRig(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "profiles", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no profiles found: %v", err)
	}
	for _, p := range paths {
		cfg, err := LoadConfig(p)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		if _, err := cfg.resolve(testKey); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		for _, s := range cfg.Streams {
			if s.FwdIP != rig.SinkAddr || s.FwdPort != rig.SinkPort {
				t.Errorf("%s: stream %s forwards to %s:%d, the rig's sink is %s:%d",
					p, s.Name, s.FwdIP, s.FwdPort, rig.SinkAddr, rig.SinkPort)
			}
		}
	}
}

// TestFrameIsValid tests every generated frame the way the receiving stack
// will: header lengths, both checksums, and the MAC. A generator that emits
// subtly malformed frames produces a meaningless throughput number.
func TestFrameIsValid(t *testing.T) {
	cfg := DefaultConfig()
	small, large := 66, 1514
	cfg.Streams = []Stream{
		{Name: "min", Weight: 1, FrameLen: small, FwdIP: "10.0.2.2", FwdPort: 40001},
		{Name: "mtu", Weight: 2, FrameLen: large, FwdIP: "10.0.2.3", FwdPort: 40002},
	}
	res, frames, bits := buildPattern(t, cfg, 24)

	if want := 3 * cfg.SrcPortCount; len(frames) != want {
		t.Fatalf("got %d frames, want %d", len(frames), want)
	}

	signer := wire.NewSigner(res.key)
	sizes := map[int]int{}
	ports := map[uint16]bool{}
	for i, b := range frames {
		sizes[len(b)]++

		if got := binary.BigEndian.Uint16(b[12:14]); got != 0x0800 {
			t.Fatalf("frame %d: ethertype %#04x, want 0x0800", i, got)
		}
		ip := b[ethLen : ethLen+ipLen]
		if got := int(binary.BigEndian.Uint16(ip[2:4])); got != len(b)-ethLen {
			t.Errorf("frame %d: IP total length %d, want %d", i, got, len(b)-ethLen)
		}
		// An intact header, checksum field included, sums to zero.
		if got := checksum(ip, 0); got != 0 {
			t.Errorf("frame %d: IP checksum does not verify (residue %#04x)", i, got)
		}

		udp := b[ethLen+ipLen:]
		if got := int(binary.BigEndian.Uint16(udp[4:6])); got != len(udp) {
			t.Errorf("frame %d: UDP length %d, want %d", i, got, len(udp))
		}
		ports[binary.BigEndian.Uint16(udp[0:2])] = true
		if v := udpChecksumResidue(res.srcIP, res.dstIP, udp); v != 0 {
			t.Errorf("frame %d: UDP checksum does not verify (residue %#04x)", i, v)
		}

		pkt := udp[udpLen:]
		if !signer.Verify(pkt) {
			t.Errorf("frame %d: MAC does not verify", i)
		}
		h, err := wire.ParseHeader(pkt)
		if err != nil {
			t.Fatalf("frame %d: wire.ParseHeader: %v", i, err)
		}
		wantIP, wantPort := netip.MustParseAddr("10.0.2.2"), uint16(40001)
		if len(b) == large {
			wantIP, wantPort = netip.MustParseAddr("10.0.2.3"), 40002
		}
		if netip.AddrFrom4(h.DstIP) != wantIP || h.DstPort != wantPort {
			t.Errorf("frame %d (len %d): wire header %v:%d, want %v:%d",
				i, len(b), netip.AddrFrom4(h.DstIP), h.DstPort, wantIP, wantPort)
		}

		if want := uint32(len(b)+24) * 8; bits[i] != want {
			t.Errorf("frame %d: pacer cost %d bits, want %d", i, bits[i], want)
		}
	}

	// The mix must come out at the configured 1:2 ratio.
	if sizes[small]*2 != sizes[large] {
		t.Errorf("weights 1:2 produced %d small and %d large frames", sizes[small], sizes[large])
	}
	if len(ports) != cfg.SrcPortCount {
		t.Errorf("got %d distinct source ports, want %d", len(ports), cfg.SrcPortCount)
	}
}

// udpChecksumResidue recomputes the checksum with the field left in place;
// a valid datagram gives zero.
func udpChecksumResidue(src, dst netip.Addr, udp []byte) uint16 {
	s, d := src.As4(), dst.As4()
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(s[0:2])) + uint32(binary.BigEndian.Uint16(s[2:4]))
	sum += uint32(binary.BigEndian.Uint16(d[0:2])) + uint32(binary.BigEndian.Uint16(d[2:4]))
	sum += 17
	sum += uint32(len(udp))
	return checksum(udp, sum)
}

// TestNoUDPChecksum covers the "zero means absent" rule, which is easy to get
// backwards and produces packets the kernel silently drops.
func TestNoUDPChecksum(t *testing.T) {
	cfg := DefaultConfig()
	no := false
	cfg.UDPChecksum = &no
	_, frames, _ := buildPattern(t, cfg, 24)
	if got := binary.BigEndian.Uint16(frames[0][ethLen+ipLen+6 : ethLen+ipLen+8]); got != 0 {
		t.Errorf("UDP checksum %#04x, want 0", got)
	}
}

// TestFrameCountHoldsWholeMix tests that the frame count holds a whole number
// of copies of the mix. Frames come back from the completion ring in arbitrary
// order, so that is what makes the ratio come out right.
func TestFrameCountHoldsWholeMix(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Streams = []Stream{
		{Name: "a", Weight: 7, FrameLen: 128, FwdIP: "10.0.2.2", FwdPort: 40001},
		{Name: "b", Weight: 4, FrameLen: 590, FwdIP: "10.0.2.2", FwdPort: 40001},
		{Name: "c", Weight: 1, FrameLen: 1514, FwdIP: "10.0.2.2", FwdPort: 40001},
	}
	res, err := cfg.resolve(testKey)
	if err != nil {
		t.Fatal(err)
	}
	pat := patternLen(res)
	if want := 12 * cfg.SrcPortCount; pat != want {
		t.Fatalf("pattern length %d, want %d", pat, want)
	}
	for _, req := range []int{1, 100, 2048, 4096, 5000} {
		got := roundUpMultiple(max(req, 2048), pat)
		if got%pat != 0 {
			t.Errorf("-frames %d rounded to %d, which is not a multiple of %d", req, got, pat)
		}
		if got < 2048 {
			t.Errorf("-frames %d rounded to %d, below the TX ring size", req, got)
		}
	}
}

func TestWeightedSequence(t *testing.T) {
	for _, tc := range []struct {
		weights []int
		want    string
	}{
		{[]int{1}, "0"},
		{[]int{1, 1}, "01"},
		{[]int{3, 1}, "0010"},
		{[]int{1, 2, 1}, "1021"},
	} {
		streams := make([]resolvedStream, len(tc.weights))
		for i, w := range tc.weights {
			streams[i].Weight = w
		}
		seq := weightedSequence(streams)
		got := ""
		counts := make([]int, len(tc.weights))
		for _, i := range seq {
			got += string(rune('0' + i))
			counts[i]++
		}
		if got != tc.want {
			t.Errorf("weights %v: got %q, want %q", tc.weights, got, tc.want)
		}
		for i, w := range tc.weights {
			if counts[i] != w {
				t.Errorf("weights %v: stream %d appears %d times, want %d", tc.weights, i, counts[i], w)
			}
		}
	}
}

func TestConfigRejectsBadInput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mutfn func(*Config)
	}{
		{"frame too short", func(c *Config) { c.Streams[0].FrameLen = 64 }},
		{"both lengths", func(c *Config) { n := 10; c.Streams[0].PayloadLen = &n }},
		{"neither length", func(c *Config) { c.Streams[0].FrameLen = 0 }},
		{"zero weight", func(c *Config) { c.Streams[0].Weight = 0 }},
		{"no streams", func(c *Config) { c.Streams = nil }},
		{"bad mac", func(c *Config) { c.DstMAC = "nope" }},
		{"v6 src", func(c *Config) { c.SrcIP = "fe80::1" }},
		{"zero dst port", func(c *Config) { c.DstPort = 0 }},
		{"zero fwd port", func(c *Config) { c.Streams[0].FwdPort = 0 }},
		{"zero src ports", func(c *Config) { c.SrcPortCount = 0 }},
		{"port overflow", func(c *Config) { c.SrcPortBase, c.SrcPortCount = 65530, 16 }},
		{"frame too long", func(c *Config) { c.Streams[0].FrameLen = maxFrameLen + 1 }},
		{"payload too long", func(c *Config) { n := wire.MaxPayload + 1; c.Streams[0].FrameLen, c.Streams[0].PayloadLen = 0, &n }},
	} {
		cfg := DefaultConfig()
		cfg.Streams = append([]Stream(nil), cfg.Streams...)
		tc.mutfn(&cfg)
		if _, err := cfg.resolve(testKey); err == nil {
			t.Errorf("%s: resolve accepted it", tc.name)
		}
	}
}

func TestDurationJSON(t *testing.T) {
	var d Duration
	if err := d.UnmarshalJSON([]byte(`"1500ms"`)); err != nil || time.Duration(d) != 1500*time.Millisecond {
		t.Errorf(`"1500ms" -> %v, %v`, time.Duration(d), err)
	}
	if err := d.UnmarshalJSON([]byte(`5`)); err != nil || time.Duration(d) != 5*time.Second {
		t.Errorf(`5 -> %v, %v`, time.Duration(d), err)
	}
}
