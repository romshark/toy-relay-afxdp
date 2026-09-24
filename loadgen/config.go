package loadgen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/romshark/toy-relay-afxdp/internal/rig"
	"github.com/romshark/toy-relay-afxdp/wire"
)

// Config is the traffic profile: what to send, how much of each, and for how
// long. Everything the generator needs to build its frames is here,
// because every frame is built once at startup and never touched again.
type Config struct {
	// Duration bounds the run; zero means "until interrupted".
	Duration Duration `json:"duration"`
	// Count bounds the run by total packets across all queues; zero means unbounded.
	// The run stops at the first Duration or Count limit.
	Count uint64 `json:"count"`

	// The outer headers. These are the underlay:
	// which wire the packet goes out on and which box picks it up.
	SrcMAC  string `json:"src_mac"`
	DstMAC  string `json:"dst_mac"`
	SrcIP   string `json:"src_ip"`
	DstIP   string `json:"dst_ip"`
	DstPort uint16 `json:"dst_port"`
	TTL     uint8  `json:"ttl"`

	// SrcPortBase and SrcPortCount spread traffic over a range of source ports
	// so the receiver's RSS hash spreads it over queues. One port means every
	// packet lands on the same receive queue, which is occasionally the thing
	// to measure and usually not.
	SrcPortBase  uint16 `json:"src_port_base"`
	SrcPortCount int    `json:"src_port_count"`

	// UDPChecksum computes real outer UDP checksums. IPv4 allows a zero
	// checksum, and turning it off is a legitimate thing to measure,
	// so this is a pointer to tell "absent" from "false".
	UDPChecksum *bool `json:"udp_checksum"`

	Streams []Stream `json:"streams"`

	// Comment is ignored. It exists because the decoder rejects unknown fields,
	// so that a typo in a profile is an error rather than a silently different
	// measurement, and a profile still deserves a sentence saying what it's for.
	Comment string `json:"_comment"`
}

// Stream is one class of packet in the mix.
type Stream struct {
	Name   string `json:"name"`
	Weight int    `json:"weight"`

	// FrameLen is the total on-wire length excluding the 4-byte FCS, which is
	// how packet sizes are normally quoted. PayloadLen sets the same thing
	// from the other end. Give exactly one.
	FrameLen   int  `json:"frame_len"`
	PayloadLen *int `json:"payload_len"`

	// FwdIP and FwdPort go into the wire header:
	// where the relay is asked to forward this packet.
	FwdIP   string `json:"fwd_ip"`
	FwdPort uint16 `json:"fwd_port"`

	// Comment is ignored, as in Config.
	Comment string `json:"_comment"`
}

// Lengths reports the stream's on-wire frame length, excluding the 4-byte FCS,
// and the payload inside it, from whichever of frame_len and payload_len the
// profile stated. It assumes a stream resolve has accepted, so a caller
// reporting a profile does not have to know which end it was written from.
func (s Stream) Lengths() (frame, payload int) {
	if s.PayloadLen != nil {
		return minFrameLen + *s.PayloadLen, *s.PayloadLen
	}
	return s.FrameLen, s.FrameLen - minFrameLen
}

// Duration is a time.Duration that reads as "30s" in JSON.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		var n float64
		if err2 := json.Unmarshal(b, &n); err2 != nil {
			return err
		}
		*d = Duration(time.Duration(n * float64(time.Second)))
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// DefaultConfig is the rig in [rig]: the generator sends from its port into
// the relay's ingress port, and asks the relay to forward to the sink.
func DefaultConfig() Config {
	yes := true
	return Config{
		Duration:     Duration(10 * time.Second),
		SrcMAC:       rig.GenMAC,
		DstMAC:       rig.DutInMAC,
		SrcIP:        rig.GenAddr,
		DstIP:        rig.DutInAddr,
		DstPort:      rig.DutPort,
		TTL:          64,
		SrcPortBase:  30000,
		SrcPortCount: 16,
		UDPChecksum:  &yes,
		Streams: []Stream{{
			Name:     "default",
			Weight:   1,
			FrameLen: 128,
			FwdIP:    rig.SinkAddr,
			FwdPort:  rig.SinkPort,
		}},
	}
}

// LoadConfig reads a profile, filling anything it omits from DefaultConfig.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	// Decode into the defaults so a profile only has to state what differs,
	// but drop the default stream if the profile defines its own.
	var probe struct {
		Streams []Stream `json:"streams"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if len(probe.Streams) > 0 {
		cfg.Streams = nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// resolved is Config with every string parsed, so the frame builder cannot
// fail halfway through and every error the user can make is reported up front.
type resolved struct {
	cfg     Config
	key     []byte
	srcMAC  net.HardwareAddr
	dstMAC  net.HardwareAddr
	srcIP   netip.Addr
	dstIP   netip.Addr
	streams []resolvedStream
	udpCsum bool
}

type resolvedStream struct {
	Stream
	payloadLen int
	frameLen   int
	fwdIP      netip.Addr
}

// Overhead of the headers the generator writes itself, in bytes.
const (
	ethLen = 14
	ipLen  = 20
	udpLen = 8

	// minFrameLen is the shortest frame that still has room for the wire header.
	// It's above the 60-byte Ethernet minimum, so the classic 64-byte
	// small-packet benchmark is not reachable with this format,
	// which resolve says rather than silently padding.
	minFrameLen = ethLen + ipLen + udpLen + wireHeaderLen

	// maxFrameLen carries the largest checked datagram, wire.MaxPacket. A
	// longer frame is dropped by every relay as too long, and a run with it
	// would read as a relay that forwards nothing.
	maxFrameLen = ethLen + ipLen + udpLen + wire.MaxPacket
)

func (c Config) resolve(macKey []byte) (*resolved, error) {
	r := &resolved{cfg: c, udpCsum: c.UDPChecksum == nil || *c.UDPChecksum}
	r.key = macKey

	for _, m := range []struct {
		name string
		s    string
		out  *net.HardwareAddr
	}{{"src_mac", c.SrcMAC, &r.srcMAC}, {"dst_mac", c.DstMAC, &r.dstMAC}} {
		hw, err := net.ParseMAC(m.s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", m.name, err)
		}
		if len(hw) != 6 {
			return nil, fmt.Errorf(
				"%s: want a 6-byte MAC, got %d bytes", m.name, len(hw))
		}
		*m.out = hw
	}

	for _, a := range []struct {
		name string
		s    string
		out  *netip.Addr
	}{{"src_ip", c.SrcIP, &r.srcIP}, {"dst_ip", c.DstIP, &r.dstIP}} {
		ip, err := netip.ParseAddr(a.s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.name, err)
		}
		if !ip.Is4() {
			return nil, fmt.Errorf("%s: %s is not IPv4", a.name, a.s)
		}
		*a.out = ip
	}

	if c.DstPort == 0 {
		return nil, fmt.Errorf("dst_port: must be nonzero")
	}
	if c.SrcPortCount < 1 {
		return nil, fmt.Errorf("src_port_count: must be at least 1, got %d",
			c.SrcPortCount)
	}
	if int(c.SrcPortBase)+c.SrcPortCount > 65536 {
		return nil, fmt.Errorf(
			"src_port_base %d + src_port_count %d overflows the port range",
			c.SrcPortBase, c.SrcPortCount)
	}
	if len(c.Streams) == 0 {
		return nil, fmt.Errorf("streams: at least one stream is required")
	}

	for i, s := range c.Streams {
		name := s.Name
		if name == "" {
			name = fmt.Sprintf("streams[%d]", i)
		}
		if s.Weight < 1 {
			return nil, fmt.Errorf(
				"%s: weight must be at least 1, got %d", name, s.Weight)
		}
		if (s.FrameLen == 0) == (s.PayloadLen == nil) {
			return nil, fmt.Errorf(
				"%s: give exactly one of frame_len and payload_len", name)
		}
		if s.PayloadLen != nil && *s.PayloadLen < 0 {
			return nil, fmt.Errorf("%s: payload_len must not be negative", name)
		}
		if s.PayloadLen == nil && s.FrameLen < minFrameLen {
			return nil, fmt.Errorf("%s: frame_len %d is below the %d-byte minimum "+
				"(14 Ethernet + 20 IPv4 + 8 UDP + %d wire header)",
				name, s.FrameLen, minFrameLen, wireHeaderLen)
		}
		rs := resolvedStream{Stream: s}
		rs.frameLen, rs.payloadLen = s.Lengths()
		if rs.frameLen > maxFrameLen {
			return nil, fmt.Errorf("%s: a %d-byte frame (%d-byte payload) is above the %d-byte maximum "+
				"that carries wire.MaxPacket; every relay would drop it",
				name, rs.frameLen, rs.payloadLen, maxFrameLen)
		}
		ip, err := netip.ParseAddr(s.FwdIP)
		if err != nil {
			return nil, fmt.Errorf("%s: fwd_ip: %w", name, err)
		}
		if !ip.Is4() {
			return nil, fmt.Errorf("%s: fwd_ip: %s is not IPv4", name, s.FwdIP)
		}
		rs.fwdIP = ip
		if s.FwdPort == 0 {
			return nil, fmt.Errorf("%s: fwd_port must be nonzero", name)
		}
		rs.Name = name
		r.streams = append(r.streams, rs)
	}
	return r, nil
}
