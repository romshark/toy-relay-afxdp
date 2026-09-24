package loadgen

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/romshark/toy-relay-afxdp/underlay/afxdp"
	"github.com/romshark/toy-relay-afxdp/wire"
)

const wireHeaderLen = wire.HeaderLen

// frameTable maps each reusable UMEM frame to its length and pacing cost.
// Frames retain their prebuilt contents across completion-ring reuse.
type frameTable struct {
	frameSize uint64
	lens      []uint32 // on-wire length, indexed by frame index
	bits      []uint32 // pacing cost in bits, same index
}

// lookup returns the length and pacing cost of the frame at addr.
func (t *frameTable) lookup(addr uint64) (length, bits uint32) {
	i := addr / t.frameSize
	return t.lens[i], t.bits[i]
}

// patternLen returns the number of distinct packets a profile produces,
// which is how many frames are needed to represent the mix exactly once.
func patternLen(r *resolved) int {
	total := 0
	for _, s := range r.streams {
		total += s.Weight
	}
	return total * r.cfg.SrcPortCount
}

// prefill borrows every TX frame, writes the configured packet mix, and returns
// the frames to the freelist. Each queue's frames take their source ports from
// [SrcPortBase+portShift, SrcPortBase+portShift+SrcPortCount), so queues given
// portShifts SrcPortCount apart send disjoint flows.
func prefill(
	r *resolved, sock *afxdp.Socket, frames, frameSize, portShift, wireOverhead int,
) (*frameTable, error) {
	seq := weightedSequence(r.streams)
	for _, s := range r.streams {
		if s.frameLen > sock.TxFrameLen() {
			return nil, fmt.Errorf("%s: frame_len %d does not fit a %d-byte frame "+
				"(TX metadata headroom takes %d)",
				s.Name, s.frameLen, sock.TxFrameLen(), frameSize-sock.TxFrameLen())
		}
	}

	t := &frameTable{
		frameSize: uint64(frameSize),
		lens:      make([]uint32, frames),
		bits:      make([]uint32, frames),
	}
	signer := wire.NewSigner(r.key)

	borrowed := make([]uint64, 0, frames)
	ipID := uint16(0)
	i := 0
	for {
		f := sock.NextFrame()
		if f.Buf == nil {
			break
		}
		s := &r.streams[seq[i%len(seq)]]
		srcPort := r.srcPort(portShift, i, len(seq))
		ipID++
		n := writeFrame(f.Buf, r, s, srcPort, ipID, signer)

		idx := f.Addr / t.frameSize
		if idx >= uint64(frames) {
			return nil, fmt.Errorf("frame address %d is outside a %d-frame UMEM",
				f.Addr, frames)
		}
		t.lens[idx] = uint32(n)
		t.bits[idx] = uint32(n+wireOverhead) * 8

		borrowed = append(borrowed, f.Addr)
		i++
	}
	if i != frames {
		return nil, fmt.Errorf("borrowed %d of %d TX frames", i, frames)
	}
	for _, addr := range borrowed {
		sock.ReleaseTxFrame(addr)
	}
	return t, nil
}

// srcPort is the source port of frame i in a queue whose ports start
// portShift above SrcPortBase, for a weighted sequence seqLen long. The
// stream changes every frame; the port changes every pass over the sequence,
// so every stream is sent from every port.
func (r *resolved) srcPort(portShift, i, seqLen int) uint16 {
	return uint16(int(r.cfg.SrcPortBase) + portShift + (i/seqLen)%r.cfg.SrcPortCount)
}

// weightedSequence interleaves stream indexes according to their weights.
func weightedSequence(streams []resolvedStream) []int {
	total := 0
	for _, s := range streams {
		total += s.Weight
	}
	credit := make([]int, len(streams))
	seq := make([]int, 0, total)
	for range total {
		// Emit the stream with the largest accumulated credit.
		best, bestCredit := 0, -1
		for i := range streams {
			credit[i] += streams[i].Weight
			if credit[i] > bestCredit {
				best, bestCredit = i, credit[i]
			}
		}
		credit[best] -= total
		seq = append(seq, best)
	}
	return seq
}

// writeFrame lays down Ethernet, IPv4, UDP and the wire packet,
// and returns the on-wire length.
func writeFrame(
	f []byte, r *resolved, s *resolvedStream, srcPort, ipID uint16, signer *wire.Signer,
) int {
	total := s.frameLen
	b := f[:total]
	clear(b)

	copy(b[0:6], r.dstMAC)
	copy(b[6:12], r.srcMAC)
	binary.BigEndian.PutUint16(b[12:14], 0x0800) // IPv4

	// IPv4. No options, so IHL is 5.
	ip := b[ethLen : ethLen+ipLen]
	ip[0] = 0x45
	ip[1] = 0 // DSCP/ECN
	binary.BigEndian.PutUint16(ip[2:4], uint16(total-ethLen))
	binary.BigEndian.PutUint16(ip[4:6], ipID)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // Don't Fragment
	ip[8] = r.cfg.TTL
	ip[9] = 17 // UDP
	copy(ip[12:16], r.srcIP.AsSlice())
	copy(ip[16:20], r.dstIP.AsSlice())
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip, 0))

	udp := b[ethLen+ipLen : ethLen+ipLen+udpLen]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], r.cfg.DstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(total-ethLen-ipLen))

	// The wire packet: the payload the relay actually inspects.
	pkt := b[ethLen+ipLen+udpLen:]
	h := wire.Header{
		DstPort: s.FwdPort,
		Version: wire.Version,
		DstIP:   s.fwdIP.As4(),
	}
	wire.PutHeader(pkt, h)
	fillPayload(wire.Payload(pkt), s.Name)
	signer.Sign(pkt)

	// The outer UDP checksum covers the wire packet, so it has to come last.
	if r.udpCsum {
		binary.BigEndian.PutUint16(
			udp[6:8],
			udpChecksum(r.srcIP, r.dstIP, b[ethLen+ipLen:]),
		)
	}
	return total
}

// fillPayload writes capture-readable content and exposes truncation.
func fillPayload(p []byte, name string) {
	if len(p) == 0 {
		return
	}
	n := copy(p, name)
	if n < len(p) {
		p[n] = ':'
		n++
	}
	for i := n; i < len(p); i++ {
		p[i] = byte('0' + (i-n)%10)
	}
}

// checksum computes the internet checksum (RFC 1071) over b, seeded with the
// folded value seed. The field it will land in must be zero on entry.
func checksum(b []byte, seed uint32) uint16 {
	sum := seed
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

// udpChecksum computes the UDP checksum over the pseudo-header and the datagram.
// udp must have its own checksum field zeroed.
func udpChecksum(src, dst netip.Addr, udp []byte) uint16 {
	s, d := src.As4(), dst.As4()
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(s[0:2])) +
		uint32(binary.BigEndian.Uint16(s[2:4]))
	sum += uint32(binary.BigEndian.Uint16(d[0:2])) +
		uint32(binary.BigEndian.Uint16(d[2:4]))
	sum += 17               // protocol
	sum += uint32(len(udp)) // UDP length, again
	c := checksum(udp, sum)
	// A computed zero must be sent as 0xffff,
	// because zero means "no checksum" on the wire.
	if c == 0 {
		return 0xffff
	}
	return c
}
