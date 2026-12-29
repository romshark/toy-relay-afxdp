package ether

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/romshark/toy-relay-afxdp/wire"
)

// Header lengths of the underlay a relay below the socket API writes itself.
const (
	EthLen = 14
	IPLen  = 20
	UDPLen = 8

	// HeaderLen is everything in front of the checked datagram.
	HeaderLen = EthLen + IPLen + UDPLen

	// MaxFrame includes the underlay headers and largest checked datagram.
	MaxFrame = HeaderLen + wire.MaxPacket

	etherTypeIPv4 = 0x0800
	protoUDP      = 17
)

// Parse returns the checked datagram from an unfragmented IPv4 UDP frame
// addressed to ip:port. It reports false for every other frame.
//
// Parse reads neither the IP header checksum nor the UDP checksum.
// The MAC covers every byte of the checked datagram that a relay forwards,
// and verifying either checksum costs a pass over the header or the payload on
// every packet. The socket relays differ here: the kernel drops a datagram
// whose IP header checksum or non-zero UDP checksum is wrong before it
// reaches their socket, so such a packet is forwarded by go_afpacket and
// the AF_XDP relays and dropped by go_udp and go_udp_o.
func Parse(frame []byte, ip [4]byte, port uint16) (pkt []byte, ok bool) {
	if len(frame) < EthLen+IPLen+UDPLen {
		return nil, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != etherTypeIPv4 {
		return nil, false
	}

	hdr := frame[EthLen:]
	if hdr[0]>>4 != 4 {
		return nil, false
	}
	ihl := int(hdr[0]&0x0f) * 4
	if ihl < IPLen || len(frame) < EthLen+ihl+UDPLen {
		return nil, false
	}
	if hdr[9] != protoUDP {
		return nil, false
	}

	// Socket relays receive reassembled datagrams,
	// so frame relays reject every fragment.
	// Legal checked datagrams fit one frame.
	if binary.BigEndian.Uint16(hdr[6:8])&0x3fff != 0 {
		return nil, false
	}
	if [4]byte(hdr[16:20]) != ip {
		return nil, false
	}

	// Trust the IP header's length over the frame's: a short frame is padded
	// to the 60-byte Ethernet minimum, and the padding is not payload.
	total := int(binary.BigEndian.Uint16(hdr[2:4]))
	if total < ihl+UDPLen || EthLen+total > len(frame) {
		return nil, false
	}

	udp := frame[EthLen+ihl : EthLen+total]
	if binary.BigEndian.Uint16(udp[2:4]) != port {
		return nil, false
	}
	ulen := int(binary.BigEndian.Uint16(udp[4:6]))
	if ulen < UDPLen || ulen > len(udp) {
		return nil, false
	}
	return udp[UDPLen:ulen], true
}

// Builder writes egress frames from a template of invariant header fields.
type Builder struct {
	template [EthLen + IPLen + UDPLen]byte
	srcIP    [4]byte
	srcPort  uint16
	csum     bool
	id       uint16

	// ipTemplateSum excludes the four IP header words that vary per frame.
	ipTemplateSum uint32
}

func NewBuilder(
	srcMAC, dstMAC net.HardwareAddr, src netip.AddrPort, ttl uint8, csum bool,
) *Builder {
	b := &Builder{srcIP: src.Addr().As4(), srcPort: src.Port(), csum: csum}

	copy(b.template[0:6], dstMAC)
	copy(b.template[6:12], srcMAC)
	binary.BigEndian.PutUint16(b.template[12:14], etherTypeIPv4)

	ip := b.template[EthLen:]
	// IPv4, no options.
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = ttl
	ip[9] = protoUDP
	copy(ip[12:16], b.srcIP[:])

	binary.BigEndian.PutUint16(b.template[EthLen+IPLen:][0:2], b.srcPort)
	b.ipTemplateSum = sumWords(b.template[EthLen : EthLen+IPLen])
	return b
}

// Build writes an egress frame to out and returns its length. out must hold
// [MaxFrame] bytes. It computes a UDP checksum when the builder enables one.
func (b *Builder) Build(out []byte, dst netip.AddrPort, payload []byte) int {
	l, body := b.Layout(out, dst.Addr().As4(), dst.Port(), len(payload))
	copy(body, payload)
	b.Finish(out[:l.Len])
	return l.Len
}

// Laid carries frame length and partial checksums from [Builder.Layout] to a
// finishing method without reading the new header back.
type Laid struct {
	// Len is the frame's length, headers and payload.
	Len int

	pseudo uint32 // the UDP pseudo-header: both addresses, the protocol, the UDP length
	udpHdr uint32 // the UDP header's own words, its checksum field being zero
}

// Layout writes the headers for payloadLen bytes and returns the payload region
// and partial checksums. The caller fills the payload and calls a finishing method.
// This split lets [CopyChecksum] combine copying and checksum work.
func (b *Builder) Layout(
	out []byte, dstIP [4]byte, dstPort uint16, payloadLen int,
) (Laid, []byte) {
	total := HeaderLen + payloadLen
	udpLen := uint16(UDPLen + payloadLen)
	ipLen := uint16(IPLen) + udpLen
	b.id++
	ipSum := b.ipTemplateSum + uint32(ipLen) + uint32(b.id) +
		uint32(binary.BigEndian.Uint16(dstIP[0:2])) +
		uint32(binary.BigEndian.Uint16(dstIP[2:4]))

	f := out[:total]
	*(*[HeaderLen]byte)(f) = b.template
	ip := f[EthLen : EthLen+IPLen]
	binary.BigEndian.PutUint16(ip[2:4], ipLen)
	binary.BigEndian.PutUint16(ip[4:6], b.id)
	binary.BigEndian.PutUint16(ip[10:12], ^fold(ipSum))
	*(*[4]byte)(ip[16:20]) = dstIP

	udp := f[EthLen+IPLen : HeaderLen]
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], udpLen)
	// udp[6:8], the checksum, is zero from the template until Finish fills it.

	return Laid{
		Len:    total,
		pseudo: pseudoHeader(b.srcIP, dstIP, int(udpLen)),
		udpHdr: uint32(b.srcPort) + uint32(dstPort) + uint32(udpLen),
	}, f[HeaderLen:]
}

// Finish computes the UDP checksum of a frame laid out by [Builder.Layout],
// once its payload is in place. It reads the payload back, so a caller that
// summed the payload as it copied it should use [Builder.FinishSum] instead.
func (b *Builder) Finish(frame []byte) {
	if !b.csum {
		return
	}
	udp := frame[EthLen+IPLen:]
	binary.BigEndian.PutUint16(udp[6:8],
		udpChecksum(b.srcIP, [4]byte(frame[EthLen+16:EthLen+20]), udp))
}

// FinishSum writes a UDP checksum from Layout's partial sums and payloadSum.
func (b *Builder) FinishSum(frame []byte, l Laid, payloadSum uint32) {
	if !b.csum {
		return
	}
	// The pseudo-header, the UDP header's words and the payload;
	// the checksum field itself is zero from Layout, so it adds nothing.
	c := ^fold(l.pseudo + l.udpHdr + payloadSum)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(frame[CsumStart+CsumOffset:], c)
}

// CsumStart and CsumOffset describe the UDP checksum region to TX metadata.
const (
	CsumStart  = EthLen + IPLen
	CsumOffset = 6
)

// FinishOffload seeds the UDP checksum with the pseudo-header sum for NIC completion.
// The frame is invalid unless transmitted with checksum offload.
func (b *Builder) FinishOffload(frame []byte, l Laid) {
	if !b.csum {
		return
	}
	binary.BigEndian.PutUint16(frame[CsumStart+CsumOffset:], fold(l.pseudo))
}

// CopyChecksum copies src to dst and returns its folded ones-complement sum.
// dst must be at least as long as src.
func CopyChecksum(dst, src []byte) uint32 {
	var sum, carries uint64
	i := 0
	for ; i+8 <= len(src); i += 8 {
		v := binary.BigEndian.Uint64(src[i:])
		binary.BigEndian.PutUint64(dst[i:], v)
		var c uint64
		sum, c = bits.Add64(sum, v, 0)
		carries += c
	}
	sum, c := bits.Add64(sum, carries, 0)
	carries = c

	// Fold to 16 bits, carries included, before the tail adds to it.
	sum = sum>>32 + sum&0xffffffff + carries
	sum = sum>>32 + sum&0xffffffff
	sum = sum>>16 + sum&0xffff
	sum = sum>>16 + sum&0xffff

	// The tail, in the same big-endian 16-bit words the rest of the sum is in.
	// A trailing odd byte is the high half of its word, exactly as it is when
	// the whole buffer is summed in one go.
	tail := uint32(sum)
	for ; i+2 <= len(src); i += 2 {
		v := binary.BigEndian.Uint16(src[i:])
		binary.BigEndian.PutUint16(dst[i:], v)
		tail += uint32(v)
	}
	if i < len(src) {
		dst[i] = src[i]
		tail += uint32(src[i]) << 8
	}
	for tail>>16 != 0 {
		tail = tail&0xffff + tail>>16
	}
	return tail
}

// pseudoHeader is the part of the UDP checksum that is not in the datagram.
func pseudoHeader(src, dst [4]byte, udpLen int) uint32 {
	return uint32(binary.BigEndian.Uint16(src[0:2])) +
		uint32(binary.BigEndian.Uint16(src[2:4])) +
		uint32(binary.BigEndian.Uint16(dst[0:2])) +
		uint32(binary.BigEndian.Uint16(dst[2:4])) +
		uint32(protoUDP) + uint32(udpLen)
}

// Sum is the ones-complement sum of b folded into 16 bits: what [CopyChecksum] returns,
// for a caller whose payload already sits where it has to be and so
// has nothing to copy. [Builder.FinishSum] takes it the same way.
func Sum(b []byte) uint32 {
	var sum, carries uint64
	for len(b) >= 8 {
		var c uint64
		sum, c = bits.Add64(sum, binary.BigEndian.Uint64(b), 0)
		carries += c
		b = b[8:]
	}
	sum, c := bits.Add64(sum, carries, 0)

	// Fold to 17 bits, carries included, before the tail adds to it.
	sum = sum>>32 + sum&0xffffffff + c
	sum = sum>>32 + sum&0xffffffff
	sum = sum>>16 + sum&0xffff
	sum = sum>>16 + sum&0xffff
	return uint32(fold(uint32(sum) + sumWords(b)))
}

// checksum is the internet checksum (RFC 1071) over b, seeded with seed.
// The field it will land in must be zero on entry.
func checksum(b []byte, seed uint32) uint16 {
	return ^fold(seed + sumWords(b))
}

// sumWords is the ones-complement sum of b's big-endian 16-bit words, an odd
// trailing byte counted as the high half of a last one, before any folding.
func sumWords(b []byte) uint32 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

// fold carries a ones-complement sum's high half into
// its low half until nothing is left to carry.
func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// udpChecksum computes the checksum over the pseudo-header and the datagram.
// A computed zero is sent as 0xffff, because zero means "no checksum".
func udpChecksum(src, dst [4]byte, udp []byte) uint16 {
	sum := pseudoHeader(src, dst, len(udp))
	if c := checksum(udp, sum); c != 0 {
		return c
	}
	return 0xffff
}

// NextHop returns want from iface's ARP table. Without want, it requires exactly
// one neighbor so an ambiguous point-to-point setup fails before forwarding.
func NextHop(iface, want string) (net.HardwareAddr, string, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, "", fmt.Errorf("read the neighbour table: %w", err)
	}
	defer func() { _ = f.Close() }()

	type neigh struct{ ip, mac string }
	var found []neigh
	sc := bufio.NewScanner(f)
	// The first line is the column names, not a neighbour.
	sc.Scan()
	for sc.Scan() {
		// IP address, HW type, Flags, HW address, Mask, Device
		fl := strings.Fields(sc.Text())
		if len(fl) < 6 || fl[5] != iface || fl[3] == "00:00:00:00:00:00" {
			continue
		}
		if want != "" && fl[0] != want {
			continue
		}
		found = append(found, neigh{fl[0], fl[3]})
	}
	if err := sc.Err(); err != nil {
		return nil, "", err
	}

	switch {
	case len(found) == 0 && want != "":
		return nil, "", fmt.Errorf("no neighbour entry for %s on %s; "+
			"add one with `ip neigh replace %s lladdr <mac> dev %s`",
			want, iface, want, iface)
	case len(found) == 0:
		return nil, "", fmt.Errorf(
			"no neighbours on %s to forward to; pass -next-hop", iface)
	case len(found) > 1:
		var ips []string
		for _, n := range found {
			ips = append(ips, n.ip)
		}
		return nil, "", fmt.Errorf("%s has %d neighbours (%s); pass -next-hop to choose",
			iface, len(found), strings.Join(ips, ", "))
	}
	mac, err := net.ParseMAC(found[0].mac)
	if err != nil {
		return nil, "", fmt.Errorf("neighbour %s: %w", found[0].ip, err)
	}
	return mac, found[0].ip, nil
}
