package wire

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
)

const (
	MACLen    = 16 // truncated HMAC-SHA256
	HeaderLen = 24 // MAC + destination + version + reserved
	Version   = 1

	offsetDstIP    = 16
	offsetDstPort  = 20
	offsetVersion  = 22
	offsetReserved = 23
)

// MaxPacket is the largest packet this format allows:
// one unfragmented IPv4 UDP datagram at a 1500-byte MTU, 1500 - 20 - 8.
// Relay must drop packets that exceed this length.
const MaxPacket = 1472

// MaxPayload is the largest payload a packet can carry.
const MaxPayload = MaxPacket - HeaderLen

var (
	ErrShort    = errors.New("wire: packet shorter than header")
	ErrTooLong  = errors.New("wire: packet longer than MaxPacket")
	ErrVersion  = errors.New("wire: unsupported version")
	ErrReserved = errors.New("wire: reserved byte is not zero")
)

// Header is the decoded form of the fixed part of a packet.
type Header struct {
	DstIP   [4]byte
	DstPort uint16
	Version uint8

	// The header's last byte is reserved and must be zero.
	// It has no field here because nothing reads it.
}

// PutHeader writes h into the first HeaderLen bytes of b,
// leaving the MAC untouched and the reserved byte zero.
func PutHeader(b []byte, h Header) {
	_ = b[HeaderLen-1]
	copy(b[offsetDstIP:], h.DstIP[:])
	binary.BigEndian.PutUint16(b[offsetDstPort:], h.DstPort)
	b[offsetVersion] = h.Version
	b[offsetReserved] = 0
}

// ParseHeader decodes and validates the fixed header. It does not check the MAC.
// It rejects anything the format disallows, including a packet over [MaxPacket].
func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderLen {
		return Header{}, ErrShort
	}
	if len(b) > MaxPacket {
		return Header{}, ErrTooLong
	}
	if b[offsetVersion] != Version {
		return Header{}, ErrVersion
	}
	if b[offsetReserved] != 0 {
		return Header{}, ErrReserved
	}
	var h Header
	copy(h.DstIP[:], b[offsetDstIP:offsetDstIP+4])
	h.DstPort = binary.BigEndian.Uint16(b[offsetDstPort:])
	h.Version = b[offsetVersion]
	return h, nil
}

// Payload returns the payload of a packet. The result aliases b.
func Payload(b []byte) []byte {
	if len(b) < HeaderLen {
		return nil
	}
	return b[HeaderLen:]
}

// Signer is a reusable, allocation-free MAC engine for a single goroutine.
//
// Not safe for concurrent use. Give every dataplane worker its own instance.
type Signer struct {
	h   hash.Hash
	sum [sha256.Size]byte
}

// NewSigner returns a Signer bound to key.
func NewSigner(key []byte) *Signer {
	return &Signer{h: hmac.New(sha256.New, key)}
}

// Sign writes the MAC of b[MACLen:] into b[:MACLen].
func (s *Signer) Sign(b []byte) {
	s.mac(b[MACLen:])
	copy(b[:MACLen], s.sum[:])
}

// Verify reports whether the MAC in b[:MACLen] is correct.
// The comparison is constant time.
func (s *Signer) Verify(b []byte) bool {
	if len(b) < HeaderLen {
		return false
	}
	s.mac(b[MACLen:])
	return hmac.Equal(s.sum[:MACLen], b[:MACLen])
}

func (s *Signer) mac(msg []byte) {
	s.h.Reset()
	s.h.Write(msg)
	s.h.Sum(s.sum[:0])
}
