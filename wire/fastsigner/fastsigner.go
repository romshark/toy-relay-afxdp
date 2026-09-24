package fastsigner

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/romshark/toy-relay-afxdp/wire"
)

// Signer computes HMAC-SHA256 by storing keyed compression states directly.
// It avoids crypto/hmac's hash.Hash state copies and finalization buffers:
// 934 instructions and 202 cycles per 66-byte packet in the relay, the
// difference between go_afxdp_zc and go_afxdp_ozc in perfstat.md
// (2026-09-23). Tests compare all supported packet lengths with crypto/hmac.
// Signer is not safe for concurrent use.
type Signer struct {
	inner, outer shaState // each after one block of key^ipad, key^opad
}

// shaState is the SHA-256 working state, and exactly what the assembly reads
// and writes: dig+0 in the vendored routines. Nothing may precede h.
type shaState struct {
	h [8]uint32
}

const shaBlock = 64

var initState = shaState{h: [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}}

// New returns a Signer with FIPS 198-1 keyed states precomputed for key.
func New(key []byte) *Signer {
	if len(key) > shaBlock {
		k := sha256.Sum256(key)
		key = k[:]
	}
	var ipad, opad [shaBlock]byte
	copy(ipad[:], key)
	copy(opad[:], key)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	s := &Signer{inner: initState, outer: initState}
	block(&s.inner, ipad[:])
	block(&s.outer, opad[:])
	return s
}

// Backend names the compression routine this build and CPU use,
// for a relay's banner: "SHA-NI", "AVX2" or "generic".
func Backend() string {
	switch {
	case useSHANI:
		return "SHA-NI"
	case useAVX2:
		return "AVX2"
	}
	return "generic"
}

// mac returns HMAC-SHA256(key, msg) as eight big-endian words.
func (s *Signer) mac(msg []byte) [8]uint32 {
	// Inner: the whole blocks of the message straight from the packet,
	// then the remainder padded with 0x80, zeros and the bit length of everything
	// the inner hash has seen, which is one key block plus the message.
	st := s.inner
	n := len(msg) &^ (shaBlock - 1)
	if n > 0 {
		block(&st, msg[:n])
	}
	rest := msg[n:]
	var tail [2 * shaBlock]byte
	copy(tail[:], rest)
	tail[len(rest)] = 0x80
	tl := shaBlock
	if len(rest) >= shaBlock-8 {
		tl = 2 * shaBlock
	}
	binary.BigEndian.PutUint64(tail[tl-8:], uint64(shaBlock+len(msg))*8)
	block(&st, tail[:tl])

	// Outer: the inner digest, which always pads to exactly one block.
	var ob [shaBlock]byte
	for i, v := range st.h {
		binary.BigEndian.PutUint32(ob[i*4:], v)
	}
	ob[sha256.Size] = 0x80
	binary.BigEndian.PutUint64(ob[shaBlock-8:], (shaBlock+sha256.Size)*8)
	ot := s.outer
	block(&ot, ob[:])
	return ot.h
}

// Sign writes the MAC of b[wire.MACLen:] into b[:wire.MACLen].
func (s *Signer) Sign(b []byte) {
	h := s.mac(b[wire.MACLen:])
	for i := range wire.MACLen / 4 {
		binary.BigEndian.PutUint32(b[i*4:], h[i])
	}
}

// Verify reports whether the MAC in b[:wire.MACLen] is correct.
// The comparison is constant time: four words XORed and ORed, no branch on the bytes.
func (s *Signer) Verify(b []byte) bool {
	if len(b) < wire.HeaderLen {
		return false
	}
	h := s.mac(b[wire.MACLen:])
	d := (binary.BigEndian.Uint32(b[0:4]) ^ h[0]) |
		(binary.BigEndian.Uint32(b[4:8]) ^ h[1]) |
		(binary.BigEndian.Uint32(b[8:12]) ^ h[2]) |
		(binary.BigEndian.Uint32(b[12:16]) ^ h[3])
	return d == 0
}
