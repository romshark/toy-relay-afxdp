//go:build !purego

package fastsigner

import (
	"bytes"
	"testing"

	"github.com/romshark/toy-relay-afxdp/wire"
)

// TestEveryBackendAgreesWithCryptoHMAC tests the whole signer against
// crypto/hmac through each compression backend in turn, at every payload
// length the format allows. The MAC covers the payload plus 8 header bytes,
// so this crosses SHA-256's padding split (payload 47 and 48) and every block
// boundary (payload 55 and 56, then every 64) under each backend. On amd64
// the generic path is never taken unless the CPU lacks the instructions, so
// it's forced here.
func TestEveryBackendAgreesWithCryptoHMAC(t *testing.T) {
	shani, avx2 := useSHANI, useAVX2
	t.Cleanup(func() { useSHANI, useAVX2 = shani, avx2 })
	for _, tc := range []struct {
		name        string
		shani, avx2 bool
	}{
		{"SHA-NI", shani, avx2},
		{"AVX2", false, avx2},
		{"generic", false, false},
	} {
		useSHANI, useAVX2 = tc.shani, tc.avx2
		if Backend() != tc.name {
			t.Logf("%s not available on this CPU; %s used instead", tc.name, Backend())
		}
		std := wire.NewSigner(testKey)
		fast := New(testKey)
		for n := range wire.MaxPayload + 1 {
			pkt := mkPacket(n)
			want := append([]byte(nil), pkt...)
			std.Sign(want)
			fast.Sign(pkt)
			if !bytes.Equal(want[:wire.MACLen], pkt[:wire.MACLen]) {
				t.Fatalf("%s, payload %d: %x, want %x",
					Backend(), n, pkt[:wire.MACLen], want[:wire.MACLen])
			}
		}
	}
}
