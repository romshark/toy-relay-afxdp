package key_test

import (
	"bytes"
	"testing"

	"github.com/romshark/toy-relay-afxdp/internal/key"
)

// TestParse tests the keys the three relays have to agree on: the rejections
// are relay-c/test.c's test_hex_decode list and relay-rs's key_parsing, each
// padded to a length that would otherwise pass.
func TestParse(t *testing.T) {
	for name, in := range map[string]string{
		"empty":            "",
		"not hex":          "zz",
		"odd length":       "abc",
		"too short":        "0f1e2d3c",
		"a leading +":      "+1223344556677889900aabbccddeeff",
		"a leading -":      "-1223344556677889900aabbccddeeff",
		"a leading space":  " 1223344556677889900aabbccddeeff",
		"a trailing space": "00112233445566778899aabbccddeef ",
		"a 0x prefix":      "0x112233445566778899aabbccddeeff",
		"a tab":            "00112233445566778899aabbccdd\tff",
		"15 bytes":         "00112233445566778899aabbccddee",
	} {
		if _, err := key.Parse(in); err == nil {
			t.Errorf("%s: accepted %q", name, in)
		}
	}
	for _, good := range []string{
		"0f1e2d3c4b5a69788796a5b4c3d2e1f0",
		"0F1E2D3C4B5A69788796A5B4C3D2E1F0",
	} {
		k, err := key.Parse(good)
		if err != nil {
			t.Fatalf("%s rejected: %v", good, err)
		}
		if len(k) != key.MinLen {
			t.Errorf("%s: decoded %d bytes, want %d", good, len(k), key.MinLen)
		}
	}
}

func TestResolveReadsEnv(t *testing.T) {
	t.Setenv(key.EnvVar, "0f1e2d3c4b5a69788796a5b4c3d2e1f0")
	k, err := key.Resolve()
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if want := []byte{0x0f, 0x1e, 0x2d, 0x3c}; !bytes.Equal(k[:4], want) {
		t.Errorf("got %x, want it to start %x", k[:4], want)
	}

	t.Setenv(key.EnvVar, "")
	if _, err := key.Resolve(); err == nil {
		t.Errorf("Resolve accepted an unset %s", key.EnvVar)
	}
}
