package key

import (
	"encoding/hex"
	"fmt"
	"os"
)

const EnvVar = "WIRE_KEY"

// MinLen is the shortest key Parse accepts.
const MinLen = 16

// Resolve reads the key from [EnvVar].
func Resolve() ([]byte, error) {
	return Parse(os.Getenv(EnvVar))
}

// Parse decodes and checks a hex-encoded key.
func Parse(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("no MAC key: set %s", EnvVar)
	}
	k, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("MAC key is not hex: %w", err)
	}
	if len(k) < MinLen {
		return nil, fmt.Errorf("MAC key is %d bytes, want at least %d", len(k), MinLen)
	}
	return k, nil
}
