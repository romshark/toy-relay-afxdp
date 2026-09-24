package xdprelay

import (
	"strings"
	"testing"
)

// ethtoolX is `ethtool -x` as this rig's mlx5 prints it, cut to 16 entries.
const ethtoolX = `
RX flow hash indirection table for bottom_1 with 4 RX ring(s):
    0:      0     1     2     3     0     1     2     3
    8:      0     1     2     3     0     1     2     3
RSS hash key:
12:32:56:fc:e0:6a:28:b5
RSS hash function:
    toeplitz: on
`

// TestParseRSSTable tests that the ring count and every table entry are read,
// and nothing after the hash key heading.
func TestParseRSSTable(t *testing.T) {
	rings, table, err := parseRSSTable(ethtoolX)
	if err != nil {
		t.Fatal(err)
	}
	if rings != 4 || len(table) != 16 {
		t.Fatalf("got %d rings and %d entries, want 4 and 16", rings, len(table))
	}
	if _, _, err := parseRSSTable("nothing here"); err == nil {
		t.Error("output with no table parsed")
	}
}

// TestEvenSpread tests which tables SteerRSS agrees to collapse.
func TestEvenSpread(t *testing.T) {
	for name, tc := range map[string]struct {
		out   string
		rings int
		want  bool
	}{
		"even spread":         {ethtoolX, 4, true},
		"spread over too few": {ethtoolX, 2, false},
		"collapsed": {
			strings.ReplaceAll(ethtoolX, "0     1     2     3", "0     0     0     0"), 4, false,
		},
	} {
		_, table, err := parseRSSTable(tc.out)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := evenSpread(table, tc.rings); got != tc.want {
			t.Errorf("%s: evenSpread = %v, want %v", name, got, tc.want)
		}
	}
	if evenSpread(nil, 4) {
		t.Error("an empty table counts as an even spread")
	}
}
