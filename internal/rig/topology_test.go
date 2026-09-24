package rig

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestConstantsMatchTopologyScript tests that Go code and the setup scripts
// describe the same namespaces, interfaces, addresses, and ports.
func TestConstantsMatchTopologyScript(t *testing.T) {
	path := filepath.Join("..", "..", "scripts", "topology.sh")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	sh := map[string]string{}
	for line := range strings.Lines(string(b)) {
		name, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.ContainsAny(name, " \t#") {
			continue
		}
		// Addresses in the script carry a prefix length; the constants do not.
		sh[name] = strings.TrimSpace(strings.Split(value, "/")[0])
	}
	if len(sh) == 0 {
		t.Fatalf("parsed no assignments out of %s", path)
	}

	for _, c := range []struct {
		shell string
		got   string
	}{
		{"NS_GEN", NSGen},
		{"NS_DUT", NSDut},
		{"NS_SINK", NSSink},
		{"GEN_IF", GenIface},
		{"GEN_IP", GenAddr},
		{"GEN_MAC", GenMAC},
		{"DUT_IN_IF", DutInIface},
		{"DUT_IN_IP", DutInAddr},
		{"DUT_IN_MAC", DutInMAC},
		{"DUT_OUT_IF", DutOutIface},
		{"DUT_OUT_IP", DutOutAddr},
		{"SINK_IF", SinkIface},
		{"SINK_IP", SinkAddr},
		{"SINK_IP2", SinkAddr2},
	} {
		want, ok := sh[c.shell]
		if !ok {
			t.Errorf("%s is not set in topology.sh", c.shell)
			continue
		}
		if c.got != want {
			t.Errorf("%s: this package says %q, topology.sh says %q", c.shell, c.got, want)
		}
	}

	for _, c := range []struct {
		shell string
		got   int
	}{
		{"DUT_PORT", DutPort},
		{"SINK_PORT", SinkPort},
	} {
		if want := sh[c.shell]; want != strconv.Itoa(c.got) {
			t.Errorf("%s: this package says %d, topology.sh says %q", c.shell, c.got, want)
		}
	}
}
