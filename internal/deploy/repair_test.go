package deploy

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestKernelDropTableMatchesRelay tests that [RepairRig] deletes the table
// cmd/go_afpacket installs.
func TestKernelDropTableMatchesRelay(t *testing.T) {
	const path = "../../cmd/go_afpacket/kernel.go"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	want := fmt.Sprintf("const nftTable = %q", KernelDropTable)
	if !strings.Contains(string(b), want) {
		t.Errorf("%s does not declare `%s`, and RepairRig deletes table ip %q "+
			"to repair the dut after an unclean stop", path, want, KernelDropTable)
	}
}
