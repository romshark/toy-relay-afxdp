package deploy

import (
	"fmt"
	"strings"

	"github.com/romshark/toy-relay-afxdp/internal/rig"
)

// KernelDropTable is the nftables table cmd/go_afpacket installs in the dut
// namespace to keep the kernel's IP stack off the frames it reads. The name
// is that relay's nftTable, which a main package cannot export, so
// TestKernelDropTableMatchesRelay holds the two together.
const KernelDropTable = "go_afpacket"

// RepairRig puts back the dut state a relay changes and restores only on a
// clean exit: the ingress NIC's RSS table and the go_afpacket drop table.
// Call it after a relay was killed or exited with an error. XDP links and
// AF_XDP sockets close with the process and need no repair.
func RepairRig() error {
	// The RSS table outlives the process that collapsed it. Ask the driver
	// for its default spread.
	args := []string{"-X", rig.DutInIface, "default"}
	if out, err := rig.Command(
		rig.NSDut, "ethtool", args...,
	).CombinedOutput(); err != nil {
		return fmt.Errorf("ethtool %s: %w: %s",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}

	// Create, then delete, so the script succeeds whether the table exists.
	nft := rig.Command(rig.NSDut, "nft", "-f", "-")
	nft.Stdin = strings.NewReader(
		fmt.Sprintf("table ip %[1]s {}\ndelete table ip %[1]s\n", KernelDropTable))
	if out, err := nft.CombinedOutput(); err != nil {
		return fmt.Errorf("nft delete table ip %s: %w: %s",
			KernelDropTable, err, strings.TrimSpace(string(out)))
	}
	return nil
}
