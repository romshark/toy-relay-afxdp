package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// nftTable names the rule owned and removed by this relay.
const nftTable = "go_afpacket"

// silenceKernel drops tapped UDP traffic at the raw-table hook. AF_PACKET still
// receives each frame, while the host stack sends no ICMP port-unreachable replies.
func silenceKernel(port uint16) error {
	rule := fmt.Sprintf(`table ip %s {
		chain prerouting {
			type filter hook prerouting priority raw; policy accept;
			udp dport %d counter drop
		}
	}`, nftTable, port)

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rule)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("install the kernel drop rule for udp/%d: %v: %s\n"+
			"pass -kernel-drop=false to run without it, and expect an ICMP "+
			"flood back at the sender", port, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// restoreKernel removes the relay's raw-table rule.
func restoreKernel() error {
	out, err := exec.Command("nft", "delete", "table", "ip", nftTable).CombinedOutput()
	if err != nil {
		return fmt.Errorf("remove the kernel drop rule: %w: %s",
			err, strings.TrimSpace(string(out)))
	}
	return nil
}
