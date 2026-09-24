package rig

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	NSGen  = "gen"
	NSDut  = "dut"
	NSSink = "sink"
)

const (
	GenIface = "top_1"
	GenAddr  = "10.0.1.1"
	// GenMAC and DutInMAC are the two ends of the generator's cable, which
	// the generator writes into every frame it builds.
	GenMAC = "58:a2:e1:04:a9:da"

	// The device under test: the relay runs here, taking packets in on one
	// port and putting them out the other.
	DutInIface  = "bottom_1"
	DutInAddr   = "10.0.1.2"
	DutInMAC    = "58:a2:e1:04:a9:ba"
	DutOutIface = "bottom_2"
	DutOutAddr  = "10.0.2.1"

	SinkIface = "center_2"
	SinkAddr  = "10.0.2.2"

	// SinkAddr2 is a second address on SinkIface, used by the acceptance
	// suite alone: a relay that reads the destination address out of each
	// packet reaches it, one that sends everything to a configured address
	// does not. No measurement sends to it, and the dut has no static
	// neighbour entry for it, because the frames go to the same MAC either
	// way.
	SinkAddr2 = "10.0.2.3"

	DutPort  = 40000
	SinkPort = 40001
)

// DutListen and DutEgress are what an implementation is told to bind.
var (
	DutListen = fmt.Sprintf("%s:%d", DutInAddr, DutPort)
	DutEgress = DutOutAddr + ":0"
)

// NetnsPath is the handle `ip netns` creates for a namespace.
func NetnsPath(ns string) string { return "/var/run/netns/" + ns }

// Available reports whether the rig is usable from this process.
func Available() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("needs root for setns and `ip netns exec`")
	}
	for _, ns := range []string{NSGen, NSDut, NSSink} {
		if _, err := os.Stat(NetnsPath(ns)); err != nil {
			return fmt.Errorf("namespace %q is missing; run scripts/setup-net.sh", ns)
		}
	}
	return nil
}

// Command builds a command that runs in a namespace.
func Command(ns string, name string, args ...string) *exec.Cmd {
	return exec.Command("ip", append([]string{"netns", "exec", ns, name}, args...)...)
}

// Counters is a snapshot of one port's hardware counters.
//
// These are the _phy counters: what the MAC put on or took off the medium,
// before any driver, stack, XDP program or firewall rule gets a say.
// They are the ground truth a userspace counter has to be checked against.
type Counters struct {
	TxPackets, TxBytes uint64
	RxPackets, RxBytes uint64
	RxDiscards         uint64
}

// Sub returns c minus prev, field by field.
func (c Counters) Sub(prev Counters) Counters {
	return Counters{
		TxPackets:  c.TxPackets - prev.TxPackets,
		TxBytes:    c.TxBytes - prev.TxBytes,
		RxPackets:  c.RxPackets - prev.RxPackets,
		RxBytes:    c.RxBytes - prev.RxBytes,
		RxDiscards: c.RxDiscards - prev.RxDiscards,
	}
}

// ReadCounters runs ethtool -S in a namespace and picks out the _phy counters.
func ReadCounters(ns, iface string) (Counters, error) {
	out, err := Command(ns, "ethtool", "-S", iface).Output()
	if err != nil {
		return Counters{}, fmt.Errorf("ethtool -S %s in %s: %w", iface, ns, err)
	}
	var c Counters
	fields := map[string]*uint64{
		"tx_packets_phy":  &c.TxPackets,
		"tx_bytes_phy":    &c.TxBytes,
		"rx_packets_phy":  &c.RxPackets,
		"rx_bytes_phy":    &c.RxBytes,
		"rx_discards_phy": &c.RxDiscards,
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		name, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok {
			continue
		}
		dst, want := fields[name]
		if !want {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		if err != nil {
			continue
		}
		*dst = n
	}
	return c, sc.Err()
}

// UDPStats is the kernel's UDP MIB for one namespace.
//
// RcvbufErrors is the interesting one: a socket that cannot keep up has its
// backlog dropped in udp_queue_rcv_skb, which bumps this counter and returns
// success to the sender. The application is never told, and reports a clean
// 100% forwarding rate on a fraction of the offered load.
type UDPStats struct {
	InDatagrams  uint64
	OutDatagrams uint64
	InErrors     uint64
	RcvbufErrors uint64
	SndbufErrors uint64
}

// Sub returns s minus prev, field by field.
func (s UDPStats) Sub(prev UDPStats) UDPStats {
	return UDPStats{
		InDatagrams:  s.InDatagrams - prev.InDatagrams,
		OutDatagrams: s.OutDatagrams - prev.OutDatagrams,
		InErrors:     s.InErrors - prev.InErrors,
		RcvbufErrors: s.RcvbufErrors - prev.RcvbufErrors,
		SndbufErrors: s.SndbufErrors - prev.SndbufErrors,
	}
}

// ReadUDPStats parses /proc/net/snmp inside a namespace.
func ReadUDPStats(ns string) (UDPStats, error) {
	out, err := Command(ns, "cat", "/proc/net/snmp").Output()
	if err != nil {
		return UDPStats{}, fmt.Errorf("read /proc/net/snmp in %s: %w", ns, err)
	}
	// The file pairs a header line of names with a value line, per protocol.
	var names []string
	for line := range strings.Lines(string(out)) {
		if !strings.HasPrefix(line, "Udp:") {
			continue
		}
		f := strings.Fields(strings.TrimSpace(line))[1:]
		if names == nil {
			names = f
			continue
		}
		var s UDPStats
		dst := map[string]*uint64{
			"InDatagrams":  &s.InDatagrams,
			"OutDatagrams": &s.OutDatagrams,
			"InErrors":     &s.InErrors,
			"RcvbufErrors": &s.RcvbufErrors,
			"SndbufErrors": &s.SndbufErrors,
		}
		for i, name := range names {
			p, want := dst[name]
			if !want || i >= len(f) {
				continue
			}
			if n, err := strconv.ParseUint(f[i], 10, 64); err == nil {
				*p = n
			}
		}
		return s, nil
	}
	return UDPStats{}, fmt.Errorf("no Udp: line in /proc/net/snmp for namespace %s", ns)
}
