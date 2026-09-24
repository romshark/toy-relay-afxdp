package xdprelay

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// SteerRSS points the whole receive-side hash at queue 0 and returns a
// function that restores the even spread. AF_XDP redirects by receive-queue
// index, so a one-socket relay that left the table alone would see only its
// queue's share of the traffic; the kernel socket relays need no steering.
//
// It refuses a table that is not the even spread `ethtool -X equal N` writes
// over the device's N receive rings. That is the only table `ethtool -X` can
// write back, and relay-c and relay-rs refuse the same tables, so the three
// agree on what they touch and leave it as they found it.
func SteerRSS(iface string) (restore func() error, err error) {
	out, err := exec.Command("ethtool", "-x", iface).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("read the RSS table of %s: %w: %s",
			iface, err, strings.TrimSpace(string(out)))
	}
	n, table, err := parseRSSTable(string(out))
	if err != nil {
		return nil, fmt.Errorf("`ethtool -x %s`: %w", iface, err)
	}
	if !evenSpread(table, n) {
		return nil, fmt.Errorf("the RSS table of %s is not the even spread over its %d "+
			"receive rings, which is the one table `ethtool -X` can put back; "+
			"pass -rss=false and steer it yourself", iface, n)
	}
	if err := ethtool("-X", iface, "equal", "1"); err != nil {
		return nil, err
	}
	return func() error { return ethtool("-X", iface, "equal", strconv.Itoa(n)) }, nil
}

// parseRSSTable reads `ethtool -x` output: the receive ring count from the
// heading, and the table from the "<index>: <queue> ..." rows before the
// hash key.
func parseRSSTable(out string) (rings int, table []int, err error) {
	for line := range strings.Lines(out) {
		if strings.HasPrefix(line, "RSS hash key") {
			break
		}
		// "RX flow hash indirection table for bottom_1 with 24 RX ring(s):"
		if _, rest, ok := strings.Cut(line, " with "); ok && rings == 0 {
			n, _, _ := strings.Cut(rest, " ")
			if rings, err = strconv.Atoi(n); err != nil {
				return 0, nil, fmt.Errorf("ring count %q: %w", n, err)
			}
			continue
		}
		index, queues, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if _, err := strconv.Atoi(strings.TrimSpace(index)); err != nil {
			continue
		}
		for _, f := range strings.Fields(queues) {
			q, err := strconv.Atoi(f)
			if err != nil {
				return 0, nil, fmt.Errorf("table entry %q: %w", f, err)
			}
			table = append(table, q)
		}
	}
	if rings == 0 || len(table) == 0 {
		return 0, nil, fmt.Errorf("no ring count or no table in %q", out)
	}
	return rings, table, nil
}

// evenSpread reports whether table is what `ethtool -X equal rings` writes:
// entry i is queue i % rings.
func evenSpread(table []int, rings int) bool {
	if rings <= 0 || len(table) == 0 {
		return false
	}
	for i, q := range table {
		if q != i%rings {
			return false
		}
	}
	return true
}

func ethtool(args ...string) error {
	out, err := exec.Command("ethtool", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ethtool %s: %w: %s",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
