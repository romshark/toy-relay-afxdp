package loadgen

import (
	"fmt"
	"strings"
	"time"
)

// reporter calculates frame and wire rates. Wire rate adds preamble,
// FCS, and interpacket gap because software byte counters omit them.
type reporter struct {
	cs           []*counters
	firstQueue   int // the NIC queue cs[0] sends on; the rest follow in order
	wireOverhead int
	start        time.Time

	lastAt    time.Time
	lastPkts  uint64
	lastBytes uint64
}

func newReporter(cs []*counters, firstQueue, wireOverhead int, start time.Time) *reporter {
	return &reporter{
		cs: cs, firstQueue: firstQueue, wireOverhead: wireOverhead, start: start, lastAt: start,
	}
}

func (r *reporter) totals() (pkts, done, bytes, starved, sleeps uint64) {
	for _, c := range r.cs {
		pkts += c.packets.Load()
		done += c.completed.Load()
		bytes += c.bytes.Load()
		starved += c.starved.Load()
		sleeps += c.sleeps.Load()
	}
	return
}

func (r *reporter) progress() {
	pkts, _, bytes, _, _ := r.totals()
	now := time.Now()
	dt := now.Sub(r.lastAt).Seconds()
	if dt <= 0 {
		return
	}
	dp := pkts - r.lastPkts
	db := bytes - r.lastBytes
	r.lastAt, r.lastPkts, r.lastBytes = now, pkts, bytes

	pps := float64(dp) / dt
	wireBits := float64(db+dp*uint64(r.wireOverhead)) * 8 / dt
	fmt.Printf("[%6.1fs] %s pps  %s wire  %s frame  %d packets total\n",
		now.Sub(r.start).Seconds(),
		si(pps),
		bitrate(wireBits),
		bitrate(float64(db)*8/dt),
		pkts)
}

func (r *reporter) summary(elapsed time.Duration) {
	pkts, done, bytes, starved, sleeps := r.totals()
	s := elapsed.Seconds()
	if s <= 0 {
		return
	}
	wireBytes := bytes + pkts*uint64(r.wireOverhead)
	fmt.Printf("  %d packets, %d frame bytes in %s\n",
		pkts, bytes, elapsed.Round(time.Millisecond))
	// Submitted and completed should agree once the ring has drained. When
	// they don't, the difference is descriptors the kernel accepted and had
	// not sent at shutdown. The rates below count what was submitted, so the
	// warning says by how much they may overstate what went on the wire.
	if done != pkts {
		fmt.Printf("  warning: %d of %d descriptors never completed (%.4f%%): "+
			"in-flight at shutdown, or the link went down\n",
			pkts-done, pkts, float64(pkts-done)*100/float64(pkts))
	}
	fmt.Printf("  %s pps, %s on the wire, %s in frames\n",
		si(float64(pkts)/s), bitrate(float64(wireBytes)*8/s), bitrate(float64(bytes)*8/s))
	if pkts > 0 {
		// FlushTx does not expose its TX wakeup count; measure sendto with perf.
		fmt.Printf("  %.1f B mean frame, %s batches starved of frames or ring space, "+
			"%s pacing sleeps\n",
			float64(bytes)/float64(pkts), si(float64(starved)), si(float64(sleeps)))
	}
	if len(r.cs) > 1 {
		var parts []string
		for i, c := range r.cs {
			parts = append(
				parts,
				fmt.Sprintf("q%d=%s", r.firstQueue+i, si(float64(c.packets.Load())/s)),
			)
		}
		fmt.Printf("  per queue: %s\n", strings.Join(parts, " "))
	}
}

// si formats a count with a metric suffix: 1.23 G, 4.56 M, 7.89 k. The
// generator reaches G, which relaystats' si leaves out so that a relay's
// lines match relay-c's and relay-rs's.
func si(v float64) string {
	switch {
	case v >= 1e9:
		return fmt.Sprintf("%.2f G", v/1e9)
	case v >= 1e6:
		return fmt.Sprintf("%.2f M", v/1e6)
	case v >= 1e3:
		return fmt.Sprintf("%.2f k", v/1e3)
	default:
		return fmt.Sprintf("%.0f  ", v)
	}
}

func bitrate(bitsPerSec float64) string {
	switch {
	case bitsPerSec >= 1e9:
		return fmt.Sprintf("%.3f Gbit/s", bitsPerSec/1e9)
	case bitsPerSec >= 1e6:
		return fmt.Sprintf("%.1f Mbit/s", bitsPerSec/1e6)
	default:
		return fmt.Sprintf("%.0f kbit/s", bitsPerSec/1e3)
	}
}

// hexdump prints a frame in hexdump -C's layout, an offset, sixteen bytes and
// their printable characters to a line, so that -dry-run output can be
// checked against a capture byte for byte.
func hexdump(b []byte) string {
	var sb strings.Builder
	for i := 0; i < len(b); i += 16 {
		end := min(i+16, len(b))
		fmt.Fprintf(&sb, "  %04x  ", i)
		for j := i; j < i+16; j++ {
			if j < end {
				fmt.Fprintf(&sb, "%02x ", b[j])
			} else {
				sb.WriteString("   ")
			}
			if j%16 == 7 {
				sb.WriteByte(' ')
			}
		}
		sb.WriteString(" ")
		for j := i; j < end; j++ {
			if b[j] >= 0x20 && b[j] < 0x7f {
				sb.WriteByte(b[j])
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}
