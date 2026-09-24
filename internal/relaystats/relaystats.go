package relaystats

import (
	"fmt"
	"sync/atomic"
	"syscall"
	"time"
)

// Local holds counters owned by one forwarding goroutine. [Stats.Tick]
// publishes them periodically without per-packet atomics.
type Local struct {
	// RxBytes and TxBytes count socket payloads or whole NIC frames. Use NIC
	// counters for comparisons between implementations.
	RxPackets, RxBytes uint64
	TxPackets, TxBytes uint64

	// Oversize separates reassembled or truncated packets from other malformed
	// input.
	Malformed uint64
	Oversize  uint64
	BadMAC    uint64
	TxErrors  uint64

	// Filtered counts frames rejected before wire parsing. Socket relays leave
	// it at zero because the kernel demultiplexes their input.
	Filtered uint64

	// next is the RxPackets value at which Tick publishes again. A threshold
	// rather than a modulus because a ring-based relay counts in batches: it
	// moves RxPackets in jumps, and jumps step over any fixed remainder.
	next uint64
}

// PublishInterval limits publication cost while keeping reports current.
const PublishInterval = 64

// Stats is what the reporting goroutine reads: the same counters, published.
// The zero value is ready to use.
type Stats struct {
	rxPackets, rxBytes atomic.Uint64
	txPackets, txBytes atomic.Uint64
	malformed          atomic.Uint64
	oversize           atomic.Uint64
	badMAC             atomic.Uint64
	txErrors           atomic.Uint64
	filtered           atomic.Uint64
}

// Publish copies c into s. Call it on the way out of the forwarding loop, so
// the summary does not lose the last partial interval.
//
// Kept out of line so that [Stats.Tick], which is on the hot path, stays
// within the inlining budget: nine atomic stores do not fit inside it.
//
//go:noinline
func (s *Stats) Publish(c *Local) {
	s.rxPackets.Store(c.RxPackets)
	s.rxBytes.Store(c.RxBytes)
	s.txPackets.Store(c.TxPackets)
	s.txBytes.Store(c.TxBytes)
	s.malformed.Store(c.Malformed)
	s.oversize.Store(c.Oversize)
	s.badMAC.Store(c.BadMAC)
	s.txErrors.Store(c.TxErrors)
	s.filtered.Store(c.Filtered)
}

// Tick publishes c after each [PublishInterval] threshold. Thresholds work for
// callers that increment RxPackets by one packet or by a batch.
func (s *Stats) Tick(c *Local) {
	if c.RxPackets >= c.next {
		c.next = c.RxPackets + PublishInterval
		s.Publish(c)
	}
}

// Report prints a progress line every interval until stop is closed.
func (s *Stats) Report(every time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	start := time.Now()
	last := start
	var lastRx, lastTx, lastBytes uint64
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			dt := now.Sub(last).Seconds()
			last = now
			rx, tx, by := s.rxPackets.Load(), s.txPackets.Load(), s.rxBytes.Load()
			drx, dtx, dby := rx-lastRx, tx-lastTx, by-lastBytes
			lastRx, lastTx, lastBytes = rx, tx, by
			if dt <= 0 {
				continue
			}
			fmt.Printf("[%6.1fs] in %s pps  out %s pps  %.3f Gbit/s in  %d rx total\n",
				now.Sub(start).Seconds(), si(float64(drx)/dt), si(float64(dtx)/dt),
				float64(dby)*8/dt/1e9, rx)
		}
	}
}

// Summary prints run totals and nonzero error counters.
func (s *Stats) Summary(elapsed time.Duration) {
	secs := elapsed.Seconds()
	if secs <= 0 {
		return
	}
	rx, tx := s.rxPackets.Load(), s.txPackets.Load()
	fmt.Printf("\n  received %d, forwarded %d in %s\n", rx, tx, elapsed.Round(time.Millisecond))
	fmt.Printf("  %s pps in, %s pps out, %.3f Gbit/s in\n",
		si(float64(rx)/secs), si(float64(tx)/secs), float64(s.rxBytes.Load())*8/secs/1e9)

	// CPU rather than wall time per packet: a rate-limited run spends most of
	// its wall time blocked, so wall time would measure how hard the relay was
	// asked to work. This is comparable across implementations and offered loads.
	if cpu, err := CPUTime(); err == nil && rx > 0 {
		fmt.Printf("  %.0f ns of CPU per packet "+
			"(%.2fs CPU over %s wall, %.0f%% of one core)\n",
			float64(cpu)/float64(rx), cpu.Seconds(),
			elapsed.Round(time.Millisecond),
			cpu.Seconds()/secs*100)
	}
	for _, e := range []struct {
		label string
		v     uint64
	}{
		{"not addressed to this relay", s.filtered.Load()},
		{"malformed", s.malformed.Load()},
		{"oversized (could only have arrived fragmented)", s.oversize.Load()},
		{"MAC failures", s.badMAC.Load()},
		{"send errors", s.txErrors.Load()},
	} {
		if e.v > 0 {
			fmt.Printf("  %s: %d\n", e.label, e.v)
		}
	}
}

// Totals returns the published counters.
func (s *Stats) Totals() Local {
	return Local{
		RxPackets: s.rxPackets.Load(),
		RxBytes:   s.rxBytes.Load(),
		TxPackets: s.txPackets.Load(),
		TxBytes:   s.txBytes.Load(),
		Malformed: s.malformed.Load(),
		Oversize:  s.oversize.Load(),
		BadMAC:    s.badMAC.Load(),
		TxErrors:  s.txErrors.Load(),
		Filtered:  s.filtered.Load(),
	}
}

// CPUTime is the process's own user plus system time.
func CPUTime() (time.Duration, error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, err
	}
	tv := func(t syscall.Timeval) time.Duration {
		return time.Duration(t.Sec)*time.Second + time.Duration(t.Usec)*time.Microsecond
	}
	return tv(ru.Utime) + tv(ru.Stime), nil
}

// si formats a count as relay-c's and relay-rs's si do, trailing spaces
// included, so the three relays' progress lines line up the same way.
func si(v float64) string {
	switch {
	case v >= 1e6:
		return fmt.Sprintf("%.2f M", v/1e6)
	case v >= 1e3:
		return fmt.Sprintf("%.2f k", v/1e3)
	default:
		return fmt.Sprintf("%.0f  ", v)
	}
}
