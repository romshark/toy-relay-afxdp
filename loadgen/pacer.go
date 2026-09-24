package loadgen

import (
	"time"

	"golang.org/x/sys/unix"
)

// pacer is a per-sender token bucket measured in bits.
// It sleeps between bursts instead of consuming a core while rate-limited.
// It is not safe for concurrent use.
type pacer struct {
	unlimited bool

	bitsPerSec int64
	burst      int64 // token ceiling, in bits: one burst window's worth
	maxDelta   int64 // ns of credit granted per refill; overflow guard only
	sleep      time.Duration

	tokens int64
	last   int64 // nanotime of the last refill
}

// Pacing constants bound burst credit and sleep duration.
const (
	// The bucket must hold the credit accumulated during one sleep.
	minPaceBurst = 200 * time.Microsecond

	// Avoid syscall-dominated sleeps and stale clock samples.
	sleepFloor = 40 * time.Microsecond
	sleepCeil  = 2 * time.Millisecond
)

// newPacer returns a bucket for bitsPerSec, allowing bursts of up to one
// window's worth of traffic. A non-positive rate means unlimited.
func newPacer(bitsPerSec int64, window time.Duration) *pacer {
	if bitsPerSec <= 0 {
		return &pacer{unlimited: true}
	}
	if window < minPaceBurst {
		window = minPaceBurst
	}
	// In floating point: 25 Gbit/s times a 400 ms window in nanoseconds is
	// 1e19, past int64, and a negative burst would clamp to one frame.
	burst := int64(float64(bitsPerSec) * window.Seconds())
	// Low rates still need enough credit for one MTU frame.
	if lo := int64(1600 * 8); burst < lo {
		burst = lo
	}

	// Bound delta*bitsPerSec without discarding credit from normal sleeps.
	maxDelta := int64(100 * time.Millisecond)
	if lim := int64(1) << 62 / bitsPerSec; maxDelta > lim {
		maxDelta = lim
	}

	// Refill four times per burst window to avoid saturating the bucket.
	sleep := window / 4
	sleep = min(max(sleep, sleepFloor), sleepCeil)

	return &pacer{
		bitsPerSec: bitsPerSec,
		burst:      burst,
		maxDelta:   maxDelta,
		sleep:      sleep,
		last:       nanotime(),
		tokens:     burst,
	}
}

// refill credits the bucket for the time since the last call.
func (p *pacer) refill() {
	now := nanotime()
	delta := now - p.last
	if delta <= 0 {
		return
	}
	p.last = now
	if delta > p.maxDelta {
		delta = p.maxDelta
	}
	p.tokens += delta * p.bitsPerSec / int64(time.Second)
	// The ceiling, not the refill clamp, is what stops an idle sender from
	// banking seconds of budget and then bursting at line rate.
	if p.tokens > p.burst {
		p.tokens = p.burst
	}
}

// take spends cost bits when available. The send loop refills once per batch
// because it learns packet sizes only after borrowing their frames.
func (p *pacer) take(cost uint32) bool {
	if int64(cost) > p.tokens {
		return false
	}
	p.tokens -= int64(cost)
	return true
}

// wait calls nanosleep(2) directly because sub-millisecond time.Sleep calls
// round to about 1.08 ms on the benchmark rig. Each sender owns its pinned
// thread, so blocking it holds up nothing else.
func (p *pacer) wait() {
	ts := unix.NsecToTimespec(int64(p.sleep))
	// EINTR is an early wakeup; the caller re-checks the budget anyway.
	_ = unix.Nanosleep(&ts, nil)
}
