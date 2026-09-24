package loadgen

import (
	"testing"
	"time"
)

// drive runs the bucket the way the send loop does, refilling once per batch
// and taking per packet, and returns the bits it released.
func drive(p *pacer, cost uint32, batch int, runFor time.Duration) (bits int64, elapsed float64) {
	start := time.Now()
	for time.Since(start) < runFor {
		p.refill()
		n := 0
		for range batch {
			if !p.take(cost) {
				break
			}
			n++
		}
		if n == 0 {
			p.wait()
			continue
		}
		bits += int64(n) * int64(cost)
	}
	return bits, time.Since(start).Seconds()
}

// TestPacerRate checks that the bucket hands out close to the requested number
// of bits over a real interval. The generator's whole purpose is to put a known
// load on the relay, so a pacer that is off by 20% is worse than no pacer.
func TestPacerRate(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	const cost = (1500 + 24) * 8
	for _, mbit := range []float64{100, 1000, 10000} {
		bps := int64(mbit * 1e6)
		p := newPacer(bps, 400*time.Microsecond)
		bits, secs := drive(p, cost, 64, 300*time.Millisecond)
		got := float64(bits) / secs
		ratio := got / float64(bps)
		if ratio < 0.95 || ratio > 1.05 {
			t.Errorf("%.0f Mbit/s: delivered %.1f Mbit/s (%.1f%% of target)",
				mbit, got/1e6, ratio*100)
		} else {
			t.Logf("%.0f Mbit/s: delivered %.1f Mbit/s (%.1f%%)", mbit, got/1e6, ratio*100)
		}
	}
}

// TestPacerBurstIsBounded tests that banked time does not turn into a
// line-rate burst, which is what makes the pacer safe to leave idle.
func TestPacerBurstIsBounded(t *testing.T) {
	const window = 400 * time.Microsecond
	const cost = (1500 + 24) * 8
	bps := int64(10e9)
	p := newPacer(bps, window)

	// Drain, then pretend a long stall happened.
	for p.take(cost) {
	}
	p.last = nanotime() - int64(time.Second)
	p.refill()

	var released int64
	for p.take(cost) {
		released += cost
	}
	ceiling := bps*int64(window)/int64(time.Second) + cost
	if released > ceiling {
		t.Errorf("after a 1s stall the pacer released %d bits, ceiling is %d", released, ceiling)
	}
}

func TestPacerUnlimited(t *testing.T) {
	for _, bps := range []int64{0, -1} {
		if !newPacer(bps, time.Millisecond).unlimited {
			t.Errorf("rate %d should be unlimited", bps)
		}
	}
}

// TestPacerLowRateMakesProgress covers the case where one packet costs more
// than a window's worth of tokens.
func TestPacerLowRateMakesProgress(t *testing.T) {
	p := newPacer(1e6, 10*time.Microsecond) // 1 Mbit/s
	const cost = (1500 + 24) * 8
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p.refill()
		if p.take(cost) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("pacer never released a packet at 1 Mbit/s")
}

// TestPacerChargesPerPacketSize tests that a mix is paced by bytes rather than
// by packet count, without which the byte rate swings with the mix.
func TestPacerChargesPerPacketSize(t *testing.T) {
	p := newPacer(1e9, time.Millisecond)
	const small = (100 + 24) * 8
	const large = (1500 + 24) * 8

	p.tokens = int64(small) * 3
	n := 0
	for p.take(small) {
		n++
	}
	if n != 3 {
		t.Errorf("small: released %d, want 3", n)
	}

	p.tokens = int64(small) * 3
	if p.take(large) {
		t.Errorf("large: released a %d-bit packet with only %d tokens", large, small*3)
	}
}

// TestPacerBurstDoesNotOverflow tests the burst at line rate with a long
// window, where the product of rate and window in nanoseconds passes int64.
func TestPacerBurstDoesNotOverflow(t *testing.T) {
	const bps = 25_000_000_000
	p := newPacer(bps, 400*time.Millisecond)
	if want := int64(bps / 10 * 4); p.burst != want {
		t.Errorf("burst %d bits, want %d", p.burst, want)
	}
}
