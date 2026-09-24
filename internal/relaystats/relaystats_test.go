package relaystats

import "testing"

// TestTickKeepsPace tests that Tick keeps the published counters within one
// interval of the real ones, however the caller counts: one packet at a time
// like a socket relay, or a whole batch at a time like a ring-based one. A
// modulus passes the first and fails the second.
func TestTickKeepsPace(t *testing.T) {
	for _, batch := range []uint64{1, 8, 37, 64, 100} {
		var st Stats
		var c Local
		for range 200 {
			c.RxPackets += batch
			st.Tick(&c)
			if behind := c.RxPackets - st.Totals().RxPackets; behind > PublishInterval+batch {
				t.Fatalf("batch %d: published counter is %d packets behind, want at most %d",
					batch, behind, PublishInterval+batch)
			}
		}
		// The tail is only visible once the loop publishes on its way out.
		st.Publish(&c)
		if got := st.Totals().RxPackets; got != c.RxPackets {
			t.Errorf("batch %d: after Publish %d, want %d", batch, got, c.RxPackets)
		}
	}
}

// TestTotalsRoundTrip tests that every counter Publish stores comes back from
// Totals, each with its own value so that two swapped fields fail.
func TestTotalsRoundTrip(t *testing.T) {
	want := Local{
		RxPackets: 11, RxBytes: 22, TxPackets: 33, TxBytes: 44,
		Malformed: 5, Oversize: 6, BadMAC: 7, TxErrors: 8, Filtered: 9,
	}
	var st Stats
	st.Publish(&want)
	if got := st.Totals(); got != want {
		t.Errorf("Totals() = %+v, want %+v", got, want)
	}
}

func TestSI(t *testing.T) {
	for _, c := range []struct {
		in   float64
		want string
	}{
		{999, "999  "},
		{1500, "1.50 k"},
		{2_500_000, "2.50 M"},
	} {
		if got := si(c.in); got != c.want {
			t.Errorf("si(%g) = %q, want %q", c.in, got, c.want)
		}
	}
}
