package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/romshark/toy-relay-afxdp/internal/ether"
	"github.com/romshark/toy-relay-afxdp/internal/pin"
	"github.com/romshark/toy-relay-afxdp/internal/prof"
	"github.com/romshark/toy-relay-afxdp/internal/relaystats"
	"github.com/romshark/toy-relay-afxdp/internal/xdprelay"
	"github.com/romshark/toy-relay-afxdp/underlay/afxdp"
	"github.com/romshark/toy-relay-afxdp/wire"
	"github.com/romshark/toy-relay-afxdp/wire/fastsigner"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "go_afxdp_o: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg := xdprelay.Flags(flag.CommandLine)
	wantOffload := flag.Bool("csum-offload", true,
		"let the NIC compute UDP checksums when it can, instead of the CPU")
	flag.Parse()

	r, err := cfg.Resolve()
	if err != nil {
		return err
	}
	sigs := xdprelay.CatchSignals()
	defer sigs.Release()
	socks, err := r.Open()
	if err != nil {
		return err
	}
	defer socks.Close()

	// Checksum offload requires zero-copy mode and device support.
	// Software checksum calculation shares the payload-copy pass.
	offload := *wantOffload && r.Csum && socks.Tx.IsCsumOffload()

	fmt.Printf("go_afxdp_o: receiving on %s (%s queue %d), sending from %s (%s)\n",
		r.Listen, r.In, r.Queue, r.EgressAddr, r.Out)
	umem, frames := "", "%d UMEM frames per socket"
	if r.SharedUmem {
		umem, frames = ", one UMEM shared by both sockets", "%d UMEM frames"
	}
	fmt.Printf("  AF_XDP, one goroutine%s; rx zerocopy=%v, "+
		"tx zerocopy=%v, batch %d (-xdp-mode %s)\n",
		umem, socks.Rx.IsZerocopy(), socks.Tx.IsZerocopy(), r.Batch, r.Mode)
	fmt.Printf("  HMAC on the SHA-256 compression function directly (%s), "+
		"not through crypto/hmac\n",
		fastsigner.Backend())
	fmt.Printf("  "+frames+"; next hop %s is %s; UDP checksums %v\n",
		r.Frames, r.PeerIP, r.PeerMAC, r.Csum)
	switch {
	case offload && r.SharedUmem:
		fmt.Printf("  UDP checksum offloaded to the NIC: " +
			"the payload is read once, for the MAC, and never copied\n")
	case r.Csum && r.SharedUmem:
		fmt.Printf("  UDP checksum on the CPU: " +
			"the payload is read twice, and never copied\n")
	case offload:
		fmt.Printf("  UDP checksum offloaded to the NIC: " +
			"the payload is walked once, for the MAC\n")
	case r.Csum:
		fmt.Printf("  UDP checksum folded into the copy: " +
			"two walks over the payload, not three\n")
	}
	if r.Csum && !offload && *wantOffload {
		fmt.Printf("  note: the device does not offer checksum offload on this queue\n")
	}
	if r.RSS {
		fmt.Printf("  RSS collapsed onto queue %d for the run\n\n", r.Queue)
	} else {
		fmt.Printf("  RSS left alone: this socket sees only its share of the hash\n\n")
	}
	if !socks.Rx.IsZerocopy() && r.WantZerocopy() {
		fmt.Printf("  note: the receive queue fell back to copy mode\n\n")
	}

	if r.CPUProfile != "" {
		stopProfile, err := prof.Start(r.CPUProfile)
		if err != nil {
			return err
		}
		defer stopProfile()
	}

	sess := xdprelay.NewSession(sigs, r.Stats)
	dataplane := forward
	if r.SharedUmem {
		dataplane = forwardShared
	}
	err = dataplane(socks, r.Builder(), fastsigner.New(r.Key), r, sess, offload)
	sess.Close()
	socks.Report()
	return err
}

// forward relays batches between separate UMEMs. It combines payload copying
// and software checksum calculation with [ether.CopyChecksum].
func forward(
	socks *xdprelay.Sockets, build *ether.Builder, signer *fastsigner.Signer,
	r *xdprelay.Resolved, sess *xdprelay.Session, offload bool,
) error {
	if r.CPU >= 0 {
		unlock, err := pin.LockAndPin(r.CPU)
		if err != nil {
			return fmt.Errorf("pin to CPU %d: %w", r.CPU, err)
		}
		defer unlock()
	}

	rx, tx := socks.Rx, socks.Tx
	listenIP, listenPort := r.ListenIP, r.ListenPort
	frames := make([]afxdp.Frame, r.Batch)
	addrs := make([]uint64, 0, r.Batch)
	lens := make([]uint32, 0, r.Batch)
	var c relaystats.Local

	for {
		if sess.Stopping.Load() {
			sess.Stats.Publish(&c)
			return nil
		}
		got := rx.Receive(frames)
		if len(got) == 0 {
			// Nothing in the ring. This is the only syscall on the receive path,
			// and a relay that is keeping up never reaches it.
			if err := rx.Wait(100); err != nil {
				return fmt.Errorf("wait: %w", err)
			}
			continue
		}

		addrs, lens = addrs[:0], lens[:0]
		for i := range got {
			c.RxPackets++
			c.RxBytes += uint64(len(got[i].Buf))

			// Parse locates the payload and keeps validation identical across relays.
			pkt, ok := ether.Parse(got[i].Buf, listenIP, listenPort)
			if !ok {
				c.Filtered++
				continue
			}
			h, err := wire.ParseHeader(pkt)
			if err != nil {
				if errors.Is(err, wire.ErrTooLong) {
					c.Oversize++
				} else {
					c.Malformed++
				}
				continue
			}
			if !signer.Verify(pkt) {
				c.BadMAC++
				continue
			}

			// Separate sockets use separate UMEMs, so forwarding requires a copy.
			f := tx.NextFrame()
			if f.Buf == nil {
				c.TxErrors++
				continue
			}
			payload := wire.Payload(pkt)
			l, body := build.Layout(f.Buf, h.DstIP, h.DstPort, len(payload))

			// Software checksum calculation shares the copy pass.
			if offload {
				copy(body, payload)
				build.FinishOffload(f.Buf[:l.Len], l)
			} else {
				build.FinishSum(f.Buf[:l.Len], l, ether.CopyChecksum(body, payload))
			}
			addrs = append(addrs, f.Addr)
			lens = append(lens, uint32(l.Len))
			c.TxBytes += uint64(l.Len)
		}

		// Release the full batch with one fill-ring producer update.
		rx.ReleaseBatch(got)

		if len(addrs) > 0 {
			var err error
			if offload {
				_, err = tx.SubmitBatchCsumOffload(addrs, lens,
					ether.CsumStart, ether.CsumOffset)
			} else {
				_, err = tx.SubmitBatch(addrs, lens)
			}
			if err != nil {
				return fmt.Errorf("submit: %w", err)
			}
			if err := tx.FlushTx(); err != nil {
				return fmt.Errorf("flush: %w", err)
			}
			c.TxPackets += uint64(len(addrs))
		}
		sess.Stats.Tick(&c)
	}
}

// rewrite builds the outgoing frame in the received buffer. The new headers
// replace the old headers and checked-datagram header before payload.
// Slice capacities locate payload without assuming an IPv4 header length.
func rewrite(
	build *ether.Builder, buf, payload []byte, h wire.Header,
) (off int, l ether.Laid, frame []byte) {
	off = cap(buf) - cap(payload) - ether.HeaderLen
	frame = buf[off:]
	l, _ = build.Layout(frame, h.DstIP, h.DstPort, len(payload))
	return off, l, frame
}

// forwardShared relays batches through one UMEM. Rejected frames return
// directly to the fill ring. Transmitted frames return after completion.
func forwardShared(
	socks *xdprelay.Sockets, build *ether.Builder, signer *fastsigner.Signer,
	r *xdprelay.Resolved, sess *xdprelay.Session, offload bool,
) error {
	if r.CPU >= 0 {
		unlock, err := pin.LockAndPin(r.CPU)
		if err != nil {
			return fmt.Errorf("pin to CPU %d: %w", r.CPU, err)
		}
		defer unlock()
	}

	rx, tx := socks.Rx, socks.Tx
	listenIP, listenPort := r.ListenIP, r.ListenPort
	// Submit expects the metadata address. Received frames did not pass through
	// NextFrame, so the old Ethernet header supplies the metadata headroom.
	mdOff := uint64(tx.TxMetadataLen())
	frames := make([]afxdp.Frame, r.Batch)
	addrs := make([]uint64, 0, r.Batch)
	lens := make([]uint32, 0, r.Batch)
	back := make([]afxdp.Frame, 0, r.Batch)
	// Completion bursts can span several receive batches.
	done := make([]afxdp.Frame, 4*r.Batch)
	var c relaystats.Local

	// Reap completions before waiting so transmitted frames cannot starve RX.
	recycle := func() {
		for {
			n := tx.CompletedFrames(done)
			if n == 0 {
				return
			}
			rx.ReleaseBatch(done[:n])
			if n < len(done) {
				return
			}
		}
	}

	for {
		if sess.Stopping.Load() {
			sess.Stats.Publish(&c)
			return nil
		}
		got := rx.Receive(frames)
		if len(got) == 0 {
			recycle()
			if err := rx.Wait(100); err != nil {
				return fmt.Errorf("wait: %w", err)
			}
			continue
		}

		addrs, lens, back = addrs[:0], lens[:0], back[:0]
		for i := range got {
			buf := got[i].Buf
			c.RxPackets++
			c.RxBytes += uint64(len(buf))

			pkt, ok := ether.Parse(buf, listenIP, listenPort)
			if !ok {
				c.Filtered++
				back = append(back, got[i])
				continue
			}
			h, err := wire.ParseHeader(pkt)
			if err != nil {
				if errors.Is(err, wire.ErrTooLong) {
					c.Oversize++
				} else {
					c.Malformed++
				}
				back = append(back, got[i])
				continue
			}
			if !signer.Verify(pkt) {
				c.BadMAC++
				back = append(back, got[i])
				continue
			}

			// Verify consumes the wire header before rewrite overwrites it.
			payload := wire.Payload(pkt)
			off, l, frame := rewrite(build, buf, payload, h)
			if offload {
				build.FinishOffload(frame[:l.Len], l)
			} else {
				build.FinishSum(frame[:l.Len], l, ether.Sum(payload))
			}
			addrs = append(addrs, got[i].Addr+uint64(off)-mdOff)
			lens = append(lens, uint32(l.Len))
			c.TxBytes += uint64(l.Len)
		}

		// Rejected frames return now; transmitted frames return on completion.
		if len(back) > 0 {
			rx.ReleaseBatch(back)
		}
		if len(addrs) > 0 {
			var err error
			if offload {
				_, err = tx.SubmitBatchCsumOffload(addrs, lens,
					ether.CsumStart, ether.CsumOffset)
			} else {
				_, err = tx.SubmitBatch(addrs, lens)
			}
			if err != nil {
				return fmt.Errorf("submit: %w", err)
			}
			if err := tx.FlushTx(); err != nil {
				return fmt.Errorf("flush: %w", err)
			}
			c.TxPackets += uint64(len(addrs))
		}
		recycle()
		sess.Stats.Tick(&c)
	}
}
