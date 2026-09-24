package loadgen

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/romshark/toy-relay-afxdp/internal/key"
	"github.com/romshark/toy-relay-afxdp/underlay/afxdp"
	"github.com/romshark/toy-relay-afxdp/wire"
)

// Main is the loadgen command. The generator lives in a package rather than
// in cmd/loadgen because cmd/run and cmd/perfstat read its profiles through
// [LoadConfig].
func Main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "loadgen: %v\n", err)
		os.Exit(1)
	}
}

type options struct {
	iface   string
	profile string

	rateMbit float64
	duration time.Duration
	count    uint64

	queues     int
	firstQueue int
	cpus       string

	frames    int
	frameSize int
	txRing    int
	compRing  int
	batch     int

	forceCopy  bool
	noHuge     bool
	paceWindow time.Duration

	wireOverhead int
	statsEvery   time.Duration
	dryRun       bool
}

func run() error {
	var o options
	flag.StringVar(&o.iface, "i", "", "interface to send from (required)")
	flag.StringVar(&o.profile, "c", "",
		"traffic profile JSON (default: a single 128-byte stream)")

	flag.Float64Var(&o.rateMbit, "rate", 0,
		"rate ceiling in Mbit/s across all queues, 0 for unlimited")
	flag.DurationVar(&o.duration, "duration", 0,
		"how long to send (overrides the profile)")
	flag.Uint64Var(&o.count, "count", 0,
		"total packets to send, 0 for unlimited (overrides the profile)")

	flag.IntVar(&o.queues, "queues", 1,
		"number of NIC queues to send on, one socket and one core each")
	flag.IntVar(&o.firstQueue, "first-queue", 0, "first NIC queue id")
	flag.StringVar(&o.cpus, "cpus", "",
		"comma-separated CPUs to pin senders to (default: none)")

	flag.IntVar(&o.frames, "frames", 4096,
		"UMEM frames per queue; rounded up to hold the mix exactly")
	flag.IntVar(&o.frameSize, "frame-size", 2048,
		"UMEM frame size in bytes; at most one page")
	flag.IntVar(&o.txRing, "tx-ring", 2048,
		"TX ring descriptors per queue; power of two")
	flag.IntVar(&o.compRing, "comp-ring", 2048,
		"completion ring entries per queue; power of two")
	flag.IntVar(&o.batch, "batch", 64,
		"descriptors published per submit (clamped to 256 by the underlay)")

	flag.BoolVar(&o.forceCopy, "copy", false, "do not ask for zero-copy")
	flag.BoolVar(&o.noHuge, "no-hugepages", false,
		"do not try to back the UMEM with huge pages")
	flag.DurationVar(&o.paceWindow, "pace-burst", 400*time.Microsecond,
		"pacing burst window; larger means fewer wakeups and burstier output")

	flag.IntVar(&o.wireOverhead, "wire-overhead", 24,
		"per-packet on-wire overhead for rate accounting (preamble 8 + FCS 4 + gap 12)")
	flag.DurationVar(&o.statsEvery, "stats", time.Second,
		"progress interval, 0 to print only the summary")
	flag.BoolVar(&o.dryRun, "dry-run", false,
		"build the frames, print the plan and exit without touching the NIC")
	flag.Parse()

	if o.iface == "" && !o.dryRun {
		flag.Usage()
		return errors.New("-i is required")
	}
	if o.queues < 1 {
		return fmt.Errorf("-queues must be at least 1, got %d", o.queues)
	}
	if o.batch < 1 {
		return fmt.Errorf("-batch must be at least 1, got %d", o.batch)
	}

	cfg := DefaultConfig()
	if o.profile != "" {
		var err error
		if cfg, err = LoadConfig(o.profile); err != nil {
			return err
		}
	}
	if o.duration != 0 {
		cfg.Duration = Duration(o.duration)
	}
	if o.count != 0 {
		cfg.Count = o.count
	}
	macKey, err := key.Resolve()
	if err != nil {
		return err
	}
	res, err := cfg.resolve(macKey)
	if err != nil {
		return err
	}
	// Each queue sends from its own src_port_count ports, so the ranges of
	// all queues together have to fit.
	if last := int(cfg.SrcPortBase) + o.queues*cfg.SrcPortCount; last > 65536 {
		return fmt.Errorf("-queues %d times src_port_count %d from src_port_base %d "+
			"overflows the port range", o.queues, cfg.SrcPortCount, cfg.SrcPortBase)
	}

	cpus, err := parseCPUs(o.cpus, o.queues)
	if err != nil {
		return err
	}

	// The frame set has to hold a whole number of copies of the mix, or the
	// weights come out wrong: frames are handed back by the completion ring in
	// arbitrary order, so the ratio is decided by how many frames hold each
	// kind of packet, not by the order they are sent in.
	pat := patternLen(res)
	o.frames = roundUpMultiple(max(o.frames, o.txRing), pat)

	if o.dryRun {
		return dryRun(res, &o)
	}
	return send(res, &o, cpus)
}

func roundUpMultiple(n, m int) int {
	if m <= 0 {
		return n
	}
	return (n + m - 1) / m * m
}

func send(res *resolved, o *options, cpus []int) error {
	// One Interface per netdevice. It owns the XDP program: the underlay
	// attaches a do-nothing XDP_PASS program even for a send-only socket,
	// because mlx5 only opens a channel's AF_XDP queues while native XDP is
	// active. Without it, bind succeeds, reports zero-copy, and drops every
	// frame on the floor.
	iface, err := afxdp.NewTxInterface(o.iface)
	if err != nil {
		return fmt.Errorf("prepare %s for AF_XDP TX: %w", o.iface, err)
	}
	defer func() { _ = iface.Close() }()

	type worker struct {
		s *sender
		c counters
	}
	workers := make([]*worker, o.queues)
	var stop atomic.Bool

	// Split the rate ceiling and the packet budget across queues. Integer
	// division would lose up to queues-1 packets of budget, which is
	// irrelevant for a rate but visible for a small -count, so the remainder
	// goes to the first queues.
	perQueueBits := int64(o.rateMbit*1e6) / int64(o.queues)

	defer func() {
		for _, w := range workers {
			if w != nil && w.s != nil && w.s.sock != nil {
				_ = w.s.sock.Close()
			}
		}
	}()

	for q := range o.queues {
		conf := afxdp.SocketConfig{
			QueueID:   uint32(o.firstQueue + q),
			NumFrames: uint32(o.frames),
			FrameSize: uint32(o.frameSize),
			TxSize:    uint32(o.txRing),
			CqSize:    uint32(o.compRing),
			BatchSize: uint32(o.batch),
			TxOnly:    true,
		}
		sock, err := afxdp.Open(conf, iface, !o.noHuge, !o.forceCopy)
		if err != nil {
			return fmt.Errorf("open queue %d on %s: %w", conf.QueueID, o.iface, err)
		}
		w := &worker{}
		workers[q] = w

		table, err := prefill(
			res, sock, o.frames, o.frameSize, q*res.cfg.SrcPortCount, o.wireOverhead,
		)
		if err != nil {
			_ = sock.Close()
			return err
		}
		budget := uint64(0)
		if res.cfg.Count > 0 {
			budget = res.cfg.Count / uint64(o.queues)
			if uint64(q) < res.cfg.Count%uint64(o.queues) {
				budget++
			}
		}
		w.s = newSender(sock, table, o.batch, newPacer(perQueueBits, o.paceWindow),
			cpus[q], budget, &w.c, &stop)
	}

	// Report what the kernel granted rather than what was asked for. A silent
	// fall back from zero-copy to copy mode would halve the achievable rate
	// and look like a bad NIC.
	printPlan(res, o)
	for _, w := range workers {
		fmt.Printf("  queue %-3d zerocopy=%-5v hugepages=%-5v csum-offload=%-5v frames=%d\n",
			w.s.sock.QueueID(), w.s.sock.IsZerocopy(), w.s.sock.IsHugepages(),
			w.s.sock.IsCsumOffload(), o.frames)
	}
	if !workers[0].s.sock.IsZerocopy() && !o.forceCopy {
		fmt.Println("  warning: the kernel did not grant zero-copy")
	}
	fmt.Println()

	cs := make([]*counters, len(workers))
	for i, w := range workers {
		cs[i] = &w.c
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	var wg sync.WaitGroup
	errs := make([]error, len(workers))
	start := time.Now()
	for i, w := range workers {
		wg.Go(func() {
			errs[i] = w.s.run()
		})
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	rep := newReporter(cs, o.firstQueue, o.wireOverhead, start)
	var tick <-chan time.Time
	if o.statsEvery > 0 {
		ticker := time.NewTicker(o.statsEvery)
		defer ticker.Stop()
		tick = ticker.C
	}
	var deadline <-chan time.Time
	if d := time.Duration(res.cfg.Duration); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		deadline = t.C
	}

	reason := "packet budget reached"
loop:
	for {
		select {
		case <-tick:
			rep.progress()
		case <-deadline:
			reason = "duration elapsed"
			stop.Store(true)
			deadline = nil
		case s := <-sig:
			reason = "signal " + s.String()
			stop.Store(true)
			sig = nil
		case <-done:
			break loop
		}
	}
	stop.Store(true)
	elapsed := time.Since(start)

	fmt.Printf("\nstopped: %s\n", reason)
	rep.summary(elapsed)
	for _, w := range workers {
		st, err := w.s.sock.Stats()
		if err != nil {
			continue
		}
		if st.TxInvalidDescs != 0 {
			fmt.Printf("  queue %d kernel: tx_invalid_descs=%d tx_ring_empty_descs=%d\n",
				w.s.sock.QueueID(), st.TxInvalidDescs, st.TxRingEmptyDescs)
		}
	}
	return errors.Join(errs...)
}

// dryRun builds the frame set without touching a NIC, which is the fastest way
// to check a profile. It writes into a plain buffer, because the real UMEM
// needs a bound socket.
func dryRun(res *resolved, o *options) error {
	printPlan(res, o)

	buf := make([]byte, o.frameSize)
	signer := wire.NewSigner(res.key)
	seq := weightedSequence(res.streams)
	n := writeFrame(buf, res, &res.streams[seq[0]], res.cfg.SrcPortBase, 1, signer)
	fmt.Printf("\nfirst frame, %d bytes on the wire:\n", n)
	fmt.Print(hexdump(buf[:n]))
	return nil
}

func printPlan(res *resolved, o *options) {
	fmt.Printf("loadgen: %s -> %s (%s -> %s), %d queue(s) from %d\n",
		res.cfg.SrcIP, res.cfg.DstIP, res.cfg.SrcMAC, res.cfg.DstMAC, o.queues, o.firstQueue)
	if o.rateMbit > 0 {
		fmt.Printf("  rate ceiling %.0f Mbit/s including %d bytes/packet of wire overhead\n",
			o.rateMbit, o.wireOverhead)
	} else {
		fmt.Printf("  rate unlimited (wire overhead %d bytes/packet "+
			"in the reported rate)\n", o.wireOverhead)
	}
	if d := time.Duration(res.cfg.Duration); d > 0 {
		fmt.Printf("  duration %s", d)
	} else {
		fmt.Printf("  duration unbounded")
	}
	if res.cfg.Count > 0 {
		fmt.Printf(", packet budget %d", res.cfg.Count)
	}
	fmt.Printf("\n  mix repeats every %d frames;"+
		" %d frames per queue hold %d copies of it:\n",
		patternLen(res), o.frames, o.frames/patternLen(res))
	for _, s := range res.streams {
		fmt.Printf("    %-10s weight %-3d frame %4d B  payload %4d B  -> %s:%d\n",
			s.Name, s.Weight, s.frameLen, s.payloadLen, s.fwdIP, s.FwdPort)
	}
}

// parseCPUs turns "2,4,6" into a per-queue pin list. An empty list means do
// not pin, which is the right default on a machine the generator does not
// own.
func parseCPUs(s string, queues int) ([]int, error) {
	cpus := make([]int, queues)
	if s == "" {
		for i := range cpus {
			cpus[i] = -1
		}
		return cpus, nil
	}
	parts := strings.Split(s, ",")
	if len(parts) != queues {
		return nil, fmt.Errorf("-cpus lists %d CPUs but there are %d queues",
			len(parts), queues)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return nil, fmt.Errorf("-cpus: %q: %w", p, err)
		}
		cpus[i] = n
	}
	return cpus, nil
}
