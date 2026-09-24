package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/romshark/toy-relay-afxdp/internal/deploy"
	"github.com/romshark/toy-relay-afxdp/internal/impls"
	"github.com/romshark/toy-relay-afxdp/internal/key"
	"github.com/romshark/toy-relay-afxdp/internal/rig"
	"github.com/romshark/toy-relay-afxdp/loadgen"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		os.Exit(1)
	}
}

type options struct {
	profile  string
	rates    string
	duration time.Duration
	settle   time.Duration
	cpus     string
	queues   int
	keep     bool
	verbose  bool
	quietRig bool

	// dutCPUs is the CPU set relays are confined to on a quiet rig;
	// empty when the rig is shared.
	dutCPUs string
}

func run() error {
	var o options
	flag.StringVar(&o.profile, "profile", "profiles/small.json",
		"generator traffic profile")
	flag.StringVar(&o.rates, "rates", "100,300,600,1000,2000,0",
		"offered rates in Mbit/s, comma separated; 0 means unlimited")
	flag.DurationVar(&o.duration, "duration", 5*time.Second,
		"measurement window per rate")
	flag.DurationVar(&o.settle, "settle", 700*time.Millisecond,
		"time to let the relay start before measuring")
	flag.StringVar(&o.cpus, "cpus", "2", "CPUs to pin the generator's senders to")
	flag.IntVar(&o.queues, "queues", 1, "generator TX queues")
	flag.BoolVar(&o.keep, "keep", false, "keep going after a step fails")
	flag.BoolVar(&o.quietRig, "quiet-rig", true,
		"keep the traffic source clear of the relay under test: "+
			"the generator's and sink's NICs get interrupt cores of their own and "+
			"every relay is confined to the remaining CPUs; "+
			"=false measures on a shared box")
	flag.BoolVar(&o.verbose, "v", false,
		"print each relay's own summary after its row: the counters the NIC cannot see")
	flag.Usage = usage
	flag.Parse()

	selected, err := selectImpls(flag.Args())
	if err != nil {
		return err
	}
	rates, err := parseRates(o.rates)
	if err != nil {
		return err
	}
	// Every rate is divided by the window, and loadgen reads -duration 0 as
	// "the profile's own duration", which the window would not know.
	if o.duration <= 0 {
		return fmt.Errorf("-duration must be positive, got %s", o.duration)
	}
	if err := rig.Available(); err != nil {
		return err
	}
	// Read the profile here as well as in the generator, so a typo in it is an
	// error before anything is built and the banner can say what is about to
	// be sent rather than only which file it came from.
	cfg, err := loadgen.LoadConfig(o.profile)
	if err != nil {
		return err
	}

	// Build everything before measuring anything: a compile error in the third
	// implementation should not surface a minute into the first one's sweep,
	// with the rig already loaded.
	bins := make(map[string]string, len(selected))
	for _, impl := range selected {
		bin, err := deploy.BuildImpl(impl)
		if err != nil {
			return err
		}
		bins[impl.Name] = bin
	}
	gen, err := deploy.GoBuild("loadgen", "./cmd/loadgen")
	if err != nil {
		return err
	}

	// A benchmark that leaves a relay running is worse than one that fails,
	// so honour Ctrl-C by unwinding rather than dying mid-step.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)

	if o.quietRig {
		var err error
		if o.dutCPUs, err = deploy.DutCPUs(o.cpus); err != nil {
			return fmt.Errorf("-quiet-rig: %w", err)
		}
		restore, err := deploy.QuietRig(o.dutCPUs)
		if err != nil {
			return fmt.Errorf("-quiet-rig: %w", err)
		}
		defer restore()
	}

	banner(selected, cfg, &o, rates)
	header()

	var failed []error
	for i, impl := range selected {
		if interrupted(stop) {
			return errors.Join(failed...)
		}
		// A multi-rate sweep gets a blank line between implementations,
		// so the rows of one stay readable as a group. With a single rate
		// the rows are the comparison, and a gap between them only breaks it up.
		if i > 0 && len(rates) > 1 {
			fmt.Println()
		}
		errs, stopped := sweep(impl, bins[impl.Name], gen, &o, rates, stop)
		failed = append(failed, errs...)
		// One broken implementation ends the run unless -keep says otherwise,
		// same as one broken rate does: the rig is shared state, and measuring
		// on through a failure usually measures the wrong thing.
		if stopped || (len(errs) > 0 && !o.keep) {
			return errors.Join(failed...)
		}
	}
	return errors.Join(failed...)
}

// selectImpls resolves the implementation names on the command line.
// With none given it returns every implementation the rig can host,
// in registry order, so a bare `run` compares all of them in one sitting.
func selectImpls(names []string) ([]impls.Impl, error) {
	if len(names) == 0 {
		var all []impls.Impl
		for _, impl := range impls.All {
			if impl.Envs.Has(impls.Rig) {
				all = append(all, impl)
			}
		}
		if len(all) == 0 {
			return nil, errors.New("no registered implementation runs on the rig")
		}
		return all, nil
	}
	selected := make([]impls.Impl, 0, len(names))
	for _, name := range names {
		impl, err := impls.Find(name)
		if err != nil {
			return nil, err
		}
		if !impl.Envs.Has(impls.Rig) {
			return nil, fmt.Errorf("%s does not run on the rig", impl.Name)
		}
		selected = append(selected, impl)
	}
	return selected, nil
}

// sweep measures one implementation at every offered rate. It reports the
// steps that failed, and whether it gave up because of Ctrl-C rather than
// because it ran out of rates.
func sweep(
	impl impls.Impl, bin, gen string, o *options, rates []float64, stop <-chan os.Signal,
) (failed []error, stopped bool) {
	// Once for the whole sweep, not per rate: resizing NIC rings drops the link,
	// and the machine should look the same to every row of one deployment.
	if impl.Tuning != nil {
		restore, err := deploy.Apply(impl.Tuning, o.dutCPUs, o.cpus)
		if err != nil {
			fmt.Printf("%-*s %-11s FAILED: %v\n", nameWidth, impl.Name, "", err)
			return []error{fmt.Errorf("%s: %w", impl.Name, err)}, false
		}
		defer restore()
	}
	for _, rate := range rates {
		if interrupted(stop) {
			return failed, true
		}
		res, err := step(impl, bin, gen, o, rate)
		if err != nil {
			fmt.Printf("%-*s %-11s FAILED: %v\n",
				nameWidth, impl.Name, rateLabel(rate), err)
			failed = append(failed, fmt.Errorf("%s: %s: %w",
				impl.Name, rateLabel(rate), err))
			if !o.keep {
				return failed, false
			}
			continue
		}
		res.print()
		if o.verbose {
			// What the relay itself counted: send errors, ring drops and MAC failures,
			// which are the reasons behind a loss figure that the
			// NIC counters give only the size of.
			for line := range strings.Lines(strings.TrimSpace(res.relayOut)) {
				fmt.Printf("    %s", line)
			}
			fmt.Println()
		}
	}
	return failed, false
}

// interrupted reports whether Ctrl-C has arrived, announcing it if so.
func interrupted(stop <-chan os.Signal) bool {
	select {
	case s := <-stop:
		fmt.Printf("\ninterrupted (%s)\n", s)
		return true
	default:
		return false
	}
}

// banner states the whole configuration of the run before it starts,
// because the table below it is meaningless without the frame size, and a run
// pasted into notes or a slide has to carry its own conditions. Every implementation
// is measured under exactly these conditions, which is the point of a sweep,
// so this is printed once and the table carries the implementation per row.
func banner(selected []impls.Impl, cfg loadgen.Config, o *options, rates []float64) {
	labels := make([]string, len(rates))
	for i, r := range rates {
		labels[i] = rateLabel(r)
	}
	names := make([]string, len(selected))
	for i, impl := range selected {
		names[i] = impl.Name
	}
	fmt.Printf("rig        %s -> %s -> %s\n",
		rig.GenIface, rig.DutInIface+"/"+rig.DutOutIface, rig.SinkIface)
	fmt.Printf("relays     %s\n", strings.Join(names, ", "))
	tuned := false
	for _, impl := range selected {
		if impl.Tuning != nil {
			fmt.Printf("  %-*s tuned: %s\n", nameWidth, impl.Name, impl.Tuning)
			tuned = true
		}
	}
	if tuned {
		// So that the stock rows carry their conditions too:
		// a reader has to know what the tuned row was tuned away from.
		fmt.Printf("  %-*s stock: process unpinned, IRQs as found, governor %s\n",
			nameWidth, "the rest", deploy.CurrentGovernor())
	}
	fmt.Printf("profile    %s; frame lengths exclude the 4-byte FCS\n", o.profile)
	for _, s := range cfg.Streams {
		frame, payload := s.Lengths()
		fmt.Printf("  %-8s weight %-3d %4d B frame  %4d B payload  -> %s:%d\n",
			s.Name, s.Weight, frame, payload, s.FwdIP, s.FwdPort)
	}
	fmt.Printf("offered    %s\n", strings.Join(labels, ", "))
	fmt.Printf("window     %s per rate, %s settle before each\n", o.duration, o.settle)
	fmt.Printf("generator  %s -> %s:%d, %s source ports, %d TX queue(s) on CPU %s\n",
		cfg.SrcIP, cfg.DstIP, cfg.DstPort, portRange(cfg), o.queues, o.cpus)
	if o.quietRig {
		fmt.Printf("quiet rig  generator NIC IRQs on CPU %d, sink NIC IRQs on CPU %d;"+
			" relays and DUT NIC IRQs confined to CPUs %s\n",
			deploy.GenIRQCPU, deploy.SinkIRQCPU, o.dutCPUs)
	} else {
		fmt.Printf("shared rig every NIC's channel 0 on CPU 0, " +
			"the generator's and sink's included; " +
			"relays free to land on the generator's CPUs (-quiet-rig=false)\n")
	}
	fmt.Println()
}

// portRange describes the source ports the generator spreads over, which is
// what decides how many of the relay's receive queues the traffic lands on.
func portRange(cfg loadgen.Config) string {
	if cfg.SrcPortCount <= 1 {
		return fmt.Sprintf("1 (%d)", cfg.SrcPortBase)
	}
	return fmt.Sprintf("%d (%d-%d)", cfg.SrcPortCount,
		cfg.SrcPortBase, int(cfg.SrcPortBase)+cfg.SrcPortCount-1)
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage: run [flags] [implementation...]

Benchmarks relay implementations on the wired rig, one after the other. Needs
root, and the namespaces from scripts/setup-net.sh. With no name given it
sweeps every implementation the rig can host.

implementations: %s

flags:
`, strings.Join(impls.Names(), ", "))
	flag.PrintDefaults()
}

// result is one row of the sweep.
type result struct {
	impl     string
	rateMbit float64
	window   time.Duration

	offered  rig.Counters  // what the generator's port transmitted
	ingress  rig.Counters  // what the relay's inbound port received
	egress   rig.Counters  // what the relay's outbound port transmitted
	sink     rig.Counters  // what the sink received
	udp      rig.UDPStats  // the dut namespace's socket counters
	relayCPU time.Duration // the relay process's own CPU time
	relayOut string        // whatever the relay printed

	// The relay process's resident set, in bytes. Peak is over its whole life,
	// so it includes the rings and UMEM it maps at startup, which for the
	// implementations below the socket API is most of what they use. Mean is
	// over the measurement window only.
	relayPeakRSS uint64
	relayMeanRSS uint64
}

// wireOverhead is what the NIC's _phy byte counters leave out: the 8-byte
// preamble and the 12-byte interpacket gap. They do count the 4-byte FCS:
// on the rig a 128-byte frame adds 132 to both tx_bytes_phy and rx_bytes_phy.
// The generator's pacer charges 24 bytes on frame lengths that exclude the
// FCS, so adding 20 here puts a measured Mbit/s on the same footing as one
// asked for through -rates.
const wireOverhead = 20

// mbit is the rate the medium actually carried, in Mbit/s,
// for a counter's bytes and packets over secs seconds.
func mbit(bytes, packets uint64, secs float64) string {
	return fmt.Sprintf("%.0f", float64(bytes+packets*wireOverhead)*8/secs/1e6)
}

// row defines the shared header and result layout. nameWidth covers the
// longest registered deployment so every row retains column alignment.
var nameWidth = max(len("relay"), longestImplName())

var row = fmt.Sprintf(
	"%%-%ds %%-11s %%9s %%8s %%9s %%9s %%8s %%7s %%9s %%8s %%5s %%6s %%6s\n", nameWidth)

func longestImplName() int {
	n := 0
	for _, name := range impls.Names() {
		n = max(n, len(name))
	}
	return n
}

func header() {
	first := fmt.Sprintf(row, "relay", "offered", "offered", "offered", "forwarded",
		"sink", "sink", "loss", "invisible", "CPU per", "core", "peak", "mean")
	fmt.Print(first)
	fmt.Printf(row, "", "", "pps", "Mbit/s", "pps", "pps", "Mbit/s", "",
		"drops/s", "packet", "used", "MiB", "MiB")
	// Measured off the header rather than counted out by hand, for the same reason:
	// the rule has to be exactly as wide as the columns it underlines.
	fmt.Println(strings.Repeat("-", len(strings.TrimSuffix(first, "\n"))))
}

func (r *result) print() {
	secs := r.window.Seconds()
	offered := float64(r.offered.TxPackets) / secs
	forwarded := float64(r.egress.TxPackets) / secs
	sink := float64(r.sink.RxPackets) / secs

	// In float, and clamped at zero: the four counters are read one after the
	// other rather than at one instant, so a relay that loses nothing can show
	// a sink very slightly ahead of the generator. Subtracting that in uint64
	// underflows and prints a loss of 10^15 percent.
	loss := 0.0
	if r.offered.TxPackets > 0 {
		loss = max(float64(r.offered.TxPackets)-float64(r.sink.RxPackets), 0) *
			100 / float64(r.offered.TxPackets)
	}
	cpuPer, core := "-", "-"
	if r.egress.TxPackets > 0 {
		cpuPer = fmt.Sprintf("%.0f ns", float64(r.relayCPU)/float64(r.egress.TxPackets))
		core = fmt.Sprintf("%.0f%%", r.relayCPU.Seconds()/secs*100)
	}
	fmt.Printf(row, r.impl, rateLabel(r.rateMbit),
		si(offered), mbit(r.offered.TxBytes, r.offered.TxPackets, secs),
		si(forwarded),
		si(sink), mbit(r.sink.RxBytes, r.sink.RxPackets, secs),
		fmt.Sprintf("%.2f%%", loss),
		si(float64(r.udp.RcvbufErrors)/secs), cpuPer, core,
		mib(r.relayPeakRSS), mib(r.relayMeanRSS))

	// Forwarding nothing while being offered traffic is not a slow relay but a
	// broken run: a key mismatch, a missing route, the wrong port. Say so,
	// and show what the relay said, instead of printing a table of zeros.
	if r.offered.TxPackets > 0 && r.egress.TxPackets == 0 {
		fmt.Printf("\n  the relay forwarded nothing. its output:\n")
		for line := range strings.Lines(strings.TrimSpace(r.relayOut)) {
			fmt.Printf("    %s", line)
		}
		fmt.Println()
	}
}

// stopGrace is how long a relay has after SIGINT to restore the machine and
// exit before it is killed.
const stopGrace = 3 * time.Second

// step runs one offered rate: start the relay, run the generator against it,
// sample the counters either side of the run.
func step(
	impl impls.Impl, bin, gen string, o *options, rateMbit float64,
) (*result, error) {
	params := impls.Params{
		ListenAddr:   rig.DutListen,
		EgressAddr:   rig.DutEgress,
		IngressIface: rig.DutInIface,
		EgressIface:  rig.DutOutIface,
		NextHop:      rig.SinkAddr,
	}

	relay := deploy.RelayCommand(impl, bin, impl.Args(params), o.dutCPUs)
	relay.Env = append(os.Environ(), key.EnvVar+"="+impls.TestKeyHex)
	if impl.Tuning != nil {
		// Last, so a deployment's runtime settings win over
		// whatever the shell this runs from happened to have.
		relay.Env = append(relay.Env, impl.Tuning.Env...)
	}
	var relayOut strings.Builder
	relay.Stdout, relay.Stderr = &relayOut, &relayOut
	// Its own process group, so a Ctrl-C at the terminal reaches the runner
	// and not the relay, which the runner stops after reading the counters.
	relay.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := relay.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", impl.Name, err)
	}
	relayDone := make(chan struct{})
	// waitErr is written before relayDone is closed and read only after,
	// so the channel orders the two. It is how the relay ended, which is
	// the whole of what a row that stopped on its own has to report.
	var waitErr error
	go func() { waitErr = relay.Wait(); close(relayDone) }()

	stopped, killed := false, false
	stopRelay := func() {
		if stopped {
			return
		}
		stopped = true
		_ = syscall.Kill(-relay.Process.Pid, syscall.SIGINT)
		select {
		case <-relayDone:
		case <-time.After(stopGrace):
			_ = syscall.Kill(-relay.Process.Pid, syscall.SIGKILL)
			<-relayDone
			killed = true
		}
	}
	// A relay that was killed, or that failed, did not restore what it
	// changed. Without the repair every row after it measures with the RSS
	// table on one queue, or behind go_afpacket's drop rule, and says nothing.
	defer func() {
		stopRelay()
		if !killed && waitErr == nil {
			return
		}
		if err := deploy.RepairRig(); err != nil {
			fmt.Fprintf(os.Stderr, "run: %s stopped uncleanly and the dut could not be repaired: %v\n",
				impl.Name, err)
		}
	}()

	// Let it bind before the counters are read, or the first packets land on a
	// closed port and count as loss the relay never had a chance to prevent.
	select {
	case <-time.After(o.settle):
	case <-relayDone:
		return nil, fmt.Errorf("%s exited during startup (%s):\n%s",
			impl.Name, exitStatus(waitErr), relayOut.String())
	}

	before, err := sample()
	if err != nil {
		return nil, err
	}

	genArgs := []string{
		"-i", rig.GenIface,
		"-c", o.profile,
		"-duration", o.duration.String(),
		"-rate", strconv.FormatFloat(rateMbit, 'f', -1, 64),
		"-queues", strconv.Itoa(o.queues),
		"-cpus", o.cpus,
		"-stats", "0",
	}
	cmd := rig.Command(rig.NSGen, gen, genArgs...)
	// The same key as the relay, or every packet fails its MAC and the run
	// looks like a relay that forwards nothing.
	cmd.Env = append(os.Environ(), key.EnvVar+"="+impls.TestKeyHex)
	var genOut strings.Builder
	cmd.Stdout, cmd.Stderr = &genOut, &genOut
	// Only across the window the generator is running, so the mean is of a
	// relay doing its job rather than of one that has just started up.
	rss := watchRSS(relay.Process.Pid)
	cpuBefore, ok := readCPU(relay.Process.Pid)
	if !ok {
		rss.stop()
		return nil, fmt.Errorf("read the CPU time of %s from /proc", impl.Name)
	}
	start := time.Now()
	if err := cmd.Run(); err != nil {
		rss.stop()
		return nil, fmt.Errorf("loadgen: %w\n%s", err, genOut.String())
	}
	wall := time.Since(start)
	meanRSS := rss.stop()
	// A relay that exits mid-window leaves no /proc entry to read, and its
	// row would print a negative CPU figure for a run that did not happen.
	select {
	case <-relayDone:
		return nil, fmt.Errorf("%s exited during the window (%s):\n%s",
			impl.Name, exitStatus(waitErr), relayOut.String())
	default:
	}
	// CPU over the window only, for the same reason as the window itself:
	// what the relay burnt starting up and idling through the settle is not
	// the cost of forwarding, and it was showing up as a "core used" of 103%
	// on a process confined to one CPU. Read while the relay is alive, from
	// /proc, like everything else the runner knows about it.
	cpuAfter, ok := readCPU(relay.Process.Pid)
	if !ok {
		return nil, fmt.Errorf("read the CPU time of %s from /proc", impl.Name)
	}
	cpu := cpuAfter - cpuBefore

	// The window is the generator's transmit duration, not its lifetime.
	// The process spends about 0.6 s starting, which is mapping its UMEM,
	// signing its frames and loading its XDP program, and stopping,
	// with nothing on the wire either side; a 5 s run measured over the 5.6 s
	// the process existed reports every rate 11% low and every "core used" with it,
	// and the generator's own summary of 2.03 M pps at line rate came out in this
	// table as 1.80 M. The generator sends for exactly the duration it is
	// asked for, to the millisecond, so that is the window, and a process that
	// came back sooner did not do what it was asked.
	if wall < o.duration {
		return nil, fmt.Errorf("loadgen ran for %s, less than the %s it was asked for:\n%s",
			wall.Round(time.Millisecond), o.duration, genOut.String())
	}
	window := o.duration

	// While the relay is still alive: VmHWM is the kernel's own high-water mark,
	// so unlike the max of the samples it cannot be stepped over,
	// and unlike rusage's Maxrss it is read before the relay unmaps its
	// rings on the way out, which is what made Maxrss come back under the mean.
	peakRSS, ok := readPeakRSS(relay.Process.Pid)
	if !ok {
		return nil, fmt.Errorf("read the peak RSS of %s from /proc", impl.Name)
	}

	after, err := sample()
	if err != nil {
		return nil, err
	}

	stopRelay()
	if killed {
		return nil, fmt.Errorf("%s ignored SIGINT for %s and was killed; the dut was repaired "+
			"with `ethtool -X %s default`:\n%s", impl.Name, stopGrace, rig.DutInIface, relayOut.String())
	}

	return &result{
		impl:     impl.Name,
		rateMbit: rateMbit,
		window:   window,
		offered:  after.gen.Sub(before.gen),
		ingress:  after.in.Sub(before.in),
		egress:   after.out.Sub(before.out),
		sink:     after.sink.Sub(before.sink),
		udp:      after.udp.Sub(before.udp),
		relayCPU: cpu,
		relayOut: relayOut.String(),

		relayPeakRSS: peakRSS,
		relayMeanRSS: meanRSS,
	}, nil
}

// rssWatcher follows a process's resident set while the generator runs.
//
// There is nothing in rusage for a mean: Linux never fills in the
// integral-memory fields, and leaves ru_idrss and its neighbours at zero.
// So the mean is sampled, often enough that a window of a few seconds is
// hundreds of readings and rare enough that reading /proc does not register
// next to what is being measured. The peak is not sampled: see [readPeakRSS].
type rssWatcher struct {
	done chan struct{}
	mean chan uint64
}

// rssInterval is how often the resident set is read. A default window of five
// seconds is then a hundred samples, which is plenty for a mean of a number
// that barely moves once a relay has mapped its rings.
const rssInterval = 50 * time.Millisecond

func watchRSS(pid int) *rssWatcher {
	w := &rssWatcher{done: make(chan struct{}), mean: make(chan uint64, 1)}
	go func() {
		t := time.NewTicker(rssInterval)
		defer t.Stop()
		var sum, n uint64
		for {
			select {
			case <-w.done:
				if n == 0 {
					w.mean <- 0
					return
				}
				w.mean <- sum / n
				return
			case <-t.C:
				// A read that fails means the relay is gone, which the caller finds out
				// about in its own way; here it is simply a sample that does not happen.
				if b, ok := readRSS(pid); ok {
					sum += b
					n++
				}
			}
		}
	}()
	return w
}

// stop ends the sampling and returns the mean resident set in bytes,
// or zero if nothing was ever read.
func (w *rssWatcher) stop() uint64 {
	select {
	case <-w.done:
		// Already stopped; the mean has been taken.
		return 0
	default:
	}
	close(w.done)
	return <-w.mean
}

// readCPU is the process's CPU time so far, user plus system,
// from /proc/<pid>/stat: fields 14 and 15, in ticks of 1/USER_HZ. USER_HZ is 100 on
// Linux whatever the kernel's own tick is; it is part of the /proc ABI,
// which is why there is nothing to ask sysconf.
func readCPU(pid int) (time.Duration, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	// The command name sits in parentheses and may contain spaces,
	// so the fields are counted from after the closing one:
	// state is field 3, so field n is at index n-3.
	rest := string(b)
	if i := strings.LastIndexByte(rest, ')'); i >= 0 {
		rest = rest[i+1:]
	}
	f := strings.Fields(rest)
	if len(f) < 13 {
		return 0, false
	}
	utime, err1 := strconv.ParseUint(f[11], 10, 64)
	stime, err2 := strconv.ParseUint(f[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	const tick = time.Second / 100
	return time.Duration(utime+stime) * tick, true
}

// readPeakRSS returns VmHWM from /proc/<pid>/status in bytes. It must run
// before process exit. VmHWM includes mapped rings and UMEM; cgroup memory.peak
// omits socket-accounted pages, and rusage can retain a pre-exec high-water mark.
func readPeakRSS(pid int) (uint64, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return 0, false
	}
	for line := range strings.Lines(string(b)) {
		rest, ok := strings.CutPrefix(line, "VmHWM:")
		if !ok {
			continue
		}
		// "VmHWM:\t   40296 kB"
		fields := strings.Fields(rest)
		if len(fields) < 1 {
			return 0, false
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0, false
		}
		return kb * 1024, true
	}
	return 0, false
}

// readRSS is the process's resident set in bytes, from the second field of
// /proc/<pid>/statm, which is resident pages. statm rather than status because
// it is seven numbers rather than fifty labelled lines, and this is read
// twenty times a second; the two agree exactly, as does ps.
//
// pidstat -r is the tool that does this job, and is not used for it:
// its interval is whole seconds, so over a default five-second window
// it would average five readings against this one's hundred.
func readRSS(pid int) (uint64, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/statm")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(b))
	if len(fields) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return pages * uint64(os.Getpagesize()), true
}

// mib formats a byte count in mebibytes. The unit is in the header rather than
// in every cell, and it does not change between rows: a column that switches
// from kB to MB cannot be read down, which is the only way anyone reads it.
func mib(b uint64) string {
	if b == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f", float64(b)/(1<<20))
}

// snapshot is every counter the sweep reads, at one instant.
type snapshot struct {
	gen, in, out, sink rig.Counters
	udp                rig.UDPStats
}

func sample() (snapshot, error) {
	var s snapshot
	for _, c := range []struct {
		ns, iface string
		dst       *rig.Counters
	}{
		{rig.NSGen, rig.GenIface, &s.gen},
		{rig.NSDut, rig.DutInIface, &s.in},
		{rig.NSDut, rig.DutOutIface, &s.out},
		{rig.NSSink, rig.SinkIface, &s.sink},
	} {
		v, err := rig.ReadCounters(c.ns, c.iface)
		if err != nil {
			return s, err
		}
		*c.dst = v
	}
	udp, err := rig.ReadUDPStats(rig.NSDut)
	if err != nil {
		return s, err
	}
	s.udp = udp
	return s, nil
}

func parseRates(s string) ([]float64, error) {
	var out []float64
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		v, err := strconv.ParseFloat(f, 64)
		if err != nil {
			return nil, fmt.Errorf("-rates: %q: %w", f, err)
		}
		if v < 0 {
			return nil, fmt.Errorf("-rates: %q is negative", f)
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, errors.New("-rates: no rates given")
	}
	return out, nil
}

// exitStatus describes how a process ended, for a message about
// one that ended when it should still have been running.
// A nil error is a clean exit, which is still wrong there.
func exitStatus(err error) string {
	if err == nil {
		return "exit status 0"
	}
	return err.Error()
}

func rateLabel(mbit float64) string {
	if mbit == 0 {
		return "unlimited"
	}
	return fmt.Sprintf("%g Mbit/s", mbit)
}

// si formats a count with a metric suffix for a table cell. It differs from
// relaystats' si, whose padding keeps a relay's own lines aligned the way
// relay-c and relay-rs print them; here the row format does the aligning.
func si(v float64) string {
	switch {
	case v >= 1e6:
		return fmt.Sprintf("%.2f M", v/1e6)
	case v >= 1e3:
		return fmt.Sprintf("%.2f k", v/1e3)
	default:
		return fmt.Sprintf("%.0f", v)
	}
}
