package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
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
		fmt.Fprintf(os.Stderr, "perfstat: %v\n", err)
		os.Exit(1)
	}
}

type options struct {
	profile  string
	rates    string
	window   time.Duration
	settle   time.Duration
	cpus     string
	queues   int
	quietRig bool
	topdown  bool
	record   bool
	symbols  int
	tscGHz   float64
	outDir   string

	dutCPUs string
}

// A counter window. The core has eight programmable counters, but the
// events that can sample (mem_inst_retired, mem_load_retired, ld_blocks,
// frontend_retired and their kind) are confined to counters 0 to 3, and the
// three frontend_retired events share one MSR, so each needs its own window.
// A window that breaks a constraint is multiplexed: perf time-slices the
// events and scales the counts, and prints the share of the window each
// event was counted in the CSV's fifth column. Every group here measured
// 100% for every event on the rig (`perf stat -C 4 -x, -e <group> -- sleep
// 1`), and [parseStat] fails the run if one does not. The fixed counters
// (cycles, instructions, ref-cycles, slots) are free.
var groups = []string{
	"cycles,instructions,ref-cycles,cycles:u,cycles:k,instructions:u,instructions:k",
	"br_inst_retired.all_branches,br_misp_retired.all_branches,br_inst_retired.near_call,br_inst_retired.near_return,br_inst_retired.indirect,machine_clears.count,int_misc.clear_resteer_cycles,uops_issued.any",
	"mem_inst_retired.all_loads,mem_inst_retired.all_stores,mem_load_retired.l1_miss,mem_load_retired.fb_hit",
	"mem_load_retired.l2_hit,mem_load_retired.l2_miss,mem_load_retired.l3_hit,mem_load_retired.l3_miss",
	"frontend_retired.dsb_miss,idq.dsb_uops,idq.mite_uops,dtlb_load_misses.walk_completed",
	"frontend_retired.l1i_miss,L1-icache-load-misses,mem_inst_retired.stlb_miss_loads,ld_blocks.no_sr",
	"frontend_retired.itlb_miss,ld_blocks.store_forward,exe_activity.bound_on_stores,memory_activity.stalls_l1d_miss",
	"assists.any,l2_rqsts.all_demand_data_rd,l2_rqsts.demand_data_rd_miss,LLC-stores",
}

var topdownLevels = []string{"TopdownL1", "TopdownL2", "TopdownL3", "TopdownL4"}

// The rows of the per-packet table, grouped by subject rather than by the
// window that counted them. An event a machine does not have is left out
// rather than printed as zero; an event name this perf does not know fails
// the run. TestEventOrderMatchesGroups keeps this list and [groups] equal.
var eventOrder = []string{
	"cycles", "instructions", "ref-cycles", "cycles:u", "cycles:k", "instructions:u", "instructions:k",
	"br_inst_retired.all_branches", "br_misp_retired.all_branches", "br_inst_retired.near_call",
	"br_inst_retired.near_return", "br_inst_retired.indirect", "machine_clears.count",
	"int_misc.clear_resteer_cycles", "uops_issued.any",
	"mem_inst_retired.all_loads", "mem_inst_retired.all_stores", "mem_load_retired.l1_miss",
	"mem_load_retired.fb_hit", "mem_load_retired.l2_hit", "mem_load_retired.l2_miss",
	"mem_load_retired.l3_hit", "mem_load_retired.l3_miss",
	"L1-icache-load-misses", "frontend_retired.dsb_miss", "frontend_retired.l1i_miss",
	"frontend_retired.itlb_miss", "idq.dsb_uops", "idq.mite_uops",
	"dtlb_load_misses.walk_completed", "mem_inst_retired.stlb_miss_loads",
	"ld_blocks.store_forward", "ld_blocks.no_sr", "exe_activity.bound_on_stores",
	"memory_activity.stalls_l1d_miss", "assists.any", "l2_rqsts.all_demand_data_rd",
	"l2_rqsts.demand_data_rd_miss", "LLC-stores",
}

func run() error {
	var o options
	flag.StringVar(&o.profile, "profile", "profiles/min.json", "generator traffic profile")
	flag.StringVar(&o.rates, "rates", "0", "offered rates in Mbit/s, comma separated; 0 means unlimited")
	flag.DurationVar(&o.window, "window", 5*time.Second, "length of each counter window")
	flag.DurationVar(&o.settle, "settle", 700*time.Millisecond, "time to let the relay start before load")
	flag.StringVar(&o.cpus, "cpus", "2", "CPUs to pin the generator's senders to")
	flag.IntVar(&o.queues, "queues", 1, "generator TX queues")
	flag.BoolVar(&o.quietRig, "quiet-rig", true,
		"keep the traffic source clear of the relay under test, as cmd/run does")
	flag.BoolVar(&o.topdown, "topdown", true, "take the four topdown levels as well as the counters")
	flag.BoolVar(&o.record, "record", true,
		"perf record cycles and instructions by symbol, and a pprof profile from a Go relay")
	flag.IntVar(&o.symbols, "symbols", 12, "symbols to list per relay")
	flag.Float64Var(&o.tscGHz, "tsc-ghz", 0, "TSC frequency in GHz; 0 reads the CPU's base frequency")
	flag.StringVar(&o.outDir, "out-dir", "", "where the raw perf output goes; default a fresh directory under the temp dir")
	flag.Usage = usage
	flag.Parse()

	selected, err := selectImpls(flag.Args())
	if err != nil {
		return err
	}
	if err := rig.Available(); err != nil {
		return err
	}
	if _, err := exec.LookPath("perf"); err != nil {
		return errors.New("perf is not installed")
	}
	rates, err := parseRates(o.rates)
	if err != nil {
		return err
	}
	cfg, err := loadgen.LoadConfig(o.profile)
	if err != nil {
		return err
	}
	if o.tscGHz == 0 {
		o.tscGHz = tscGHz()
	}
	if o.outDir == "" {
		o.outDir = filepath.Join(os.TempDir(), "perfstat-"+time.Now().Format("20060102-150405"))
	}
	if err := os.MkdirAll(o.outDir, 0o755); err != nil {
		return err
	}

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

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)

	if o.quietRig {
		if o.dutCPUs, err = deploy.DutCPUs(o.cpus); err != nil {
			return fmt.Errorf("-quiet-rig: %w", err)
		}
		restore, err := deploy.QuietRig(o.dutCPUs)
		if err != nil {
			return fmt.Errorf("-quiet-rig: %w", err)
		}
		defer restore()
	}

	var results []*measurement
	for _, impl := range selected {
		restore, err := deploy.Apply(impl.Tuning, o.dutCPUs, o.cpus)
		if err != nil {
			return fmt.Errorf("%s: %w", impl.Name, err)
		}
		for _, rate := range rates {
			select {
			case s := <-stop:
				restore()
				return fmt.Errorf("interrupted (%s)", s)
			default:
			}
			progress("%s at %s", impl.Name, rateLabel(rate))
			m, err := measure(impl, bins[impl.Name], gen, &o, rate)
			if err != nil {
				restore()
				return fmt.Errorf("%s at %s: %w", impl.Name, rateLabel(rate), err)
			}
			results = append(results, m)
		}
		restore()
	}

	w := bufio.NewWriter(os.Stdout)
	report(w, selected, cfg, &o, rates, results)
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write the report: %w", err)
	}
	return nil
}

func progress(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "perfstat: "+format+"\n", args...)
}

// selectImpls resolves the names given, or every deployment the registry pins
// to a CPU. Counting per CPU needs to know which CPU, which is why a stock
// deployment cannot be measured this way.
func selectImpls(names []string) ([]impls.Impl, error) {
	var selected []impls.Impl
	if len(names) == 0 {
		for _, impl := range impls.All {
			if impl.Envs.Has(impls.Rig) && impl.Tuning != nil && impl.Tuning.RelayCPU >= 0 {
				selected = append(selected, impl)
			}
		}
		if len(selected) == 0 {
			return nil, errors.New("no registered deployment is pinned to a CPU")
		}
		return selected, nil
	}
	for _, name := range names {
		impl, err := impls.Find(name)
		if err != nil {
			return nil, err
		}
		if !impl.Envs.Has(impls.Rig) {
			return nil, fmt.Errorf("%s does not run on the rig", name)
		}
		if impl.Tuning == nil || impl.Tuning.RelayCPU < 0 {
			return nil, fmt.Errorf("%s is not pinned to a CPU by its registry entry; "+
				"perfstat counts per CPU and needs to know which", name)
		}
		selected = append(selected, impl)
	}
	return selected, nil
}

// measurement is everything counted for one relay at one offered rate.
type measurement struct {
	impl string
	rate float64

	offeredPps, forwardedPps float64
	// events is each counter divided by the packets forwarded in its window;
	// totals is the counter itself, and packets what it was divided by.
	events  map[string]float64
	totals  map[string]float64
	packets map[string]uint64
	// metrics is the topdown breakdown, in percent of slots, by tma_ name.
	metrics map[string]float64
	// metricEnabled is, per topdown level, the smallest share of the window
	// any of its events was counted for. Below 100 the level was multiplexed
	// and its rows are perf's scaled estimates.
	metricEnabled map[string]float64

	// From perf record: the share of cycles and of instructions by symbol.
	cyclesBy, insnsBy []symShare
	pprof             string
	relayOut          string
	dir               string
}

type symShare struct {
	sym string
	pct float64
}

// measure runs one relay under one offered load and takes every window
// against that one instance: the counter groups, the topdown levels, and the
// recording.
func measure(impl impls.Impl, bin, gen string, o *options, rate float64) (*measurement, error) {
	m := &measurement{
		impl:          impl.Name,
		rate:          rate,
		events:        map[string]float64{},
		totals:        map[string]float64{},
		packets:       map[string]uint64{},
		metrics:       map[string]float64{},
		metricEnabled: map[string]float64{},
		dir:           filepath.Join(o.outDir, impl.Name+"-"+dirLabel(rate)),
	}
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return nil, err
	}
	cpu := strconv.Itoa(impl.Tuning.RelayCPU)

	// Windows: the counter groups, the topdown levels, the recording.
	type window struct {
		kind string // "stat", "metric", "record"
		arg  string
		file string
	}
	var windows []window
	for i, g := range groups {
		windows = append(windows, window{"stat", g, filepath.Join(m.dir, fmt.Sprintf("g%d.csv", i+1))})
	}
	if o.topdown {
		for _, l := range topdownLevels {
			windows = append(windows, window{"metric", l, filepath.Join(m.dir, l+".csv")})
		}
	}
	if o.record {
		windows = append(windows, window{"record", "", filepath.Join(m.dir, "perf.data")})
	}
	const gap = 500 * time.Millisecond
	const ramp = 1500 * time.Millisecond
	duration := time.Duration(len(windows))*(o.window+gap) + ramp + 2*time.Second

	// The relay, exactly as cmd/run starts it, plus a pprof profile if it is
	// Go and asked for: every Go relay takes -cpuprofile, for pgo.sh's sake.
	params := impls.Params{
		ListenAddr:   rig.DutListen,
		EgressAddr:   rig.DutEgress,
		IngressIface: rig.DutInIface,
		EgressIface:  rig.DutOutIface,
		NextHop:      rig.SinkAddr,
	}
	args := impl.Args(params)
	isGo := impl.Build == nil
	pprofPath := filepath.Join(m.dir, "cpu.pprof")
	if o.record && isGo {
		args = append(args, "-cpuprofile", pprofPath)
	}
	relay := deploy.RelayCommand(impl, bin, args, o.dutCPUs)
	relay.Env = append(os.Environ(), key.EnvVar+"="+impls.TestKeyHex)
	relay.Env = append(relay.Env, impl.Tuning.Env...)
	var relayOut strings.Builder
	relay.Stdout, relay.Stderr = &relayOut, &relayOut
	relay.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := relay.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", impl.Name, err)
	}
	relayDone := make(chan struct{})
	// Ordered by the close of relayDone, as in cmd/run.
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
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-relay.Process.Pid, syscall.SIGKILL)
			<-relayDone
			killed = true
		}
	}
	// A killed or failed relay did not restore the RSS table it collapsed,
	// and the next relay in the report would be measured on one queue.
	defer func() {
		stopRelay()
		if !killed && waitErr == nil {
			return
		}
		fmt.Fprintf(os.Stderr, "perfstat: %s stopped uncleanly (%s); repairing the dut\n",
			impl.Name, exitStatus(waitErr))
		if err := deploy.RepairRig(); err != nil {
			fmt.Fprintf(os.Stderr, "perfstat: repair the dut: %v\n", err)
		}
	}()
	select {
	case <-time.After(o.settle):
	case <-relayDone:
		return nil, fmt.Errorf("%s exited during startup (%s):\n%s",
			impl.Name, exitStatus(waitErr), relayOut.String())
	}
	// The forwarding thread's pid, for perf record: the process is what
	// taskset started, and `ip netns exec` execs the relay in place, so the
	// pid is the relay's.
	pid := relay.Process.Pid

	genCmd := rig.Command(rig.NSGen, gen,
		"-i", rig.GenIface, "-c", o.profile,
		"-duration", duration.String(),
		"-rate", strconv.FormatFloat(rate, 'f', -1, 64),
		"-queues", strconv.Itoa(o.queues), "-cpus", o.cpus, "-stats", "0")
	genCmd.Env = append(os.Environ(), key.EnvVar+"="+impls.TestKeyHex)
	var genOut strings.Builder
	genCmd.Stdout, genCmd.Stderr = &genOut, &genOut
	if err := genCmd.Start(); err != nil {
		return nil, fmt.Errorf("loadgen: %w", err)
	}
	genDone := make(chan error, 1)
	go func() { genDone <- genCmd.Wait() }()
	time.Sleep(ramp)

	for _, win := range windows {
		before, err := counters()
		if err != nil {
			return nil, err
		}
		var cmd *exec.Cmd
		secs := strconv.FormatFloat(o.window.Seconds(), 'f', -1, 64)
		switch win.kind {
		case "stat":
			cmd = exec.Command("perf", "stat", "-C", cpu, "-e", win.arg, "-x,", "-o", win.file, "--", "sleep", secs)
		case "metric":
			cmd = exec.Command("perf", "stat", "-C", cpu, "-M", win.arg, "-x,", "-o", win.file, "--", "sleep", secs)
		case "record":
			cmd = exec.Command("perf", "record", "-q", "-e", "cycles,instructions", "-c", "200003",
				"-p", strconv.Itoa(pid), "-o", win.file, "--", "sleep", secs)
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("%s: %w\n%s", strings.Join(cmd.Args, " "), err, out)
		}
		after, err := counters()
		if err != nil {
			return nil, err
		}
		// The generator's run is budgeted to outlast every window, spawn
		// times included. If it did not, this window counted a relay that
		// was idle for part of it.
		select {
		case err := <-genDone:
			return nil, fmt.Errorf("the generator stopped before the %s window ended (%s); its output:\n%s",
				filepath.Base(win.file), exitStatus(err), genOut.String())
		default:
		}
		rx, tx := after.rx-before.rx, after.tx-before.tx
		if tx == 0 {
			return nil, fmt.Errorf("the relay forwarded nothing during a window; its output:\n%s", relayOut.String())
		}
		if m.forwardedPps == 0 {
			m.offeredPps = float64(rx) / o.window.Seconds()
			m.forwardedPps = float64(tx) / o.window.Seconds()
		}
		switch win.kind {
		case "stat":
			if _, err := parseStat(win.file, tx, m, true); err != nil {
				return nil, err
			}
		case "metric":
			enabled, err := parseStat(win.file, tx, m, false)
			if err != nil {
				return nil, err
			}
			m.metricEnabled[win.arg] = enabled
		}
		time.Sleep(gap)
	}

	if err := <-genDone; err != nil {
		return nil, fmt.Errorf("loadgen: %w\n%s", err, genOut.String())
	}
	stopRelay()
	m.relayOut = relayOut.String()

	if o.record {
		var err error
		m.cyclesBy, m.insnsBy, err = symbols(filepath.Join(m.dir, "perf.data"))
		if err != nil {
			return nil, err
		}
		if isGo {
			m.pprof = pprofTop(bin, pprofPath, o.symbols)
		}
	}
	return m, nil
}

type nicCount struct{ rx, tx uint64 }

// counters reads the two DUT ports: what came in, and what the relay put out.
func counters() (nicCount, error) {
	in, err := rig.ReadCounters(rig.NSDut, rig.DutInIface)
	if err != nil {
		return nicCount{}, err
	}
	out, err := rig.ReadCounters(rig.NSDut, rig.DutOutIface)
	if err != nil {
		return nicCount{}, err
	}
	return nicCount{rx: in.RxPackets, tx: out.TxPackets}, nil
}

// parseStat reads one perf stat -x, file into m: every counter divided by the
// packets forwarded in its window, and every tma_ metric as printed. It
// returns the smallest share of the window any event was counted for, which
// is 100 unless perf multiplexed the window. With strict set, anything below
// 100 is an error: a counter window is meant to be counted, not estimated,
// and the fix is to split the group in [groups].
//
// The CSV is value, unit, event, run time, percent of time enabled, metric
// value, metric unit. A metric line may carry no counter value at all.
func parseStat(path string, packets uint64, m *measurement, strict bool) (float64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	minEnabled := 100.0
	var multiplexed []string
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ",")
		if len(f) >= 7 && strings.Contains(f[6], "tma_") {
			name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(f[6]), "%"))
			if v, err := strconv.ParseFloat(f[5], 64); err == nil {
				m.metrics[name] = v
			}
		}
		if len(f) < 5 || f[2] == "" {
			continue
		}
		// Skips the events perf prints as <not counted> or <not supported>.
		v, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			continue
		}
		if enabled, err := strconv.ParseFloat(f[4], 64); err == nil {
			if enabled < 100 {
				multiplexed = append(multiplexed, fmt.Sprintf("%s %.0f%%", f[2], enabled))
			}
			minEnabled = min(minEnabled, enabled)
		}
		ev := f[2]
		if strings.HasPrefix(ev, "topdown-") || strings.ToUpper(ev) == ev && strings.Contains(ev, ".") {
			// The topdown windows' raw slots and helper events.
			continue
		}
		m.totals[ev] = v
		m.packets[ev] = packets
		m.events[ev] = v / float64(packets)
	}
	if strict && len(multiplexed) > 0 {
		return minEnabled, fmt.Errorf("%s: perf multiplexed the window, so these counts are estimates: %s; "+
			"split the group in cmd/perfstat/main.go so every event is counted for 100%% of it",
			filepath.Base(path), strings.Join(multiplexed, ", "))
	}
	return minEnabled, nil
}

var (
	eventHeader = regexp.MustCompile(`of event '([^']+)'`)
	shareLine   = regexp.MustCompile(`^\s*([0-9.]+)%\s+\[([.k])\]\s+(.*)$`)
)

// symbols reads both recorded events from perf report. It uses rustfilt when
// installed because this perf cannot demangle Rust v0 symbols.
func symbols(data string) (cycles, insns []symShare, err error) {
	out, err := exec.Command("perf", "report", "-i", data, "--stdio", "--sort", "sym",
		"--percent-limit", "0.2").Output()
	if err != nil {
		return nil, nil, fmt.Errorf("perf report: %w", err)
	}
	text := string(out)
	if rf, err := exec.LookPath("rustfilt"); err == nil {
		cmd := exec.Command(rf)
		cmd.Stdin = strings.NewReader(text)
		if demangled, err := cmd.Output(); err == nil {
			text = string(demangled)
		}
	}
	var cur *[]symShare
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\n")
		if h := eventHeader.FindStringSubmatch(line); h != nil {
			switch h[1] {
			case "cycles":
				cur = &cycles
			case "instructions":
				cur = &insns
			default:
				cur = nil
			}
			continue
		}
		s := shareLine.FindStringSubmatch(line)
		if s == nil || cur == nil {
			continue
		}
		pct, _ := strconv.ParseFloat(s[1], 64)
		sym := demangleV0(strings.TrimSpace(s[3]))
		if s[2] == "k" {
			sym = "[kernel] " + sym
		}
		*cur = append(*cur, symShare{sym, pct})
	}
	return cycles, insns, nil
}

// demangleV0 makes a Rust v0 symbol readable when perf could not: the path
// elements are length-prefixed identifiers, and everything else is skipped,
// which is the tags, the crate hash after "Cs", the disambiguators after "s"
// and the back references after "B", each ending in "_". It is a heuristic,
// enough for `sha2::sha256::compress256` and `rs_afxdp::forward`; anything it
// cannot read is returned as it came.
func demangleV0(sym string) string {
	if !strings.HasPrefix(sym, "_R") {
		return sym
	}
	var parts []string
	for i := 2; i < len(sym); {
		c := sym[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(sym) && sym[j] >= '0' && sym[j] <= '9' {
				j++
			}
			n, err := strconv.Atoi(sym[i:j])
			if err != nil || n == 0 {
				return sym
			}
			// An identifier that starts with a digit or an underscore is
			// written with a leading underscore of its own.
			if j < len(sym) && sym[j] == '_' {
				j++
			}
			if j+n > len(sym) {
				return sym
			}
			parts = append(parts, sym[j:j+n])
			i = j + n
		case c == 'C' && i+1 < len(sym) && sym[i+1] == 's', c == 's', c == 'B':
			k := strings.IndexByte(sym[i:], '_')
			if k < 0 {
				return sym
			}
			i += k + 1
		default:
			i++
		}
	}
	if len(parts) == 0 {
		return sym
	}
	return strings.Join(parts, "::")
}

// pprofTop is `go tool pprof -top` of a Go relay's own profile, as text.
func pprofTop(bin, profile string, n int) string {
	tool, err := deploy.GoTool()
	if err != nil {
		return "(" + err.Error() + ")"
	}
	out, err := exec.Command(tool, "tool", "pprof", "-top", "-nodecount="+strconv.Itoa(n), bin, profile).CombinedOutput()
	if err != nil {
		return fmt.Sprintf("(pprof: %v)\n%s", err, out)
	}
	// Drop the file header; the table carries its own.
	text := string(out)
	if i := strings.Index(text, "      flat"); i >= 0 {
		text = text[i:]
	}
	return strings.TrimRight(text, "\n")
}

func report(w *bufio.Writer, selected []impls.Impl, cfg loadgen.Config, o *options, rates []float64, results []*measurement) {
	implNames := make([]string, len(selected))
	for i, impl := range selected {
		implNames[i] = impl.Name
	}
	_, _ = fmt.Fprintf(w, "# What the core does per packet: %s\n\n", strings.Join(implNames, ", "))
	_, _ = fmt.Fprintf(w, "Measured %s with `cmd/perfstat` on the rig: %s, %s, %s, `perf` %s.\n\n",
		time.Now().Format("2006-01-02 15:04"), cpuModel(), kernel(), runtime.Version(), perfVersion())

	_, _ = fmt.Fprintf(w, "## Method\n\n")
	_, _ = fmt.Fprintf(w, "Each relay ran in its own tuned deployment from the registry:\n\n")
	for _, impl := range selected {
		_, _ = fmt.Fprintf(w, "- `%s`: %s\n", impl.Name, impl.Tuning)
	}
	_, _ = fmt.Fprintf(w, "\n")
	if o.quietRig {
		_, _ = fmt.Fprintf(w, "The rig was quiet: generator NIC interrupts on CPU %d, sink NIC interrupts on CPU %d, "+
			"relays and DUT NIC interrupts confined to CPUs %s. ", deploy.GenIRQCPU, deploy.SinkIRQCPU, o.dutCPUs)
	}
	_, _ = fmt.Fprintf(w, "The generator sent `%s` (", o.profile)
	for i, s := range cfg.Streams {
		frame, payload := s.Lengths()
		if i > 0 {
			_, _ = fmt.Fprintf(w, "; ")
		}
		_, _ = fmt.Fprintf(w, "%s: %d-byte frames, %d-byte payload, weight %d", s.Name, frame, payload, s.Weight)
	}
	_, _ = fmt.Fprintf(w, ") from CPU %s over %d queue(s).\n\n", o.cpus, o.queues)
	_, _ = fmt.Fprintf(w, "Counters were read with `perf stat -C <relay CPU>` in %s windows of at most eight events, "+
		"grouped by counter constraint so that nothing multiplexes: every counter below was enabled for 100%% of its "+
		"window, which `perf stat -x,` reports and `cmd/perfstat` checks. Each count is divided by the packets the "+
		"egress NIC's `tx_packets_phy` counted in the same window. So \"per packet\" is per forwarded packet as the "+
		"wire saw it, and the kernel work done on the relay's behalf is included. ", o.window)
	if o.topdown {
		_, _ = fmt.Fprintf(w, "Topdown metrics are `perf stat -M TopdownL1` to `L4` on the same CPU. A level needs "+
			"more events than the core has counters, so perf multiplexes it and scales the counts; the topdown "+
			"section says what share of its window each level was counted for. Levels 3 and 4 are heuristic as well "+
			"(the store-forwarding block cost is estimated at 13 cycles each). ")
	}
	if o.record {
		_, _ = fmt.Fprintf(w, "Symbol shares are `perf record -e cycles,instructions -p <relay>` over one window, and inherit "+
			"perf's one-instruction skid: a stall lands on the instruction after the load that caused it. ")
	}
	_, _ = fmt.Fprintf(w, "Time per packet is `ref-cycles` at the %.2f GHz TSC; the core clock row is `cycles` over `ref-cycles`.\n\n", o.tscGHz)

	for _, rate := range rates {
		var ms []*measurement
		for _, m := range results {
			if m.rate == rate {
				ms = append(ms, m)
			}
		}
		if len(ms) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(w, "## Offered %s\n\n", rateLabel(rate))

		_, _ = fmt.Fprintf(w, "### Per forwarded packet\n\n")
		rows := [][]string{
			row("offered, M pps", ms, func(m *measurement) string { return fmt.Sprintf("%.2f", m.offeredPps/1e6) }),
			row("forwarded, M pps", ms, func(m *measurement) string { return fmt.Sprintf("%.2f", m.forwardedPps/1e6) }),
			row("ns per packet", ms, func(m *measurement) string { return derive(m, o, "ns") }),
			row("core clock, GHz", ms, func(m *measurement) string { return derive(m, o, "ghz") }),
		}
		for _, ev := range eventOrder {
			present := false
			for _, m := range ms {
				if _, ok := m.events[ev]; ok {
					present = true
				}
			}
			if !present {
				continue
			}
			rows = append(rows, row(ev, ms, func(m *measurement) string {
				v, ok := m.events[ev]
				if !ok {
					return "-"
				}
				return perPacket(v)
			}))
		}
		table(w, append([]string{"per forwarded packet"}, names(ms)...), rows)

		_, _ = fmt.Fprintf(w, "### Derived\n\n")
		derived := [][]string{}
		for _, d := range []struct{ label, key string }{
			{"IPC (instructions / cycles)", "ipc"},
			{"uops issued per instruction", "uopi"},
			{"kernel share of cycles", "kern"},
			{"branch mispredicts per 1000 branches", "misp"},
			{"calls per packet", "calls"},
			{"L1d misses per packet (l1_miss + fb_hit)", "l1"},
			{"uops from the DSB (decoded cache)", "dsb"},
			{"store-forwarding blocks per packet", "sfb"},
		} {
			derived = append(derived, row(d.label, ms, func(m *measurement) string { return derive(m, o, d.key) }))
		}
		table(w, append([]string{"derived"}, names(ms)...), derived)

		if o.topdown {
			_, _ = fmt.Fprintf(w, "### Topdown, share of pipeline slots\n\n")
			l12 := [][]string{}
			for _, k := range []string{"tma_retiring", "tma_frontend_bound", "tma_bad_speculation", "tma_backend_bound",
				"tma_light_operations", "tma_heavy_operations", "tma_fetch_latency", "tma_fetch_bandwidth",
				"tma_branch_mispredicts", "tma_machine_clears", "tma_memory_bound", "tma_core_bound"} {
				l12 = append(l12, metricRow(k, ms))
			}
			table(w, append([]string{"level 1 and 2"}, names(ms)...), l12)
			_, _ = fmt.Fprintf(w, "Share of the window each level's events were counted for; below 100%% perf "+
				"multiplexed the level and the rows are scaled estimates:\n\n")
			enabled := [][]string{}
			for _, l := range topdownLevels {
				enabled = append(enabled, row(l, ms, func(m *measurement) string {
					v, ok := m.metricEnabled[l]
					if !ok {
						return "-"
					}
					return fmt.Sprintf("%.0f%%", v)
				}))
			}
			table(w, append([]string{"level"}, names(ms)...), enabled)
			_, _ = fmt.Fprintf(w, "Levels 3 and 4, the rows that ever exceed 2%% of slots for one of the relays:\n\n")
			var keys []string
			seen := map[string]bool{}
			for _, m := range ms {
				for k, v := range m.metrics {
					if v >= 2 && !seen[k] && !isLevel12(k) {
						seen[k] = true
						keys = append(keys, k)
					}
				}
			}
			sort.Strings(keys)
			l34 := [][]string{}
			for _, k := range keys {
				l34 = append(l34, metricRow(k, ms))
			}
			table(w, append([]string{"level 3 and 4"}, names(ms)...), l34)
		}

		if o.record {
			_, _ = fmt.Fprintf(w, "### Where the cycles and instructions go\n\n")
			for _, m := range ms {
				_, _ = fmt.Fprintf(w, "`%s`, per forwarded packet (%.0f cycles, %.0f instructions):\n\n",
					m.impl, m.events["cycles"], m.events["instructions"])
				table(w, []string{"symbol", "cycles", "share", "instructions", "share"}, symbolRows(m, o.symbols))
			}
			_, _ = fmt.Fprintf(w, "Each table is the top %d symbols by cycles and the top %d by instructions. "+
				"A `-` is a symbol below `perf report`'s 0.2%% limit for that event.\n\n", o.symbols, o.symbols)
			for _, m := range ms {
				if m.pprof == "" {
					continue
				}
				_, _ = fmt.Fprintf(w, "`%s`, its own profile (`go tool pprof -top`):\n\n```\n%s\n```\n\n", m.impl, m.pprof)
			}
		}
	}

	_, _ = fmt.Fprintf(w, "## Raw output\n\n")
	_, _ = fmt.Fprintf(w, "Under `%s`, one directory per relay and rate: `g1.csv` to `g%d.csv` are the counter windows", o.outDir, len(groups))
	if o.topdown {
		_, _ = fmt.Fprintf(w, ", `TopdownL1.csv` to `TopdownL4.csv` the topdown levels")
	}
	if o.record {
		_, _ = fmt.Fprintf(w, ", `perf.data` the recording, `cpu.pprof` a Go relay's profile")
	}
	_, _ = fmt.Fprintf(w, ".\n\n")
	for _, m := range results {
		_, _ = fmt.Fprintf(w, "<details><summary><code>%s</code> at %s: what the relay printed</summary>\n\n```\n%s\n```\n\n</details>\n\n",
			m.impl, rateLabel(m.rate), strings.TrimSpace(m.relayOut))
	}
}

func names(ms []*measurement) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = "`" + m.impl + "`"
	}
	return out
}

func row(label string, ms []*measurement, f func(*measurement) string) []string {
	r := []string{label}
	for _, m := range ms {
		r = append(r, f(m))
	}
	return r
}

func metricRow(k string, ms []*measurement) []string {
	return row(k, ms, func(m *measurement) string {
		v, ok := m.metrics[k]
		if !ok {
			return "-"
		}
		return fmt.Sprintf("%.1f%%", v)
	})
}

func isLevel12(k string) bool {
	switch k {
	case "tma_retiring", "tma_frontend_bound", "tma_bad_speculation", "tma_backend_bound",
		"tma_light_operations", "tma_heavy_operations", "tma_fetch_latency", "tma_fetch_bandwidth",
		"tma_branch_mispredicts", "tma_machine_clears", "tma_memory_bound", "tma_core_bound":
		return true
	}
	return false
}

// perPacket prints a per-packet count with the precision it deserves: whole
// numbers above ten, three places below.
func perPacket(v float64) string {
	switch {
	case v >= 100:
		return fmt.Sprintf("%.0f", v)
	case v >= 10:
		return fmt.Sprintf("%.1f", v)
	default:
		return fmt.Sprintf("%.3f", v)
	}
}

func derive(m *measurement, o *options, key string) string {
	e := m.events
	need := func(ks ...string) bool {
		for _, k := range ks {
			if _, ok := e[k]; !ok {
				return false
			}
		}
		return true
	}
	switch key {
	case "ns":
		if need("ref-cycles") {
			return fmt.Sprintf("%.0f", e["ref-cycles"]/o.tscGHz)
		}
	case "ghz":
		if need("cycles", "ref-cycles") {
			return fmt.Sprintf("%.2f", e["cycles"]/e["ref-cycles"]*o.tscGHz)
		}
	case "ipc":
		if need("cycles", "instructions") {
			return fmt.Sprintf("%.2f", e["instructions"]/e["cycles"])
		}
	case "uopi":
		if need("uops_issued.any", "instructions") {
			return fmt.Sprintf("%.2f", e["uops_issued.any"]/e["instructions"])
		}
	case "kern":
		if need("cycles:u", "cycles:k") {
			return fmt.Sprintf("%.1f%%", e["cycles:k"]/(e["cycles:u"]+e["cycles:k"])*100)
		}
	case "misp":
		if need("br_misp_retired.all_branches", "br_inst_retired.all_branches") {
			return fmt.Sprintf("%.2f", e["br_misp_retired.all_branches"]/e["br_inst_retired.all_branches"]*1000)
		}
	case "calls":
		if need("br_inst_retired.near_call") {
			return fmt.Sprintf("%.1f", e["br_inst_retired.near_call"])
		}
	case "l1":
		if need("mem_load_retired.l1_miss", "mem_load_retired.fb_hit") {
			return fmt.Sprintf("%.2f + %.2f", e["mem_load_retired.l1_miss"], e["mem_load_retired.fb_hit"])
		}
	case "dsb":
		if need("idq.dsb_uops", "idq.mite_uops") {
			return fmt.Sprintf("%.0f%%", e["idq.dsb_uops"]/(e["idq.dsb_uops"]+e["idq.mite_uops"])*100)
		}
	case "sfb":
		if need("ld_blocks.store_forward") {
			return fmt.Sprintf("%.1f", e["ld_blocks.store_forward"])
		}
	}
	return "-"
}

// symbolRows merges the two shares by symbol, ordered by cycles, and scales
// them to the per-packet totals.
// symbolRows lists the top n symbols by cycles and then those of the top n
// by instructions not already listed, each with both shares. The lists are
// merged before they are cut, so a symbol in one top n still shows its share
// of the other event.
func symbolRows(m *measurement, n int) [][]string {
	type share struct {
		pct float64
		ok  bool
	}
	cycles, insns := map[string]share{}, map[string]share{}
	for _, s := range m.cyclesBy {
		cycles[s.sym] = share{s.pct, true}
	}
	for _, s := range m.insnsBy {
		insns[s.sym] = share{s.pct, true}
	}
	var order []string
	seen := map[string]bool{}
	for _, list := range [][]symShare{m.cyclesBy, m.insnsBy} {
		for _, s := range list[:min(n, len(list))] {
			if !seen[s.sym] {
				seen[s.sym] = true
				order = append(order, s.sym)
			}
		}
	}
	cell := func(sh share, perPacket float64) (string, string) {
		if !sh.ok {
			return "-", "-"
		}
		return fmt.Sprintf("%.0f", sh.pct/100*perPacket), fmt.Sprintf("%.1f%%", sh.pct)
	}
	cyc, ins := m.events["cycles"], m.events["instructions"]
	var rows [][]string
	for _, sym := range order {
		c, cs := cell(cycles[sym], cyc)
		i, is := cell(insns[sym], ins)
		rows = append(rows, []string{"`" + sym + "`", c, cs, i, is})
	}
	return rows
}

func table(w *bufio.Writer, header []string, rows [][]string) {
	_, _ = fmt.Fprintf(w, "| %s |\n", strings.Join(header, " | "))
	sep := make([]string, len(header))
	for i := range sep {
		sep[i] = "---"
	}
	_, _ = fmt.Fprintf(w, "| %s |\n", strings.Join(sep, " | "))
	for _, r := range rows {
		_, _ = fmt.Fprintf(w, "| %s |\n", strings.Join(r, " | "))
	}
	_, _ = fmt.Fprintf(w, "\n")
}

// tscGHz is the CPU's base frequency, which is the TSC's on the Intel parts
// this was written for. -tsc-ghz is the override where it is not.
func tscGHz() float64 {
	b, err := os.ReadFile("/sys/devices/system/cpu/cpu0/cpufreq/base_frequency")
	if err == nil {
		if khz, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); err == nil && khz > 0 {
			return khz / 1e6
		}
	}
	// Failing that, the nominal frequency in the model name: "@ 3.20GHz".
	if _, after, ok := strings.Cut(cpuModel(), "@ "); ok {
		if ghz, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(after), "GHz"), 64); err == nil {
			return ghz
		}
	}
	progress("cannot find the TSC frequency; pass -tsc-ghz; assuming 1 GHz")
	return 1
}

func cpuModel() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return "unknown CPU"
	}
	for line := range strings.Lines(string(b)) {
		if rest, ok := strings.CutPrefix(line, "model name"); ok {
			_, v, _ := strings.Cut(rest, ":")
			return strings.Join(strings.Fields(v), " ")
		}
	}
	return "unknown CPU"
}

func kernel() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown kernel"
	}
	return "Linux " + strings.TrimSpace(string(b))
}

func perfVersion() string {
	out, err := exec.Command("perf", "version").Output()
	if err != nil {
		return "?"
	}
	return strings.TrimSpace(strings.TrimPrefix(string(out), "perf version "))
}

func parseRates(s string) ([]float64, error) {
	var out []float64
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		v, err := strconv.ParseFloat(f, 64)
		if err != nil || v < 0 {
			return nil, fmt.Errorf("bad rate %q", f)
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, errors.New("no rates")
	}
	return out, nil
}

// exitStatus describes how a process ended, for a message about one that ended
// when it should still have been running. A nil error is a clean exit, which is
// still wrong there.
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
	return fmt.Sprintf("%.0f Mbit/s", mbit)
}

// dirLabel is rateLabel for a directory name, which cannot hold a slash.
func dirLabel(mbit float64) string {
	if mbit == 0 {
		return "unlimited"
	}
	return fmt.Sprintf("%.0fmbit", mbit)
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage: perfstat [flags] [deployment...] > report.md

Counts what the core does per forwarded packet for each deployment, in its own
tuned placement, and writes the comparison as Markdown to stdout. Needs root,
perf, and the namespaces from scripts/setup-net.sh. With no name given it
measures every deployment the registry pins to a CPU.

deployments: %s

flags:
`, strings.Join(impls.Names(), ", "))
	flag.PrintDefaults()
}
