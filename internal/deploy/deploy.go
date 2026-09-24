package deploy

import (
	"errors"
	"fmt"
	"go/build"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/romshark/toy-relay-afxdp/internal/impls"
	"github.com/romshark/toy-relay-afxdp/internal/rig"
)

// Apply applies a tuning and returns a function that restores the previous
// machine state. It rolls back completed steps when setup fails.
func Apply(t *impls.Tuning, dutCPUs, genCPUs string) (restore func(), err error) {
	var undo []func() error
	restore = func() {
		for _, u := range slices.Backward(undo) {
			if err := u(); err != nil {
				fmt.Fprintf(os.Stderr, "run: restoring the machine: %v\n", err)
			}
		}
	}
	defer func() {
		if err != nil {
			restore()
		}
	}()

	// Relay work must not contend with the traffic source.
	if err := checkCPUs(t, dutCPUs, genCPUs); err != nil {
		return nil, err
	}

	if t.Governor != "" {
		u, err := setGovernor(t.Governor)
		if err != nil {
			return nil, err
		}
		undo = append(undo, u)
	}
	for _, nic := range []struct {
		iface string
		cpu   int
	}{{rig.DutInIface, t.InIRQCPU}, {rig.DutOutIface, t.OutIRQCPU}} {
		iface := nic.iface
		if nic.cpu >= 0 {
			u, err := steerIRQs(rig.NSDut, iface, strconv.Itoa(nic.cpu))
			if err != nil {
				return nil, err
			}
			undo = append(undo, u)
		}
		if t.RxRing > 0 || t.TxRing > 0 {
			u, err := setRings(iface, t.RxRing, t.TxRing)
			if err != nil {
				return nil, err
			}
			undo = append(undo, u)
		}
	}
	return restore, nil
}

// RelayCommand starts a relay in the DUT namespace and configured CPU set.
// taskset and ip both exec their child, so process metrics describe the relay.
func RelayCommand(impl impls.Impl, bin string, args []string, dutCPUs string) *exec.Cmd {
	cmd := rig.Command(rig.NSDut, bin, args...)
	cpus := dutCPUs
	if impl.Tuning != nil && impl.Tuning.RelayCPU >= 0 {
		cpus = strconv.Itoa(impl.Tuning.RelayCPU)
	}
	if cpus == "" {
		return cmd
	}
	return exec.Command("taskset", append([]string{"-c", cpus}, cmd.Args...)...)
}

// checkCPUs rejects relay and IRQ CPUs assigned to the generator or sink.
func checkCPUs(t *impls.Tuning, dutCPUs, genCPUs string) error {
	allowed := dutCPUs
	if allowed == "" {
		// A shared rig reserves only the generator's explicit CPU list.
		gen, err := parseCPUList(genCPUs)
		if err != nil {
			return fmt.Errorf("cannot parse generator CPUs %q: %w", genCPUs, err)
		}
		for _, c := range []int{t.RelayCPU, t.InIRQCPU, t.OutIRQCPU} {
			if slices.Contains(gen, c) {
				return fmt.Errorf(
					"tuning puts CPU %d to work, but the generator has it (-cpus %s)",
					c, genCPUs)
			}
		}
		return nil
	}
	set, err := parseCPUList(allowed)
	if err != nil {
		return err
	}
	for _, c := range []int{t.RelayCPU, t.InIRQCPU, t.OutIRQCPU} {
		if c >= 0 && !slices.Contains(set, c) {
			return fmt.Errorf("tuning puts CPU %d to work, but the DUT's CPUs are %s; "+
				"the rest belong to the generator and the sink", c, allowed)
		}
	}
	return nil
}

// parseCPUList reads the kernel's and taskset's list form: "0,4-11,16".
func parseCPUList(list string) ([]int, error) {
	var cpus []int
	for field := range strings.SplitSeq(strings.TrimSpace(list), ",") {
		if field == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(field, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || b < a {
			return nil, fmt.Errorf("bad CPU list %q", list)
		}
		for c := a; c <= b; c++ {
			cpus = append(cpus, c)
		}
	}
	return cpus, nil
}

// formatCPUList is parseCPUList's inverse, in the compact form taskset takes.
func formatCPUList(cpus []int) string {
	cpus = slices.Clone(cpus)
	slices.Sort(cpus)
	var parts []string
	for i := 0; i < len(cpus); {
		j := i
		for j+1 < len(cpus) && cpus[j+1] == cpus[j]+1 {
			j++
		}
		if j > i+1 {
			parts = append(parts, fmt.Sprintf("%d-%d", cpus[i], cpus[j]))
		} else {
			for k := i; k <= j; k++ {
				parts = append(parts, strconv.Itoa(cpus[k]))
			}
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// DutCPUs returns online CPUs that do not share a core with generator or sink work.
// Stock relays may use this set without contending with the traffic source.
func DutCPUs(genCPUs string) (string, error) {
	online, err := readCPUList("/sys/devices/system/cpu/online")
	if err != nil {
		return "", err
	}
	gen, err := parseCPUList(genCPUs)
	if err != nil {
		return "", fmt.Errorf("cannot parse generator CPUs %q: %w", genCPUs, err)
	}
	reserved := map[int]bool{}
	for _, c := range append(gen, GenIRQCPU, SinkIRQCPU) {
		for _, s := range siblings(c) {
			reserved[s] = true
		}
	}
	var dut []int
	for _, c := range online {
		if !reserved[c] {
			dut = append(dut, c)
		}
	}
	if len(dut) == 0 {
		return "", errors.New(
			"no CPUs left for the DUT once the generator and sink have theirs",
		)
	}
	return formatCPUList(dut), nil
}

// siblings is the CPU and every hyperthread that shares its core.
func siblings(cpu int) []int {
	list, err := readCPUList(fmt.Sprintf("%s/cpu%d/topology/thread_siblings_list",
		sysCPU, cpu))
	if err != nil {
		return []int{cpu}
	}
	return list
}

func readCPUList(path string) ([]int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseCPUList(string(b))
}

const sysCPU = "/sys/devices/system/cpu"

// setGovernor sets every CPU's cpufreq governor and returns a restore function.
func setGovernor(want string) (func() error, error) {
	paths, err := filepath.Glob(sysCPU + "/cpu[0-9]*/cpufreq/scaling_governor")
	if err != nil || len(paths) == 0 {
		return nil, fmt.Errorf(
			"no cpufreq governors under %s: this kernel does not expose them", sysCPU)
	}
	was := make(map[string]string, len(paths))
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		was[p] = strings.TrimSpace(string(b))
	}
	undo := func() error {
		var errs []error
		for p, v := range was {
			if err := os.WriteFile(p, []byte(v), 0); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	for _, p := range paths {
		if err := os.WriteFile(p, []byte(want), 0); err != nil {
			// Preserve the setup error; restore errors cannot replace it.
			_ = undo()
			return nil, fmt.Errorf("set governor %s: %w", want, err)
		}
	}
	return undo, nil
}

// CurrentGovernor returns CPU 0's governor, or an empty string if unavailable.
func CurrentGovernor() string {
	b, err := os.ReadFile(sysCPU + "/cpu0/cpufreq/scaling_governor")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// steerIRQs assigns every movable interrupt for an interface to cpus and returns
// a restore function. Network namespaces do not isolate PCI interrupt settings,
// so it resolves the device in ns and writes host /proc entries.
func steerIRQs(ns, iface string, cpus string) (func() error, error) {
	out, err := rig.Command(ns, "readlink", "/sys/class/net/"+iface+"/device").Output()
	if err != nil {
		return nil, fmt.Errorf("find %s's PCI device: %w", iface, err)
	}
	pci := filepath.Base(strings.TrimSpace(string(out)))
	irqs, err := filepath.Glob("/sys/bus/pci/devices/" + pci + "/msi_irqs/*")
	if err != nil || len(irqs) == 0 {
		return nil, fmt.Errorf("%s (%s) has no MSI interrupts", iface, pci)
	}

	was := make(map[string]string)
	target := []byte(cpus)
	for _, irq := range irqs {
		p := "/proc/irq/" + filepath.Base(irq) + "/smp_affinity_list"
		// Ignore vectors that the kernel does not expose or permit moving.
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if err := os.WriteFile(p, target, 0); err != nil {
			continue
		}
		was[p] = strings.TrimSpace(string(b))
	}
	if len(was) == 0 {
		return nil, fmt.Errorf("none of %s's %d interrupts accepted an affinity",
			iface, len(irqs))
	}
	return func() error {
		var errs []error
		for p, v := range was {
			if err := os.WriteFile(p, []byte(v), 0); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}, nil
}

// setRings sets nonzero descriptor ring depths and returns a restore function.
// Ring changes restart device queues, so both apply and restore wait for carrier.
func setRings(iface string, rx, tx int) (func() error, error) {
	wasRx, wasTx, err := ringSizes(iface)
	if err != nil {
		return nil, err
	}
	apply := func(rx, tx int) error {
		args := []string{"-G", iface}
		if rx > 0 {
			args = append(args, "rx", strconv.Itoa(rx))
		}
		if tx > 0 {
			args = append(args, "tx", strconv.Itoa(tx))
		}
		if out, err := rig.Command(
			rig.NSDut, "ethtool", args...,
		).CombinedOutput(); err != nil {
			return fmt.Errorf("ethtool %s: %w: %s",
				strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return waitCarrier(iface, 10*time.Second)
	}
	if err := apply(rx, tx); err != nil {
		return nil, err
	}
	return func() error {
		r, t := 0, 0
		if rx > 0 {
			r = wasRx
		}
		if tx > 0 {
			t = wasTx
		}
		return apply(r, t)
	}, nil
}

// ringSizes reads the current descriptor ring depths from ethtool -g.
func ringSizes(iface string) (rx, tx int, err error) {
	out, err := rig.Command(rig.NSDut, "ethtool", "-g", iface).Output()
	if err != nil {
		return 0, 0, fmt.Errorf("ethtool -g %s: %w", iface, err)
	}
	current := false
	for line := range strings.Lines(string(out)) {
		switch {
		case strings.HasPrefix(line, "Current hardware settings"):
			current = true
		case !current:
			continue
		case strings.HasPrefix(line, "RX:"):
			rx, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "RX:")))
		case strings.HasPrefix(line, "TX:"):
			tx, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "TX:")))
		}
	}
	if rx == 0 || tx == 0 {
		return 0, 0, fmt.Errorf("could not read %s's ring sizes from ethtool -g", iface)
	}
	return rx, tx, nil
}

// waitCarrier waits for local carrier and gives the peer 500 ms to settle.
func waitCarrier(iface string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := rig.Command(
			rig.NSDut, "cat", "/sys/class/net/"+iface+"/carrier",
		).Output()
		if err == nil && strings.TrimSpace(string(out)) == "1" {
			time.Sleep(500 * time.Millisecond)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%s: no carrier %s after resizing its rings", iface, timeout)
}

// GenIRQCPU and SinkIRQCPU isolate traffic-source interrupts from relay CPUs.
const (
	GenIRQCPU  = 1
	SinkIRQCPU = 3
)

// QuietRig isolates generator and sink interrupts from DUT work and returns
// a restore function. DUT interrupts remain spread across the DUT CPU set so
// stock socket relays retain RSS without contending with the traffic source.
func QuietRig(dut string) (restore func(), err error) {
	var undo []func() error
	restore = func() {
		for _, u := range slices.Backward(undo) {
			if err := u(); err != nil {
				fmt.Fprintf(os.Stderr, "run: restoring the rig: %v\n", err)
			}
		}
	}
	for _, nic := range []struct {
		ns, iface, cpus string
	}{
		{rig.NSGen, rig.GenIface, strconv.Itoa(GenIRQCPU)},
		{rig.NSSink, rig.SinkIface, strconv.Itoa(SinkIRQCPU)},
		{rig.NSDut, rig.DutInIface, dut},
		{rig.NSDut, rig.DutOutIface, dut},
	} {
		u, err := steerIRQs(nic.ns, nic.iface, nic.cpus)
		if err != nil {
			restore()
			return nil, err
		}
		undo = append(undo, u)
	}
	return restore, nil
}

// BuildImpl builds a registered deployment into bin/ and returns its absolute path.
func BuildImpl(impl impls.Impl) (string, error) {
	tool, err := GoTool()
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(filepath.Join("bin", impl.Name))
	if err != nil {
		return "", err
	}
	if b, err := impl.BuildCommand(tool, abs).CombinedOutput(); err != nil {
		return "", fmt.Errorf("build %s (%s): %w\n%s", impl.Name, impl.Pkg, err, b)
	}
	return abs, nil
}

// GoBuild builds pkg into bin/name and returns its absolute path.
// ip netns exec must receive an absolute path.
func GoBuild(name, pkg string) (string, error) {
	tool, err := GoTool()
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(filepath.Join("bin", name))
	if err != nil {
		return "", err
	}
	if b, err := exec.Command(
		tool, "build", "-o", abs, pkg,
	).CombinedOutput(); err != nil {
		return "", fmt.Errorf("build %s: %w\n%s", pkg, err, b)
	}
	return abs, nil
}

// GoTool finds Go through PATH, GOROOT, or the toolchain used to build this binary.
// The fallbacks support benchmark commands run under sudo.
func GoTool() (string, error) {
	if p, err := exec.LookPath("go"); err == nil {
		return p, nil
	}
	for _, root := range []string{os.Getenv("GOROOT"), build.Default.GOROOT} {
		if root == "" {
			continue
		}
		p := filepath.Join(root, "bin", "go")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("cannot find the go command: "+
		"not in PATH (%q), GOROOT %q, built-in %q",
		os.Getenv("PATH"), os.Getenv("GOROOT"), build.Default.GOROOT)
}
