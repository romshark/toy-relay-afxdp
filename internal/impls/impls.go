package impls

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// TestKeyHex is the MAC key both sides of the suite use.
const TestKeyHex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

// EnvKind is the set of environments an implementation can run in.
type EnvKind uint8

const (
	// Loopback means the implementation binds ordinary sockets and works on
	// any address, so it can be tested hermetically with no root and no NIC.
	Loopback EnvKind = 1 << iota

	// Rig means the implementation needs the wired namespaces built by
	// scripts/setup-net.sh. Every AF_XDP implementation needs this:
	// it binds to a NIC queue, and there is no NIC on loopback.
	Rig
)

func (k EnvKind) Has(o EnvKind) bool { return k&o != 0 }

// Params tells an implementation where to sit in the topology it is being
// tested in. An implementation uses the fields it needs and ignores the rest.
type Params struct {
	// ListenAddr is the "ip:port" to receive on.
	ListenAddr string
	// EgressAddr is the "ip:port" to send from. May be ":0".
	EgressAddr string

	// IngressIface and EgressIface are the NICs an AF_XDP implementation binds to.
	// Empty in the loopback environment.
	IngressIface string
	EgressIface  string

	// NextHop is the IP whose MAC every forwarded frame is addressed to, for
	// the implementations that write their own Ethernet headers. Empty leaves
	// them to find the one neighbour on the egress interface, which is only
	// unambiguous while there is one: the acceptance suite makes the dut
	// resolve rig.SinkAddr2 as well, and a second entry in the neighbour
	// table would otherwise stop every AF_XDP relay at startup.
	NextHop string
}

// Impl describes one deployment under test. It defines the binary, arguments,
// supported environments, and optional machine tuning.
type Impl struct {
	// Name appears in test output and must be unique.
	Name string
	// Pkg is the Go package to build, relative to the repository root, or,
	// for an implementation that is not Go, the directory it lives in, for
	// the messages.
	Pkg string
	// Build, when set, is the command that produces the binary at out, run
	// from the repository root. Nil means `go build` of Pkg.
	Build func(out string) *exec.Cmd
	// Envs is the set of environments this deployment can run in.
	Envs EnvKind
	// Args builds the command line, minus the binary itself.
	Args func(Params) []string
	// Tuning is what cmd/run does to the machine before this deployment's
	// sweep and undoes after it. Nil is a stock machine.
	Tuning *Tuning
}

// Tuning is deployment tuning: everything around the relay rather than in it.
//
// cmd/run applies it for the sweep and restores what it found. The acceptance
// suite ignores it, because conformance is about what comes out the far end
// rather than how fast, though it does pass the deployment's Args, so a relay
// pinned by -cpu is still tested pinned.
type Tuning struct {
	// RelayCPU is the CPU the whole relay process is confined to, with
	// taskset; negative leaves it free. A relay that takes -cpu also pins its
	// dataplane thread there, which under taskset is redundant and harmless;
	// the point of confining the process is that its garbage collector and
	// reporter cannot wander off and make "one core" mean one and a bit.
	RelayCPU int
	// InIRQCPU and OutIRQCPU are the CPUs the ingress and egress NICs'
	// interrupts are steered to; negative leaves them where they are. They
	// want to be two different physical cores, and neither the relay's.
	// README.md's Deployments table has what each alternative measured.
	InIRQCPU, OutIRQCPU int
	// Governor is the cpufreq governor for every CPU during the sweep. The
	// stock machine's here is powersave, which sounds like it ought to
	// matter for a benchmark; measured, it did not, within what the runner
	// can see. The knob stays for the next machine.
	Governor string
	// RxRing and TxRing are the DUT NICs' descriptor ring depths; 0 leaves
	// them as they are. 2048 and 4096 measured the same as the driver's
	// 1024 here, and are not in any deployment for that reason.
	RxRing, TxRing int
	// Env is added to the relay's environment, "NAME=value" each. It is how a
	// deployment speaks to the Go runtime through GOGC and GOMEMLIMIT, so only
	// a Go deployment has any: a relay that is not Go would ignore it, and the
	// banner would print a tuning that was not one.
	Env []string
}

// String is the one-line form the banner prints.
func (t *Tuning) String() string {
	var parts []string
	if t.RelayCPU >= 0 {
		parts = append(parts, fmt.Sprintf("process on CPU %d", t.RelayCPU))
	}
	if t.InIRQCPU >= 0 && t.InIRQCPU == t.OutIRQCPU {
		parts = append(parts, fmt.Sprintf("both NICs' IRQs on CPU %d", t.InIRQCPU))
	} else {
		if t.InIRQCPU >= 0 {
			parts = append(parts, fmt.Sprintf("ingress IRQs on CPU %d", t.InIRQCPU))
		}
		if t.OutIRQCPU >= 0 {
			parts = append(parts, fmt.Sprintf("egress IRQs on CPU %d", t.OutIRQCPU))
		}
	}
	if t.Governor != "" {
		parts = append(parts, "governor "+t.Governor)
	}
	if t.RxRing > 0 || t.TxRing > 0 {
		parts = append(parts, fmt.Sprintf("rings rx %d tx %d", t.RxRing, t.TxRing))
	}
	parts = append(parts, t.Env...)
	return strings.Join(parts, ", ")
}

// BuildCommand is the command that builds im's binary at out, using gotool for
// the Go implementations. The caller runs it from the repository root.
func (im Impl) BuildCommand(gotool, out string) *exec.Cmd {
	if im.Build != nil {
		return im.Build(out)
	}
	return exec.Command(gotool, "build", "-o", out, im.Pkg)
}

// makeRelayC builds the C relay with its own Makefile. out is absolute, as
// both callers pass it.
func makeRelayC(out string) *exec.Cmd {
	return exec.Command("make", "-s", "-C", "relay-c", "OUT="+out)
}

// makeRelayRs builds the Rust relay the same way. Its Makefile runs cargo as
// the user who invoked sudo, since rustup installs per user and both callers
// run as root.
func makeRelayRs(out string) *exec.Cmd {
	return exec.Command("make", "-s", "-C", "relay-rs", "OUT="+out)
}

// makeRelayZig builds the Zig relay the same way, running zig as the user who
// invoked sudo, whose ~/.local/opt has the toolchain and whose cache it uses.
func makeRelayZig(out string) *exec.Cmd {
	return exec.Command("make", "-s", "-C", "relay-zig", "OUT="+out)
}

// afxdpTuned assigns separate physical cores to the relay and each NIC's
// interrupts. CPUs 4, 6, and 8 do not overlap the generator or sink CPUs.
var afxdpTuned = Tuning{
	RelayCPU:  4,
	InIRQCPU:  6,
	OutIRQCPU: 8,
}

// afxdpTunedGo adds Go runtime settings to [afxdpTuned].
var afxdpTunedGo = Tuning{
	RelayCPU:  4,
	InIRQCPU:  6,
	OutIRQCPU: 8,
	Env:       goRuntimeEnv,
}

// goRuntimeEnv reduces GC frequency and caps heap growth. The forwarding loops
// allocate no memory, so these settings describe the deployment rather than
// changing steady-state packet processing.
var goRuntimeEnv = []string{"GOGC=400", "GOMEMLIMIT=512MiB"}

// gcTuned applies Go runtime settings without CPU or IRQ affinity.
var gcTuned = Tuning{
	RelayCPU:  -1,
	InIRQCPU:  -1,
	OutIRQCPU: -1,
	Env:       goRuntimeEnv,
}

// All is every deployment: the socket and AF_PACKET rows, then the AF_XDP
// grid of [afxdpTable].
var All = append([]Impl{
	{
		Name: "go_udp",
		Pkg:  "./cmd/go_udp",
		Envs: Loopback | Rig,
		Args: func(p Params) []string {
			return []string{
				"-listen", p.ListenAddr,
				"-egress", p.EgressAddr,
				"-stats", "0",
			}
		},
	},

	{
		Name:   "go_udp_o",
		Pkg:    "./cmd/go_udp_o",
		Envs:   Loopback | Rig,
		Tuning: &gcTuned,
		Args: func(p Params) []string {
			return []string{
				"-listen", p.ListenAddr,
				"-egress", p.EgressAddr,
				"-stats", "0",
			}
		},
	},

	{
		Name:   "go_afpacket",
		Pkg:    "./cmd/go_afpacket",
		Envs:   Rig,
		Tuning: &gcTuned,
		Args: func(p Params) []string {
			return append(nextHopArg(p), []string{
				"-in", p.IngressIface,
				"-out", p.EgressIface,
				"-listen", p.ListenAddr,
				"-egress", p.EgressAddr,
				"-stats", "0",
			}...)
		},
	},
}, afxdpImpls()...)

// nextHopArg is the -next-hop flag, or nothing when the environment did not
// name one. Every relay that takes the flag reads it absent, or empty, as
// "find the one neighbour yourself".
func nextHopArg(p Params) []string {
	if p.NextHop == "" {
		return nil
	}
	return []string{"-next-hop", p.NextHop}
}

// afxdpTable defines every measured AF_XDP mode. Each row passes -xdp-mode
// explicitly so a zero-copy measurement cannot fall back to copy mode.
// _cp selects copy mode, _zc zero-copy, and _su a shared UMEM. The _o rows
// use the optimized Go signer.
var afxdpTable = []struct {
	name string
	pkg  string
	args []string
}{
	{"go_afxdp_cp", pkgGo, argsCopy},
	{"go_afxdp_zc", pkgGo, argsZerocopy},
	{"go_afxdp_su", pkgGo, argsShared},
	{"go_afxdp_ozc", pkgGoOpt, argsZerocopy},
	{"go_afxdp_osu", pkgGoOpt, argsShared},
	{"c_afxdp_cp", pkgC, argsCopy},
	{"c_afxdp_zc", pkgC, argsZerocopy},
	{"c_afxdp_su", pkgC, argsShared},
	{"rs_afxdp_cp", pkgRust, argsCopy},
	{"rs_afxdp_zc", pkgRust, argsZerocopy},
	{"rs_afxdp_su", pkgRust, argsShared},
	{"zig_afxdp_cp", pkgZig, argsCopy},
	{"zig_afxdp_zc", pkgZig, argsZerocopy},
	{"zig_afxdp_su", pkgZig, argsShared},
}

const (
	pkgGo    = "./cmd/go_afxdp"
	pkgGoOpt = "./cmd/go_afxdp_o"
	pkgC     = "relay-c"
	pkgRust  = "relay-rs"
	pkgZig   = "relay-zig"
)

// The shared-UMEM rows carry -xdp-mode zerocopy too. It reaches only their
// receive socket: the transmit socket binds with XDP_SHARED_UMEM and no mode
// flag of its own, because the kernel refuses one there and applies the
// UMEM's instead.
var (
	argsCopy     = []string{"-xdp-mode", "copy"}
	argsZerocopy = []string{"-xdp-mode", "zerocopy"}
	argsShared   = []string{"-xdp-mode", "zerocopy", "-shared-umem"}
)

// afxdpImpls converts [afxdpTable] into tuned, rig-only deployments.
func afxdpImpls() []Impl {
	impls := make([]Impl, 0, len(afxdpTable))
	for _, row := range afxdpTable {
		// The machine is the same for every language; only the Go rows have
		// a runtime to tell anything.
		var build func(string) *exec.Cmd
		tuning := &afxdpTunedGo
		switch row.pkg {
		case pkgC:
			build, tuning = makeRelayC, &afxdpTuned
		case pkgRust:
			build, tuning = makeRelayRs, &afxdpTuned
		case pkgZig:
			build, tuning = makeRelayZig, &afxdpTuned
		}
		impls = append(impls, Impl{
			Name:   row.name,
			Pkg:    row.pkg,
			Build:  build,
			Envs:   Rig,
			Tuning: tuning,
			Args: func(p Params) []string {
				args := append(nextHopArg(p), []string{
					"-in", p.IngressIface,
					"-out", p.EgressIface,
					"-listen", p.ListenAddr,
					"-egress", p.EgressAddr,
					"-stats", "0",
					"-cpu", strconv.Itoa(tuning.RelayCPU),
				}...)
				return append(args, row.args...)
			},
		})
	}
	return impls
}

// Find returns the implementation with the given name.
func Find(name string) (Impl, error) {
	for _, im := range All {
		if im.Name == name {
			return im, nil
		}
	}
	return Impl{}, fmt.Errorf("no implementation named %q; have %s", name, strings.Join(Names(), ", "))
}

// Names lists every registered implementation.
func Names() []string {
	names := make([]string, len(All))
	for i, im := range All {
		names[i] = im.Name
	}
	return names
}
