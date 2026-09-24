package acceptance

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/romshark/toy-relay-afxdp/internal/deploy"
	"github.com/romshark/toy-relay-afxdp/internal/impls"
	"github.com/romshark/toy-relay-afxdp/internal/key"
	"github.com/romshark/toy-relay-afxdp/internal/rig"
)

// Env runs relays and traffic on loopback or the physical rig.
type Env interface {
	// Name appears in test output.
	Name() string
	// Kind is the environment this is, for matching against Impl.Envs.
	Kind() impls.EnvKind
	// Params describes the topology to the implementation.
	Params(t *testing.T) impls.Params
	// SinkAddr is the address implementations are asked to forward to.
	SinkAddr() netip.Addr
	// AltSinkAddr is a second address at the same place. A relay that reads
	// the destination address out of each packet reaches it; one that sends
	// everything to a single configured address does not, and nothing else in
	// the suite can tell the two apart.
	AltSinkAddr() netip.Addr
	// Sender returns a socket whose packets reach the relay's ingress.
	Sender(t *testing.T, listenAddr string) *net.UDPConn
	// Sink returns a socket on an unused port at addr, which must be SinkAddr
	// or AltSinkAddr, standing in for a forwarding destination.
	Sink(t *testing.T, addr netip.Addr) *net.UDPConn
	// Start runs bin with args and registers cleanup that stops it.
	Start(t *testing.T, bin string, args []string) *Relay
}

// Relay records process output and termination for forwarding diagnostics.
type Relay struct {
	bin     string
	out     *syncBuffer
	stopped chan struct{}
	// waitErr is written once, before stopped is closed, and read only after:
	// the channel is what orders the two.
	waitErr error
}

// Output is everything the process has printed. Safe to call while it is
// still running.
func (r *Relay) Output() string { return r.out.String() }

// syncBuffer serializes os/exec output writes with failure-path reads.
// Stdout and stderr share one writer, so only readers need the lock.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Exited reports whether the process has already stopped, and how it went.
// The description is empty while it is still running.
func (r *Relay) Exited() (bool, string) {
	select {
	case <-r.stopped:
	default:
		return false, ""
	}
	if r.waitErr == nil {
		return true, "exit status 0"
	}
	// ExitError prints "exit status 3" or "signal: killed",
	// which is the whole of what there is to say.
	return true, r.waitErr.Error()
}

// Envs returns loopback and adds the rig when available.
func Envs(t *testing.T) []Env {
	envs := []Env{&loopbackEnv{}}
	if err := rig.Available(); err != nil {
		t.Logf("skipping the rig environment: %v", err)
	} else {
		envs = append(envs, &rigEnv{})
	}
	return envs
}

// loopbackEnv puts everything on 127.0.0.1 in this process.
// It tests forwarding semantics, which is all that the kernel-stack
// implementations need, and it runs in CI.
type loopbackEnv struct{}

func (*loopbackEnv) Name() string        { return "loopback" }
func (*loopbackEnv) Kind() impls.EnvKind { return impls.Loopback }

func (*loopbackEnv) SinkAddr() netip.Addr {
	return netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

// AltSinkAddr needs no setting up: the whole of 127/8 is local on Linux.
func (*loopbackEnv) AltSinkAddr() netip.Addr {
	return netip.AddrFrom4([4]byte{127, 0, 0, 2})
}

func (e *loopbackEnv) Params(t *testing.T) impls.Params {
	return impls.Params{
		ListenAddr: fmt.Sprintf("127.0.0.1:%d", listenPort(t)),
		EgressAddr: "127.0.0.1:0",
	}
}

func (e *loopbackEnv) Sender(t *testing.T, listenAddr string) *net.UDPConn {
	return dial(t, "", listenAddr)
}

func (e *loopbackEnv) Sink(t *testing.T, addr netip.Addr) *net.UDPConn {
	return listen(t, "", netip.AddrPortFrom(addr, 0).String())
}

func (e *loopbackEnv) Start(t *testing.T, bin string, args []string) *Relay {
	// Nothing on loopback outlives the process, so there is nothing to repair.
	return start(t, "", bin, args, nil)
}

// rigEnv sends traffic across the physical NICs. Socket creation temporarily
// joins each required network namespace on a locked OS thread.
type rigEnv struct{}

func (*rigEnv) Name() string            { return "rig" }
func (*rigEnv) Kind() impls.EnvKind     { return impls.Rig }
func (*rigEnv) SinkAddr() netip.Addr    { return netip.MustParseAddr(rig.SinkAddr) }
func (*rigEnv) AltSinkAddr() netip.Addr { return netip.MustParseAddr(rig.SinkAddr2) }

func (e *rigEnv) Params(t *testing.T) impls.Params {
	return impls.Params{
		ListenAddr:   rig.DutListen,
		EgressAddr:   rig.DutEgress,
		IngressIface: rig.DutInIface,
		EgressIface:  rig.DutOutIface,
		NextHop:      rig.SinkAddr,
	}
}

func (e *rigEnv) Sender(t *testing.T, listenAddr string) *net.UDPConn {
	return dial(t, rig.NSGen, listenAddr)
}

// Sink binds an ephemeral port except rig.SinkPort, which topology rules drop.
// Rejected sockets stay open to prevent immediate port reuse.
func (e *rigEnv) Sink(t *testing.T, addr netip.Addr) *net.UDPConn {
	for range 4 {
		c := listen(t, rig.NSSink, netip.AddrPortFrom(addr, 0).String())
		if c.LocalAddr().(*net.UDPAddr).Port != rig.SinkPort {
			return c
		}
		t.Logf("the sink drew port %d, which the rig drops; binding another",
			rig.SinkPort)
	}
	t.Fatalf("every sink bind in namespace %q drew port %d", rig.NSSink, rig.SinkPort)
	return nil
}

func (e *rigEnv) Start(t *testing.T, bin string, args []string) *Relay {
	return start(t, rig.NSDut, bin, args, deploy.RepairRig)
}

// altSinkNeighbour notes whether the dut already has a neighbour entry for
// rig.SinkAddr2 and returns a function that deletes the entry if the suite
// created it. The socket relays resolve that address when a case forwards to
// it, and the kernel does not collect the entry under gc_thresh1. Left
// behind, it is a second neighbour on the egress port, and a frame relay
// started without -next-hop refuses to choose between the two.
func altSinkNeighbour() (forget func()) {
	nop := func() {}
	if rig.Available() != nil {
		return nop
	}
	show := func() string {
		out, _ := exec.Command("ip", "-n", rig.NSDut, "neigh", "show",
			rig.SinkAddr2, "dev", rig.DutOutIface).Output()
		return strings.TrimSpace(string(out))
	}
	if show() != "" {
		return nop
	}
	return func() {
		if show() == "" {
			return
		}
		out, err := exec.Command("ip", "-n", rig.NSDut, "neigh", "del",
			rig.SinkAddr2, "dev", rig.DutOutIface).CombinedOutput()
		if err != nil {
			fmt.Fprintf(os.Stderr, "acceptance: delete the dut's neighbour entry for %s: %v: %s\n",
				rig.SinkAddr2, err, strings.TrimSpace(string(out)))
		}
	}
}

// inNetns runs f on a locked thread in ns. A thread that cannot restore its
// original namespace remains locked and exits with the goroutine.
func inNetns(ns string, f func() error) error {
	if ns == "" {
		return f()
	}
	target, err := os.Open(rig.NetnsPath(ns))
	if err != nil {
		return fmt.Errorf("open namespace %q: %w", ns, err)
	}
	defer func() { _ = target.Close() }()

	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()

		origin, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			done <- fmt.Errorf("open current namespace: %w", err)
			runtime.UnlockOSThread()
			return
		}
		defer func() { _ = origin.Close() }()

		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			done <- fmt.Errorf("enter namespace %q: %w", ns, err)
			runtime.UnlockOSThread()
			return
		}
		ferr := f()
		if err := unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET); err != nil {
			// The thread is stranded. Report, then let it die with the
			// goroutine rather than handing it back poisoned.
			done <- fmt.Errorf("could not return from namespace %q: %w", ns, err)
			runtime.Goexit()
		}
		runtime.UnlockOSThread()
		done <- ferr
	}()
	return <-done
}

// listen creates a UDP socket bound to addr inside namespace ns.
func listen(t *testing.T, ns, addr string) *net.UDPConn {
	t.Helper()
	var conn *net.UDPConn
	err := inNetns(ns, func() error {
		a, err := net.ResolveUDPAddr("udp4", addr)
		if err != nil {
			return err
		}
		c, err := net.ListenUDP("udp4", a)
		if err != nil {
			return err
		}
		conn = c
		return nil
	})
	if err != nil {
		t.Fatalf("listen on %s in namespace %q: %v", addr, nsName(ns), err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// dial creates a UDP socket inside namespace ns connected to addr.
func dial(t *testing.T, ns, addr string) *net.UDPConn {
	t.Helper()
	var conn *net.UDPConn
	err := inNetns(ns, func() error {
		a, err := net.ResolveUDPAddr("udp4", addr)
		if err != nil {
			return err
		}
		c, err := net.DialUDP("udp4", nil, a)
		if err != nil {
			return err
		}
		conn = c
		return nil
	})
	if err != nil {
		t.Fatalf("dial %s from namespace %q: %v", addr, nsName(ns), err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// listenPort selects a non-ephemeral, unprivileged port to avoid sink reuse
// between selection and relay bind.
func listenPort(t *testing.T) int {
	t.Helper()
	low := ephemeralLow(t)
	// Above the privileged range, and above the ports a distribution's services claim.
	// Nothing here binds a fixed port, so a collision means some other program on
	// the machine, which a relay that cannot bind reports at once.
	first := 10000
	if low <= first {
		// Use the full unprivileged range below ephemeral allocation.
		first = 1024
	}
	if low <= first {
		t.Fatalf("the ephemeral range starts at %d, so every unprivileged port "+
			"can be drawn by a bind to port 0 and none is safe to give the "+
			"relay; narrow /proc/sys/net/ipv4/ip_local_port_range", low)
	}
	for range 100 {
		port := first + rand.IntN(low-first)
		c, err := net.ListenUDP(
			"udp4",
			&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port},
		)
		if err != nil {
			continue
		}
		if err := c.Close(); err != nil {
			t.Fatalf("release port %d: %v", port, err)
		}
		return port
	}
	t.Fatalf("no free port between %d and %d after 100 tries", first, low)
	return 0
}

// ephemeralLow is the bottom of the range the kernel draws a port from when
// asked to bind port 0.
func ephemeralLow(t *testing.T) int {
	t.Helper()
	const path = "/proc/sys/net/ipv4/ip_local_port_range"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		t.Fatalf("%s holds %q, want two numbers", path, string(b))
	}
	low, err := strconv.Atoi(f[0])
	if err != nil {
		t.Fatalf("%s holds %q: %v", path, string(b), err)
	}
	return low
}

func nsName(ns string) string {
	if ns == "" {
		return "current"
	}
	return ns
}

// stopGrace is how long a relay gets to act on SIGINT before it is killed.
// Restoring what an AF_XDP relay changed is two ethtool calls and a few closed
// file descriptors, so this is generous rather than tight.
const stopGrace = 3 * time.Second

// start runs bin in ns and registers signal, wait, and repair cleanup. repair
// runs after forced termination or a nonzero exit.
func start(
	t *testing.T, ns string, bin string, args []string, repair func() error,
) *Relay {
	t.Helper()

	name, argv := bin, args
	if ns != "" {
		name, argv = "ip", append([]string{"netns", "exec", ns, bin}, args...)
	}
	cmd := exec.Command(name, argv...)
	// The key reaches an implementation only through the environment.
	cmd.Env = append(os.Environ(), key.EnvVar+"="+impls.TestKeyHex)
	var out syncBuffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	// Keep the relay in the test's process group so terminal interrupts reach
	// both processes and allow the relay to restore machine state.

	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s %s: %v", name, strings.Join(argv, " "), err)
	}

	r := &Relay{bin: bin, out: &out, stopped: make(chan struct{})}
	go func() {
		r.waitErr = cmd.Wait()
		close(r.stopped)
	}()

	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		killed := false
		select {
		case <-r.stopped:
		case <-time.After(stopGrace):
			_ = cmd.Process.Kill()
			<-r.stopped
			killed = true
		}

		if killed {
			t.Errorf("%s ignored SIGINT for %v and had to be killed, so it "+
				"restored nothing it had changed:\n%s", bin, stopGrace, r.Output())
		}
		// Repair state after any exit that bypassed normal relay cleanup.
		if repair != nil && (killed || r.waitErr != nil) {
			if err := repair(); err != nil {
				t.Errorf("could not put the machine back after %s stopped "+
					"uncleanly: %v", bin, err)
			}
		}
	})
	return r
}
