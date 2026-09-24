package acceptance

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/romshark/toy-relay-afxdp/internal/deploy"
	"github.com/romshark/toy-relay-afxdp/internal/impls"
	"github.com/romshark/toy-relay-afxdp/internal/key"
	"github.com/romshark/toy-relay-afxdp/wire"
)

// signer is the reusable MAC engine shared by this single-goroutine suite.
var signer = wire.NewSigner(testKey)

var testKey = func() []byte {
	k, err := key.Parse(impls.TestKeyHex)
	if err != nil {
		panic(err)
	}
	return k
}()

// wrongSigner creates valid MACs under a key unavailable to relay processes.
var wrongSigner = func() *wire.Signer {
	k := bytes.Clone(testKey)
	k[0] ^= 0xff
	return wire.NewSigner(k)
}()

var (
	buildMu  sync.Mutex
	binDir   string
	binDirOK bool
	built    = map[string]buildResult{}
)

type buildResult struct {
	path string
	err  error
}

// binaryFor builds the real command on first use. Lazy builds keep C toolchain
// requirements out of loopback-only test runs.
func binaryFor(t *testing.T, impl impls.Impl) string {
	t.Helper()
	buildMu.Lock()
	defer buildMu.Unlock()
	if !binDirOK {
		dir, err := os.MkdirTemp("", "acceptance-bin-")
		if err != nil {
			t.Fatal(err)
		}
		binDir, binDirOK = dir, true
	}
	if r, ok := built[impl.Name]; ok {
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.path
	}
	r := buildResult{path: filepath.Join(binDir, impl.Name)}
	gotool, err := deploy.GoTool()
	if err != nil {
		r.err = err
	} else {
		cmd := impl.BuildCommand(gotool, r.path)
		cmd.Dir = repoRoot()
		if b, err := cmd.CombinedOutput(); err != nil {
			r.err = fmt.Errorf("build %s (%s): %w\n%s", impl.Name, impl.Pkg, err, b)
		}
	}
	built[impl.Name] = r
	if r.err != nil {
		t.Fatal(r.err)
	}
	return r.path
}

func repoRoot() string {
	// The test's working directory is the package directory.
	return ".."
}

func TestMain(m *testing.M) {
	forgetAltSink := altSinkNeighbour()
	code := m.Run()
	forgetAltSink()
	if binDir != "" {
		_ = os.RemoveAll(binDir)
	}
	os.Exit(code)
}

// testCase is one behavioural assertion: send pkt, and expect it either on a
// particular sink with a particular payload, or nowhere at all.
type testCase struct {
	name string
	pkt  []byte
	// wantOn is the sink the packet must arrive on; nil means it must be dropped.
	wantOn  *net.UDPConn
	wantMsg string
}

// These unexported header offsets let tests construct invalid values. Each helper
// checks the intended parse error so a stale offset cannot make the case pass.
const (
	versionOffset  = wire.HeaderLen - 2
	reservedOffset = wire.HeaderLen - 1
)

// probePayload identifies readiness traffic that later sink reads must discard.
const probePayload = "acceptance-probe"

// isProbe reports whether a datagram is readiness traffic.
func isProbe(b []byte) bool { return string(b) == probePayload }

// packet builds a checked datagram addressed to dst:port.
func packet(t *testing.T, dstIP net.IP, port uint16, payload string) []byte {
	t.Helper()
	b := make([]byte, wire.HeaderLen+len(payload))
	h := wire.Header{DstPort: port, Version: wire.Version}
	copy(h.DstIP[:], dstIP.To4())
	wire.PutHeader(b, h)
	copy(b[wire.HeaderLen:], payload)
	signer.Sign(b)
	return b
}

// reservedSet returns a correctly signed packet with a nonzero reserved byte.
func reservedSet(t *testing.T, pkt []byte, v byte) []byte {
	t.Helper()
	out := bytes.Clone(pkt)
	out[reservedOffset] = v
	signer.Sign(out)
	mustFailWith(t, out, wire.ErrReserved)
	return out
}

// mustFailWith checks that pkt is rejected by the Go parser for the stated
// reason, which is what makes a negative case test what its name says.
func mustFailWith(t *testing.T, pkt []byte, want error) {
	t.Helper()
	if _, err := wire.ParseHeader(pkt); !errors.Is(err, want) {
		t.Fatalf("built a packet that ParseHeader rejects with %v, want %v", err, want)
	}
}

// TestConformance runs the same sink-observed behavior cases against every
// implementation and supported environment.
func TestConformance(t *testing.T) {
	for _, env := range Envs(t) {
		for _, impl := range impls.All {
			if !impl.Envs.Has(env.Kind()) {
				continue
			}
			t.Run(impl.Name+"/"+env.Name(), func(t *testing.T) {
				runConformance(t, env, impl)
			})
		}
	}
}

func runConformance(t *testing.T, env Env, impl impls.Impl) {
	bin := binaryFor(t, impl)
	params := env.Params(t)

	// Separate sinks test destination port and address independently.
	sinkIP := net.IP(env.SinkAddr().AsSlice())
	altIP := net.IP(env.AltSinkAddr().AsSlice())
	sinkA := env.Sink(t, env.SinkAddr())
	sinkB := env.Sink(t, env.SinkAddr())
	sinkC := env.Sink(t, env.AltSinkAddr())
	portA := uint16(sinkA.LocalAddr().(*net.UDPAddr).Port)
	portB := uint16(sinkB.LocalAddr().(*net.UDPAddr).Port)
	portC := uint16(sinkC.LocalAddr().(*net.UDPAddr).Port)

	relay := env.Start(t, bin, impl.Args(params))
	sender := env.Sender(t, params.ListenAddr)
	defer func() {
		if t.Failed() {
			t.Logf("%s output:\n%s", impl.Name, relay.Output())
		}
	}()

	waitReady(t, relay, sender, sinkA, sinkIP, portA)

	maxPayload := wire.MaxPayload
	cases := []testCase{
		{
			name:   "valid packet is forwarded",
			pkt:    packet(t, sinkIP, portA, "hello"),
			wantOn: sinkA, wantMsg: "hello",
		},
		{
			name:   "destination port is read from the header",
			pkt:    packet(t, sinkIP, portB, "second-port"),
			wantOn: sinkB, wantMsg: "second-port",
		},
		{
			name:   "destination address is read from the header",
			pkt:    packet(t, altIP, portC, "second-address"),
			wantOn: sinkC, wantMsg: "second-address",
		},
		{
			name:   "empty payload is forwarded",
			pkt:    packet(t, sinkIP, portA, ""),
			wantOn: sinkA, wantMsg: "",
		},
		{
			name:   "maximum payload survives intact",
			pkt:    packet(t, sinkIP, portA, longPayload(maxPayload)),
			wantOn: sinkA, wantMsg: longPayload(maxPayload),
		},
	}

	// A run of equal-length packets to one sink, which is the one traffic shape
	// that makes the batching relays merge, and the shape every other case here
	// avoids by differing in length from the case before it.
	cases = append(cases, equalRun(t, sinkA, sinkIP, portA, "run", conformanceRun, 40)...)

	cases = append(cases, []testCase{
		{
			// The rig fragments this datagram; loopback tests the length rule directly.
			name: "packet one byte over the maximum is dropped",
			pkt:  packet(t, sinkIP, portA, longPayload(maxPayload+1)),
		},
		{
			name: "packet with the reserved byte set is rejected",
			pkt:  reservedSet(t, packet(t, sinkIP, portA, "reserved-low-bit"), 0x01),
		},
		{
			name: "packet with the reserved byte's top bit set is rejected",
			pkt:  reservedSet(t, packet(t, sinkIP, portA, "reserved-top-bit"), 0x80),
		},
		{
			name: "packet with a bad MAC is rejected",
			pkt:  corrupt(packet(t, sinkIP, portA, "bad-mac"), 0),
		},
		{
			// Changing only the final tag byte detects truncated MAC comparisons.
			name: "a MAC that differs only in its last byte is rejected",
			pkt:  corrupt(packet(t, sinkIP, portA, "short-compare"), wire.MACLen-1),
		},
		{
			name: "packet signed with another key is rejected",
			pkt:  wrongKeySigned(packet(t, sinkIP, portA, "wrong-key")),
		},
		{
			name: "payload tampering is detected",
			pkt:  corrupt(packet(t, sinkIP, portA, "tampered-payload"), wire.HeaderLen+2),
		},
		{
			name: "destination tampering is detected",
			pkt:  tamperDst(t, packet(t, sinkIP, portA, "tampered-dest")),
		},
		{
			name: "a version above this one is rejected",
			pkt:  atVersion(t, sinkIP, portA, "version-above", wire.Version+1),
		},
		{
			name: "version zero is rejected",
			pkt:  atVersion(t, sinkIP, portA, "version-zero", 0),
		},
		{
			name: "packet shorter than the header is rejected",
			pkt:  []byte{1, 2, 3, 4},
		},
		{
			name: "empty datagram is rejected",
			pkt:  []byte{},
		},
		{
			// Keep this last so malformed cases cannot hide a crashed relay.
			name:   "forwarding continues after malformed input",
			pkt:    packet(t, sinkIP, portA, "still-forwarding"),
			wantOn: sinkA, wantMsg: "still-forwarding",
		},
	}...)

	// Send everything, then collect. Draining once at the end costs a single
	// timeout instead of one per negative case, and it does not assume the
	// relay preserves order.
	want := map[*net.UDPConn][]string{sinkA: {}, sinkB: {}, sinkC: {}}
	for _, tc := range cases {
		if _, err := sender.Write(tc.pkt); err != nil {
			// A connected socket reports the relay's death as ECONNREFUSED on
			// the next write, which says nothing about why it died.
			if stopped, how := relay.Exited(); stopped {
				t.Fatalf("%s stopped (%s) partway through the cases, at %q:\n%s",
					impl.Name, how, tc.name, relay.Output())
			}
			t.Fatalf("%s: send: %v", tc.name, err)
		}
		if tc.wantOn != nil {
			want[tc.wantOn] = append(want[tc.wantOn], tc.wantMsg)
		}
	}

	for _, s := range []struct {
		name string
		sink *net.UDPConn
	}{{"sink A", sinkA}, {"sink B", sinkB}, {"sink C", sinkC}} {
		compare(t, s.name, drain(t, s.sink), want[s.sink], cases)
	}
}

func compare(t *testing.T, which string, got, want []string, cases []testCase) {
	t.Helper()
	sort.Strings(got)
	sort.Strings(want)
	if len(got) == len(want) {
		same := true
		for i := range got {
			if got[i] != want[i] {
				same = false
				break
			}
		}
		if same {
			return
		}
	}
	t.Errorf("%s received %d packets, want %d", which, len(got), len(want))
	inWant := map[string]int{}
	for _, w := range want {
		inWant[w]++
	}
	for _, g := range got {
		if inWant[g] > 0 {
			inWant[g]--
			continue
		}
		t.Errorf("%s: unexpected packet forwarded: %s", which, describe(g, cases))
	}
	for w, n := range inWant {
		for range n {
			t.Errorf("%s: packet was not forwarded: %s", which, describe(w, cases))
		}
	}
}

// describe maps a payload back to the case that produced it, so a failure says
// which behaviour broke rather than printing 1400 bytes of digits.
func describe(payload string, cases []testCase) string {
	for _, tc := range cases {
		if tc.wantMsg == payload && tc.wantOn != nil {
			return tc.name
		}
	}
	if len(payload) > 40 {
		return fmt.Sprintf("%q... (%d bytes)", payload[:40], len(payload))
	}
	return fmt.Sprintf("%q", payload)
}

// waitReady probes until the relay forwards or exits. Probing avoids fixed
// startup delays and implementation-specific banner parsing.
func waitReady(t *testing.T, r *Relay, sender, sink *net.UDPConn, sinkIP net.IP, port uint16) {
	t.Helper()
	pkt := packet(t, sinkIP, port, probePayload)
	deadline := time.Now().Add(15 * time.Second)
	buf := make([]byte, 2048)

	var lastErr error
	for time.Now().Before(deadline) {
		if stopped, how := r.Exited(); stopped {
			t.Fatalf("%s stopped (%s) before forwarding a probe packet:\n%s",
				r.bin, how, r.Output())
		}
		// A connected UDP socket reports ICMP port-unreachable as
		// ECONNREFUSED, which is what a probe sent before the relay has
		// finished binding looks like. That is a "not yet", not a failure.
		if _, err := sender.Write(pkt); err != nil {
			lastErr = err
			time.Sleep(20 * time.Millisecond)
			continue
		}
		_ = sink.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		for {
			n, _, err := sink.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if isProbe(buf[:n]) {
				// Swallow the probes still in flight. Any that outlast even
				// this are discarded by [isProbe] wherever the tests read.
				drain(t, sink)
				return
			}
		}
	}
	if lastErr != nil {
		t.Fatalf("the relay never forwarded a probe packet; last send error: %v", lastErr)
	}
	t.Fatal("the relay never forwarded a probe packet")
}

// drain reads until the sink goes quiet, discarding the suite's own probes.
func drain(t *testing.T, sink *net.UDPConn) []string {
	t.Helper()
	var got []string
	buf := make([]byte, 4096)
	// The first read waits long enough for a slow relay to catch up;
	// once packets start arriving, a short gap means the flow has ended.
	timeout := 2 * time.Second
	for {
		_ = sink.SetReadDeadline(time.Now().Add(timeout))
		n, _, err := sink.ReadFromUDP(buf)
		if err != nil {
			return got
		}
		timeout = 300 * time.Millisecond
		if isProbe(buf[:n]) {
			continue
		}
		got = append(got, string(buf[:n]))
	}
}

// conformanceRun covers multi-segment merging without creating a lossy rig burst.
const conformanceRun = 5

// equalRun creates n indexed, equal-length datagrams plus a shorter tail.
// This exercises UDP_SEGMENT and AF_PACKET merging beyond the first segment.
func equalRun(t *testing.T, sink *net.UDPConn, sinkIP net.IP, port uint16,
	tag string, n, size int,
) []testCase {
	t.Helper()
	// Each payload carries the tag and its index, so a failure names the packet
	// within the run, and filler to the length the run is made of.
	if smallest, want := size/2, len(tag)+5; smallest < want {
		t.Fatalf("equalRun(%q, size %d): a %d-byte payload cannot hold the index "+
			"that tells two packets of the run apart, which needs %d",
			tag, size, smallest, want)
	}
	cases := make([]testCase, 0, n+1)
	add := func(i, size int) {
		p := []byte(longPayload(size))
		copy(p, fmt.Sprintf("%s-%03d-", tag, i))
		cases = append(cases, testCase{
			name:   fmt.Sprintf("%s: packet %d of %d, %d bytes", tag, i+1, n+1, size),
			pkt:    packet(t, sinkIP, port, string(p)),
			wantOn: sink, wantMsg: string(p),
		})
	}
	for i := range n {
		add(i, size)
	}
	add(n, size/2)
	return cases
}

func longPayload(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return string(b)
}

// corrupt flips a bit at off, leaving the MAC stale.
func corrupt(pkt []byte, off int) []byte {
	out := make([]byte, len(pkt))
	copy(out, pkt)
	out[off] ^= 0x01
	return out
}

// wrongKeySigned re-signs pkt with a key no implementation holds,
// so it's well formed in every other respect.
func wrongKeySigned(pkt []byte) []byte {
	out := bytes.Clone(pkt)
	wrongSigner.Sign(out)
	return out
}

// atVersion returns a correctly signed packet with version v.
// Cases on both sides of [wire.Version] detect inequality checks.
func atVersion(t *testing.T, sinkIP net.IP, port uint16, payload string, v uint8) []byte {
	t.Helper()
	b := packet(t, sinkIP, port, payload)
	b[versionOffset] = v
	signer.Sign(b)
	mustFailWith(t, b, wire.ErrVersion)
	return b
}

// tamperDst changes only the destination address and verifies the expected parse
// result so a stale private offset cannot weaken the test.
func tamperDst(t *testing.T, pkt []byte) []byte {
	t.Helper()
	before, err := wire.ParseHeader(pkt)
	if err != nil {
		t.Fatalf("tamperDst was given a packet that does not parse: %v", err)
	}
	out := corrupt(pkt, wire.MACLen)
	after, err := wire.ParseHeader(out)
	if err != nil {
		t.Fatalf("tamperDst produced a packet that does not parse: %v", err)
	}
	if after.DstIP == before.DstIP {
		t.Fatalf("tamperDst left the destination address at %v",
			net.IP(before.DstIP[:]))
	}
	return out
}
