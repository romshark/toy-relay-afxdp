package acceptance

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/romshark/toy-relay-afxdp/internal/impls"
	"github.com/romshark/toy-relay-afxdp/wire"
)

const (
	// fileSize is big enough to need thousands of packets and small enough
	// that the test stays quick.
	fileSize = 1 << 20

	// maxChunk is the largest payload a packet may carry.
	maxChunk = wire.MaxPayload

	// seqLen prefixes each chunk with its index for order-independent assembly.
	seqLen = 4

	// window stays below the sink receive-buffer capacity.
	window = 256
)

// mergeSegments is the longest run of datagrams either batching relay merges
// into one send: maxSegments in cmd/go_udp_o and in cmd/go_afpacket.
const mergeSegments = 64

// mtuRun is enough maximum-length chunks to overflow one AF_PACKET transmit
// slot, which holds 8108 payload bytes and so five of them.
const mtuRun = 7

// chunkSizes covers length boundaries and consecutive equal-size runs.
// The runs cross UDP_SEGMENT and AF_PACKET merge limits;
// retransmission preserves adjacency so loss or corruption cannot be hidden.
var chunkSizes = slices.Concat(
	[]int{maxChunk - seqLen, 1, 63, 64, 65, 500, 1000, 127, maxChunk - seqLen, 7},
	slices.Repeat([]int{500}, mergeSegments+2),
	slices.Repeat([]int{maxChunk - seqLen}, mtuRun),
)

// TestFileRoundTrip sends, reassembles, and compares a file across payload
// lengths and retransmission rounds.
func TestFileRoundTrip(t *testing.T) {
	for _, env := range Envs(t) {
		for _, impl := range impls.All {
			if !impl.Envs.Has(env.Kind()) {
				continue
			}
			t.Run(impl.Name+"/"+env.Name(), func(t *testing.T) {
				runFileRoundTrip(t, env, impl)
			})
		}
	}
}

func runFileRoundTrip(t *testing.T, env Env, impl impls.Impl) {
	bin := binaryFor(t, impl)
	params := env.Params(t)

	sink := env.Sink(t, env.SinkAddr())
	// The kernel clamps this to net.core.rmem_max;
	// ask for more than that and take whatever it gives.
	_ = sink.SetReadBuffer(8 << 20)
	port := uint16(sink.LocalAddr().(*net.UDPAddr).Port)
	sinkIP := net.IP(env.SinkAddr().AsSlice())

	relay := env.Start(t, bin, impl.Args(params))
	sender := env.Sender(t, params.ListenAddr)
	defer func() {
		if t.Failed() {
			t.Logf("%s output:\n%s", impl.Name, relay.Output())
		}
	}()
	waitReady(t, relay, sender, sink, sinkIP, port)

	// A fixed seed so a failure is reproducible rather than a one-off.
	file := make([]byte, fileSize)
	rng := rand.New(rand.NewPCG(0x5C10AFD9, 0x4E1C7B03))
	for i := range file {
		file[i] = byte(rng.Uint32())
	}
	chunks := split(file)
	t.Logf("%d bytes in %d chunks", len(file), len(chunks))

	got := make(map[uint32][]byte, len(chunks))
	signer := wire.NewSigner(testKey)

	// Retransmit missing chunks; corrupted chunks still fail comparison.
	const rounds = 8
	for round := range rounds {
		missing := missingIndices(chunks, got)
		if len(missing) == 0 {
			break
		}
		if round > 0 {
			t.Logf("round %d: resending %d of %d chunks",
				round, len(missing), len(chunks))
		}
		for i := 0; i < len(missing); i += window {
			send(t,
				sender, signer, sinkIP, port, chunks,
				missing[i:min(i+window, len(missing))])
			collect(t, sink, got, chunks)
		}
	}

	if missing := missingIndices(chunks, got); len(missing) != 0 {
		t.Fatalf("%d of %d chunks never arrived after %d rounds (first missing: %d)",
			len(missing), len(chunks), rounds, missing[0])
	}

	// Reassemble in index order and compare against the original.
	var rebuilt bytes.Buffer
	rebuilt.Grow(len(file))
	for i := range chunks {
		rebuilt.Write(got[uint32(i)])
	}
	if rebuilt.Len() != len(file) {
		t.Fatalf("reassembled %d bytes, want %d", rebuilt.Len(), len(file))
	}
	if !bytes.Equal(rebuilt.Bytes(), file) {
		t.Errorf("reassembled file differs from the original: %s",
			firstDifference(rebuilt.Bytes(), file, chunks))
	}
}

// split cuts the file into chunks whose lengths cycle through chunkSizes.
func split(file []byte) [][]byte {
	var chunks [][]byte
	for off, i := 0, 0; off < len(file); i++ {
		n := min(chunkSizes[i%len(chunkSizes)], len(file)-off)
		chunks = append(chunks, file[off:off+n])
		off += n
	}
	return chunks
}

func missingIndices(chunks [][]byte, got map[uint32][]byte) []uint32 {
	var missing []uint32
	for i := range chunks {
		if _, ok := got[uint32(i)]; !ok {
			missing = append(missing, uint32(i))
		}
	}
	return missing
}

// send transmits the listed chunks, each payload being its index followed by its bytes.
func send(t *testing.T, sender *net.UDPConn, signer *wire.Signer,
	sinkIP net.IP, port uint16, chunks [][]byte, indices []uint32) {
	t.Helper()

	buf := make([]byte, wire.HeaderLen+seqLen+maxChunk)
	for _, idx := range indices {
		chunk := chunks[idx]
		pkt := buf[:wire.HeaderLen+seqLen+len(chunk)]
		h := wire.Header{DstPort: port, Version: wire.Version}
		copy(h.DstIP[:], sinkIP.To4())
		wire.PutHeader(pkt, h)
		binary.BigEndian.PutUint32(pkt[wire.HeaderLen:], idx)
		copy(pkt[wire.HeaderLen+seqLen:], chunk)
		signer.Sign(pkt)

		if _, err := sender.Write(pkt); err != nil {
			t.Fatalf("send chunk %d: %v", idx, err)
		}
	}
}

// collect reads from the sink until it goes quiet, recording chunks by index.
func collect(t *testing.T, sink *net.UDPConn, got map[uint32][]byte, chunks [][]byte) {
	t.Helper()

	buf := make([]byte, 2048)
	// The first read allows for a slow relay starting up; once packets
	// are arriving, a short gap means this window has drained.
	timeout := 500 * time.Millisecond
	for {
		_ = sink.SetReadDeadline(time.Now().Add(timeout))
		n, _, err := sink.ReadFromUDP(buf)
		if err != nil {
			return
		}
		timeout = 30 * time.Millisecond
		// A probe that outlasted the readiness handshake is
		// the suite's own packet, not a chunk.
		if isProbe(buf[:n]) {
			continue
		}
		if n < seqLen {
			t.Errorf("received a %d-byte payload, too short to hold an index", n)
			continue
		}
		idx := binary.BigEndian.Uint32(buf[:seqLen])
		if idx >= uint32(len(chunks)) {
			t.Errorf("received chunk index %d, only %d were sent", idx, len(chunks))
			continue
		}
		payload := bytes.Clone(buf[seqLen:n])

		// A duplicate is fine, since a retransmit can race an arrival, but a
		// duplicate with different bytes means something is corrupting them.
		if prev, seen := got[idx]; seen && !bytes.Equal(prev, payload) {
			t.Errorf("chunk %d arrived twice with different contents", idx)
			continue
		}
		if !bytes.Equal(payload, chunks[idx]) {
			t.Errorf("chunk %d corrupted: got %d bytes, want %d; %s",
				idx, len(payload), len(chunks[idx]),
				firstDifference(payload, chunks[idx], nil))
			continue
		}
		got[idx] = payload
	}
}

// firstDifference locates the first differing byte, which is far more useful
// in a failure message than a megabyte of hex.
func firstDifference(got, want []byte, chunks [][]byte) string {
	n := min(len(got), len(want))
	for i := range n {
		if got[i] != want[i] {
			where := ""
			if chunks != nil {
				where = fmt.Sprintf(" (chunk %d)", chunkAt(chunks, i))
			}
			return fmt.Sprintf("first difference at byte %d%s: got %#02x, want %#02x",
				i, where, got[i], want[i])
		}
	}
	return fmt.Sprintf("identical for %d bytes, then lengths differ: got %d, want %d",
		n, len(got), len(want))
}

func chunkAt(chunks [][]byte, off int) int {
	for i, c := range chunks {
		if off < len(c) {
			return i
		}
		off -= len(c)
	}
	return -1
}
