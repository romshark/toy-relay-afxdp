package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/romshark/toy-relay-afxdp/internal/ether"
	"github.com/romshark/toy-relay-afxdp/internal/key"
	"github.com/romshark/toy-relay-afxdp/internal/pin"
	"github.com/romshark/toy-relay-afxdp/internal/prof"
	"github.com/romshark/toy-relay-afxdp/internal/relaystats"
	"github.com/romshark/toy-relay-afxdp/wire"
)

// Ring geometry uses 16 MiB mappings. TX slots can hold merged datagrams.
const (
	blockSize = 1 << 18
	blocks    = 64
	rxSlot    = 2048

	// Older kernels accept at most 64 segments. Rejected oversized runs are
	// skipped under PACKET_LOSS and would appear as unreported wire loss.
	maxSegments = 64
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "go_afpacket: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	in := flag.String("in", "", "ingress interface (required)")
	out := flag.String("out", "", "egress interface; defaults to -in")
	listen := flag.String("listen", "10.0.1.2:40000", "address to receive on")
	egress := flag.String("egress", "10.0.2.1:0",
		"address to send from; port 0 reuses the listen port")
	nextHop := flag.String("next-hop", "",
		"IP whose MAC every forwarded frame is addressed to; "+
			"defaults to the one neighbour on the egress interface")
	ttl := flag.Int("ttl", 64, "TTL of forwarded packets")
	csum := flag.Bool("csum", true, "compute UDP checksums")
	csumOffload := flag.Bool("csum-offload", true,
		"let the kernel and NIC compute the UDP checksum, instead of the CPU")
	gso := flag.Bool("gso", true,
		"merge same-destination, same-length runs into one frame for the NIC to segment")
	txSlot := flag.Int("tx-frame", 8192,
		"transmit ring slot in bytes; the ceiling on how much one merged frame can carry")
	cpu := flag.Int("cpu", -1,
		"pin the dataplane to this CPU; -1 to lock a thread but not pin it")
	kernelDrop := flag.Bool("kernel-drop", true,
		"stop the kernel's IP stack acting on the traffic this relay reads")
	cpuProfile := flag.String("cpuprofile", "",
		"write a CPU profile here on the way out, to be used as PGO input")
	statsEvery := flag.Duration("stats", time.Second,
		"progress interval, 0 to print only the summary")
	flag.Parse()

	if *in == "" {
		return errors.New("-in is required")
	}
	if *out == "" {
		*out = *in
	}
	if *txSlot%unix.TPACKET_ALIGNMENT != 0 || blockSize%*txSlot != 0 {
		return fmt.Errorf("-tx-frame must be a multiple of %d and divide %d, got %d",
			unix.TPACKET_ALIGNMENT, blockSize, *txSlot)
	}
	if min := txDataOffset + virtioNetHdrLen + ether.MaxFrame; *txSlot < min {
		return fmt.Errorf("-tx-frame must be at least %d to hold one full frame, got %d",
			min, *txSlot)
	}
	if *ttl < 0 || *ttl > 255 {
		return fmt.Errorf("-ttl must be between 0 and 255, got %d", *ttl)
	}
	macKey, err := key.Resolve()
	if err != nil {
		return err
	}
	listenAddr, err := netip.ParseAddrPort(*listen)
	if err != nil {
		return fmt.Errorf("-listen: %w", err)
	}
	if !listenAddr.Addr().Is4() {
		return fmt.Errorf("-listen: %s is not IPv4", *listen)
	}
	egressAddr, err := netip.ParseAddrPort(*egress)
	if err != nil {
		return fmt.Errorf("-egress: %w", err)
	}
	if !egressAddr.Addr().Is4() {
		return fmt.Errorf("-egress: %s is not IPv4", *egress)
	}
	if egressAddr.Port() == 0 {
		egressAddr = netip.AddrPortFrom(egressAddr.Addr(), listenAddr.Port())
	}

	egressIf, err := net.InterfaceByName(*out)
	if err != nil {
		return fmt.Errorf("interface %q: %w", *out, err)
	}
	peerMAC, peerIP, err := ether.NextHop(*out, *nextHop)
	if err != nil {
		return err
	}

	// The checksum has to be in the virtio header for the kernel to segment a
	// merged frame at all (see [sender.close]), so merging follows offload,
	// and offload follows there being a checksum to compute.
	offload := *csum && *csumOffload
	merging := *gso && offload

	// Held from before the drop rule goes in until after it comes out: a
	// signal with its default action would leave the rule behind.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	if *kernelDrop {
		if err := silenceKernel(listenAddr.Port()); err != nil {
			return err
		}
		defer func() {
			if err := restoreKernel(); err != nil {
				fmt.Fprintf(os.Stderr, "go_afpacket: %v\n", err)
			}
		}()
	}

	rx, err := newRxRing(*in, blockSize, blocks, rxSlot)
	if err != nil {
		return err
	}
	defer func() { _ = rx.Close() }()
	tx, err := newTxRing(*out, blockSize, blocks, *txSlot, !merging)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Close() }()

	build := ether.NewBuilder(
		egressIf.HardwareAddr, peerMAC, egressAddr, uint8(*ttl), *csum,
	)
	s := &sender{
		tx: tx, build: build,
		offload:    offload,
		merging:    merging,
		maxPayload: tx.MaxFrame() - ether.HeaderLen,
	}

	fmt.Printf("go_afpacket: receiving on %s (%s), sending from %s (%s)\n",
		*listen, *in, egressAddr, *out)
	fmt.Printf("  AF_PACKET, one goroutine; rx TPACKET_V3 ring, tx TPACKET_V2 ring"+
		" with PACKET_VNET_HDR, CPU %s\n", cpuName(*cpu))
	fmt.Printf("  %d MiB rx ring; %d MiB tx ring of %d slots of %d bytes;"+
		" next hop %s is %s\n",
		blockSize*blocks>>20, blockSize*blocks>>20, tx.Frames(), *txSlot, peerIP, peerMAC)
	switch {
	case offload:
		fmt.Printf("  UDP checksums in the virtio header: " +
			"the CPU never reads the payload back\n")
	case *csum:
		fmt.Printf("  UDP checksums on the CPU, folded into the copy: " +
			"two walks over the payload, not three\n")
	default:
		fmt.Printf("  UDP checksums off\n")
	}
	if merging {
		fmt.Printf("  merging runs of up to %d datagrams, or %d payload bytes,"+
			" segmented on the way out\n", maxSegments, s.maxPayload)
		fmt.Printf("  qdisc bypass off: a merged frame reaches the driver as a list, " +
			"and the bypass can only carry one skb\n")
	} else if *gso {
		fmt.Printf("  no merging: the kernel will not segment a frame " +
			"whose checksum it is not computing\n")
	} else {
		fmt.Printf("  no merging: one frame per packet\n")
	}
	if *kernelDrop {
		fmt.Printf("  kernel drop rule on udp/%d: the stack sees these frames too\n\n",
			listenAddr.Port())
	} else {
		fmt.Printf("  no kernel drop rule: the stack will " +
			"answer every packet with ICMP\n\n")
	}

	var st relaystats.Stats
	var stopping atomic.Bool
	stop := make(chan struct{})

	go func() {
		select {
		case <-sig:
		case <-stop:
			return
		}
		// The receive loop polls with a timeout, so setting this is
		// enough to end it; there is no blocking read to interrupt.
		stopping.Store(true)
	}()

	if *statsEvery > 0 {
		go st.Report(*statsEvery, stop)
	}

	if *cpuProfile != "" {
		stopProfile, err := prof.Start(*cpuProfile)
		if err != nil {
			return err
		}
		defer stopProfile()
	}

	start := time.Now()
	err = forward(rx, s, wire.NewSigner(macKey), listenAddr, &st, &stopping, *cpu)
	close(stop)
	st.Summary(time.Since(start))

	if seen, dropped, derr := rx.Drops(); derr == nil && seen > 0 {
		fmt.Printf(
			"  ring: %d frames arrived, %d dropped with nowhere to put them (%.2f%%)\n",
			seen, dropped, float64(dropped)*100/float64(seen))
	}
	return err
}

func cpuName(cpu int) string {
	if cpu < 0 {
		return "unpinned"
	}
	return fmt.Sprint(cpu)
}

// forward is the dataplane: one block of frames at a time, one flush per block.
func forward(
	rx *rxRing, s *sender, signer *wire.Signer, listen netip.AddrPort,
	st *relaystats.Stats, stopping *atomic.Bool, cpu int,
) error {
	// Keep ring indexes, frame templates, and MAC state on one OS thread.
	unlock, err := pin.LockAndPin(cpu)
	if err != nil {
		return err
	}
	defer unlock()

	listenIP, listenPort := listen.Addr().As4(), listen.Port()
	var c relaystats.Local

	for {
		if stopping.Load() {
			st.Publish(&c)
			return nil
		}
		_, err := rx.ReadBlock(100, func(frame []byte) {
			c.RxPackets++
			c.RxBytes += uint64(len(frame))

			pkt, ok := ether.Parse(frame, listenIP, listenPort)
			if !ok {
				// Not addressed to this relay, or not a whole datagram.
				c.Filtered++
				return
			}
			h, err := wire.ParseHeader(pkt)
			if err != nil {
				if errors.Is(err, wire.ErrTooLong) {
					c.Oversize++
				} else {
					c.Malformed++
				}
				return
			}
			if !signer.Verify(pkt) {
				c.BadMAC++
				return
			}
			s.add(&c, wire.Payload(pkt),
				netip.AddrPortFrom(netip.AddrFrom4(h.DstIP), h.DstPort))
		})
		if err != nil {
			return err
		}
		// Flush the receive block with one transmit syscall.
		s.close(&c)
		if err := s.tx.Flush(); err != nil {
			c.TxErrors++
		}
		st.Tick(&c)
	}
}

// sender turns forwarded payloads into frames in the transmit ring.
//
// It's the same two ideas go_udp_o is built on, said in AF_PACKET's
// vocabulary:
//
//   - The payload is copied once. The NIC computes the checksum from virtio
//     metadata, or [ether.CopyChecksum] computes it during the copy.
//   - Consecutive datagrams that go to the same place and are the same length
//     are written into one slot, one after another, and the frame is labelled
//     with a segment size so the kernel cuts it back apart on the way out.
//     That is what UDP_SEGMENT does for go_udp_o, asked for through the
//     virtio header instead of a socket option: the run
//     costs one ring slot, one skb, one pass through the transmit path and one
//     lock on the device queue, instead of one of each per packet.
type sender struct {
	tx      *txRing
	build   *ether.Builder
	offload bool // put the checksum in the virtio header
	merging bool // allow runs to share a frame

	maxPayload int // payload bytes one slot can hold

	// The open run: a reserved slot that more datagrams may still join.
	open  bool
	dst   netip.AddrPort
	vnet  *virtioNetHdr
	frame []byte
	seg   int    // payload bytes per segment, from the run's first datagram
	segs  int    // datagrams in the run
	total int    // payload bytes written so far
	sum   uint32 // their ones-complement sum, when this relay is computing it
}

// add queues one forwarded datagram.
func (s *sender) add(c *relaystats.Local, payload []byte, dst netip.AddrPort) {
	n := len(payload)

	// Only the final segment may be shorter than seg.
	if s.open && dst == s.dst && n > 0 && n <= s.seg &&
		s.segs < maxSegments && s.total+n <= s.maxPayload {
		copy(s.frame[ether.HeaderLen+s.total:], payload)
		s.total += n
		s.segs++
		if n < s.seg {
			s.close(c)
		}
		return
	}

	s.close(c)
	if !s.reserve() {
		c.TxErrors++
		return
	}
	s.open, s.dst, s.seg, s.segs, s.total = true, dst, n, 1, n
	if s.offload {
		// Checksum offload leaves only the payload copy.
		copy(s.frame[ether.HeaderLen:], payload)
	} else {
		s.sum = ether.CopyChecksum(s.frame[ether.HeaderLen:ether.HeaderLen+n], payload)
	}
	// A zero-length payload cannot start a run: a segmented frame is described
	// by a total and a segment size, and neither can express it.
	if !s.merging || n == 0 {
		s.close(c)
	}
}

// reserve takes the next ring slot, pushing what is
// already queued if the ring has come round on itself.
func (s *sender) reserve() bool {
	vnet, frame := s.tx.Reserve()
	if frame == nil {
		if err := s.tx.Flush(); err != nil {
			return false
		}
		if vnet, frame = s.tx.Reserve(); frame == nil {
			return false
		}
	}
	s.vnet, s.frame = vnet, frame
	return true
}

// close writes headers after the final segment determines total length.
// Merged datagrams require CHECKSUM_PARTIAL because segmentation changes
// each UDP length and checksum.
func (s *sender) close(c *relaystats.Local) {
	if !s.open {
		return
	}
	s.open = false

	l, _ := s.build.Layout(s.frame, s.dst.Addr().As4(), s.dst.Port(), s.total)
	n := l.Len
	if s.offload {
		s.build.FinishOffload(s.frame[:n], l)
		s.vnet.Flags = unix.VIRTIO_NET_HDR_F_NEEDS_CSUM
		s.vnet.CsumStart = ether.CsumStart
		s.vnet.CsumOffset = ether.CsumOffset
	} else {
		s.build.FinishSum(s.frame[:n], l, s.sum)
	}
	s.vnet.HdrLen = ether.HeaderLen
	if s.segs > 1 {
		s.vnet.GSOType = unix.VIRTIO_NET_HDR_GSO_UDP_L4
		s.vnet.GSOSize = uint16(s.seg)
	}
	s.tx.Commit(n)

	c.TxPackets += uint64(s.segs)
	// Count the per-segment headers emitted by the kernel.
	c.TxBytes += uint64(s.segs*ether.HeaderLen + s.total)
}
