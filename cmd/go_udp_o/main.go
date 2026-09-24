package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/romshark/toy-relay-afxdp/internal/key"
	"github.com/romshark/toy-relay-afxdp/internal/pin"
	"github.com/romshark/toy-relay-afxdp/internal/prof"
	"github.com/romshark/toy-relay-afxdp/internal/relaystats"
	"github.com/romshark/toy-relay-afxdp/wire"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "go_udp_o: %v\n", err)
		os.Exit(1)
	}
}

const (
	// Cache-line-aligned receive slot. Packets over MaxPacket are rejected,
	// whether or not the kernel truncates them.
	plainBufLen = 1536

	// GRO may coalesce up to gso_max_size;
	// smaller slots can silently lose tail datagrams.
	groBufLen = 64 * 1024

	// UDP GSO limits. Exceeding either rejects the whole message with EINVAL.
	maxSegments = 64
	maxSegBytes = 60 * 1024

	// Bounds receive waits so the loop can observe shutdown.
	idleTimeout = 100 * time.Millisecond
)

func run() error {
	listen := flag.String("listen", "10.0.1.2:40000", "address to receive on")
	egress := flag.String("egress", ":0", "address to send from")
	batch := flag.Int("batch", 64, "datagrams per recvmmsg, and messages per sendmmsg")
	gso := flag.Bool("gso", true,
		"merge same-destination, same-size runs into one send (UDP_SEGMENT)")
	gro := flag.Bool("gro", false,
		"take coalesced datagrams from the kernel (UDP_GRO); needs 64 kB receive slots")
	csum := flag.Bool("csum", true, "compute UDP checksums on forwarded packets")
	busyPoll := flag.Int("busy-poll", 0,
		"SO_BUSY_POLL budget in microseconds for a receive that has to wait; "+
			"0 to leave it off")
	cpu := flag.Int("cpu", -1,
		"pin the dataplane to this CPU; -1 to lock a thread but not pin it")
	rcvbuf := flag.Int("rcvbuf", 8<<20,
		"SO_RCVBUF in bytes; the kernel clamps to net.core.rmem_max")
	sndbuf := flag.Int("sndbuf", 8<<20,
		"SO_SNDBUF in bytes; the kernel clamps to net.core.wmem_max")
	cpuProfile := flag.String("cpuprofile", "",
		"write a CPU profile here on the way out, to be used as PGO input")
	statsEvery := flag.Duration("stats", time.Second,
		"progress interval, 0 to print only the summary")
	flag.Parse()

	if *batch < 1 {
		return fmt.Errorf("-batch must be at least 1, got %d", *batch)
	}
	macKey, err := key.Resolve()
	if err != nil {
		return err
	}

	in, err := openSock(*listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *listen, err)
	}
	defer func() { _ = in.Close() }()
	out, err := openSock(*egress)
	if err != nil {
		return fmt.Errorf("open egress socket on %s: %w", *egress, err)
	}
	defer func() { _ = out.Close() }()

	gotRcv, err := in.setBuf(unix.SO_RCVBUF, *rcvbuf)
	if err != nil {
		return fmt.Errorf("set receive buffer: %w", err)
	}
	gotSnd, err := out.setBuf(unix.SO_SNDBUF, *sndbuf)
	if err != nil {
		return fmt.Errorf("set send buffer: %w", err)
	}
	if err := in.setRecvTimeout(idleTimeout); err != nil {
		return fmt.Errorf("set receive timeout: %w", err)
	}
	if !*csum {
		if err := out.disableTxChecksum(); err != nil {
			return fmt.Errorf("disable transmit checksums: %w", err)
		}
	}
	var groNote string
	if *gro {
		if err := in.enableGRO(); err != nil {
			*gro = false
			groNote = fmt.Sprintf("  note: UDP_GRO is not available here (%v); "+
				"receiving one datagram at a time\n", err)
		}
	}
	if *gso && !out.hasGSO() {
		*gso = false
		groNote += "  note: UDP_SEGMENT is not available here; " +
			"sending one datagram per message\n"
	}
	if *busyPoll > 0 {
		if err := in.setBusyPoll(*busyPoll); err != nil {
			return fmt.Errorf("set busy poll: %w", err)
		}
	}

	r := newRelay(in, out, wire.NewSigner(macKey), *batch, *gro, *gso)

	fmt.Printf("go_udp_o: receiving on %s, sending from %s\n", in, out)
	fmt.Printf("  raw UDP sockets, one pinned goroutine, recvmmsg and sendmmsg,"+
		" batch %d, no copy of the payload\n", *batch)
	fmt.Printf("  UDP_GRO %v, UDP_SEGMENT %v, UDP checksums %v, busy poll %d us, CPU %s\n",
		*gro, *gso, *csum, *busyPoll, cpuName(*cpu))
	fmt.Printf("  SO_RCVBUF %d asked / %d granted, SO_SNDBUF %d asked / %d granted,"+
		" receive slab %d kB\n",
		*rcvbuf, gotRcv, *sndbuf, gotSnd, len(r.slab)>>10)
	if gotRcv < 2**rcvbuf {
		fmt.Printf("  note: raise net.core.rmem_max to get the receive buffer you asked for\n")
	}
	if gotSnd < 2**sndbuf {
		fmt.Printf("  note: raise net.core.wmem_max to get the send buffer you asked for\n")
	}
	if !*csum && *gso {
		fmt.Printf("  note: -csum=false does not reach a merged send;" +
			" the kernel checksums every segmented skb\n")
	}
	fmt.Print(groNote)
	fmt.Println()

	var stopping atomic.Bool
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
		case <-stop:
			return
		}
		// SO_RCVTIMEO lets forward observe this without closing the socket.
		stopping.Store(true)
	}()

	var st relaystats.Stats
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
	err = r.forward(&st, &stopping, *cpu)
	close(stop)
	st.Summary(time.Since(start))
	return err
}

func cpuName(cpu int) string {
	if cpu < 0 {
		return "unpinned"
	}
	return fmt.Sprint(cpu)
}

// relay owns the dataplane sockets and preallocated buffers.
type relay struct {
	in, out *sock
	signer  *wire.Signer

	bufLen int
	slab   []byte // contiguous receive slots

	rxMsgs []mmsghdr
	rxIovs []unix.Iovec
	rxCtl  []byte // one GRO control buffer per message
	ctlLen int

	// Pending sends: one iovec per datagram and one message per GSO run.
	txMsgs  []mmsghdr
	txIovs  []unix.Iovec
	txNames []unix.RawSockaddrInet4
	txCtl   []byte
	txSegs  []int // datagrams per message
	txBytes []int // payload bytes per message
	nMsg    int
	nIov    int

	// Current GSO run, stored in the last txMsgs entry.
	grpOpen  bool
	grpDst   unix.RawSockaddrInet4
	grpSeg   int // initial segment length
	grpSegs  int
	grpBytes int

	gro bool
	gso bool
}

// Control buffer per receive slot; too little space drops the control message.
const rxCtlLen = 64

func newRelay(in, out *sock, signer *wire.Signer, batch int, gro, gso bool) *relay {
	bufLen := plainBufLen
	if gro {
		bufLen = groBufLen
	}
	r := &relay{
		in: in, out: out, signer: signer,
		bufLen:  bufLen,
		slab:    make([]byte, batch*bufLen),
		rxMsgs:  make([]mmsghdr, batch),
		rxIovs:  make([]unix.Iovec, batch),
		txMsgs:  make([]mmsghdr, batch),
		txIovs:  make([]unix.Iovec, batch),
		txNames: make([]unix.RawSockaddrInet4, batch),
		txCtl:   make([]byte, batch*segmentCmsgLen),
		txSegs:  make([]int, batch),
		txBytes: make([]int, batch),
		gro:     gro,
		gso:     gso,
	}
	if gro {
		r.rxCtl = make([]byte, batch*rxCtlLen)
		r.ctlLen = rxCtlLen
	}
	for i := range r.rxMsgs {
		r.rxIovs[i].Base = &r.slab[i*bufLen]
		r.rxIovs[i].SetLen(bufLen)
		m := &r.rxMsgs[i].hdr
		m.Iov = &r.rxIovs[i]
		m.SetIovlen(1)
		// Source addresses are unused, so leave msg_name nil.
		if gro {
			m.Control = &r.rxCtl[i*rxCtlLen]
			m.SetControllen(rxCtlLen)
		}
	}
	return r
}

func (r *relay) forward(st *relaystats.Stats, stopping *atomic.Bool, cpu int) error {
	unlock, err := pin.LockAndPin(cpu)
	if err != nil {
		return err
	}
	defer unlock()

	var c relaystats.Local
	for {
		if stopping.Load() {
			st.Publish(&c)
			return nil
		}
		n, errno := r.receive()
		if errno != 0 {
			// A receive timeout or a signal, neither of which ends the loop.
			if errno == unix.EAGAIN || errno == unix.EINTR {
				continue
			}
			return fmt.Errorf("recvmmsg: %w", errno)
		}

		for i := range n {
			r.deliver(&c, i)
		}
		r.flush(&c)
		st.Tick(&c)
	}
}

// receive drains queued datagrams, then blocks if empty.
// The blocking call enables SO_BUSY_POLL; SO_RCVTIMEO bounds it.
func (r *relay) receive() (int, unix.Errno) {
	if r.gro {
		// recvmsg overwrites Controllen; reset it before reuse.
		for i := range r.rxMsgs {
			r.rxMsgs[i].hdr.SetControllen(r.ctlLen)
		}
	}
	n, errno := recvmmsg(r.in.fd, r.rxMsgs, unix.MSG_DONTWAIT)
	if errno == unix.EAGAIN {
		// Without MSG_WAITFORONE every one of the len(rxMsgs) receives
		// blocks, and a partial batch waits out SO_RCVTIMEO: 100 ms of
		// latency for a lone packet, about 64 ms per packet at 1 kpps.
		n, errno = recvmmsg(r.in.fd, r.rxMsgs, unix.MSG_WAITFORONE)
	}
	return n, errno
}

// deliver splits GRO bursts before applying forwarding rules.
func (r *relay) deliver(c *relaystats.Local, i int) {
	buf := r.slab[i*r.bufLen:][:r.rxMsgs[i].n]

	seg := 0
	if r.gro {
		seg = groSegmentSize(r.rxCtl[i*r.ctlLen:][:r.rxMsgs[i].hdr.Controllen])
	}
	if seg <= 0 || seg >= len(buf) {
		r.one(c, buf)
		return
	}
	// GRO segments are equal-sized except for a possible short tail.
	for off := 0; off < len(buf); off += seg {
		end := min(off+seg, len(buf))
		r.one(c, buf[off:end])
	}
}

func (r *relay) one(c *relaystats.Local, pkt []byte) {
	c.RxPackets++
	c.RxBytes += uint64(len(pkt))

	h, err := wire.ParseHeader(pkt)
	if err != nil {
		if errors.Is(err, wire.ErrTooLong) {
			c.Oversize++
		} else {
			c.Malformed++
		}
		return
	}
	// Authenticate before using the destination.
	if !r.signer.Verify(pkt) {
		c.BadMAC++
		return
	}

	var dst unix.RawSockaddrInet4
	dst.Family = unix.AF_INET
	dst.Addr = h.DstIP
	putPort(&dst, h.DstPort)
	r.enqueue(c, wire.Payload(pkt), dst)
}

// enqueue groups consecutive datagrams for UDP GSO. Destinations must match;
// segments use the initial length except for a possible short tail.
// Payload iovecs continue to point into the receive slab.
func (r *relay) enqueue(c *relaystats.Local, payload []byte, dst unix.RawSockaddrInet4) {
	n := len(payload)

	if r.grpOpen && dst == r.grpDst && n > 0 && n <= r.grpSeg &&
		r.grpSegs < maxSegments && r.grpBytes+n <= maxSegBytes && r.nIov < len(r.txIovs) {
		r.pushIov(payload)
		r.grpSegs++
		r.grpBytes += n
		m := &r.txMsgs[r.nMsg-1]
		m.hdr.SetIovlen(r.grpSegs)
		r.txSegs[r.nMsg-1] = r.grpSegs
		r.txBytes[r.nMsg-1] = r.grpBytes
		if r.grpSegs == 2 {
			// A lone datagram is cheaper without control data.
			m.hdr.Control = &r.txCtl[(r.nMsg-1)*segmentCmsgLen]
			m.hdr.SetControllen(putSegmentCmsg(
				r.txCtl[(r.nMsg-1)*segmentCmsgLen:], uint16(r.grpSeg)))
		}
		if n < r.grpSeg {
			r.grpOpen = false
		}
		return
	}

	if r.nMsg == len(r.txMsgs) || r.nIov == len(r.txIovs) {
		r.flush(c)
	}
	i := r.nMsg
	r.txNames[i] = dst
	m := &r.txMsgs[i].hdr
	m.Name = (*byte)(unsafe.Pointer(&r.txNames[i]))
	m.Namelen = unix.SizeofSockaddrInet4
	m.Iov = &r.txIovs[r.nIov]
	m.SetIovlen(1)
	m.Control = nil
	m.SetControllen(0)
	r.pushIov(payload)
	r.txSegs[i] = 1
	r.txBytes[i] = n
	r.nMsg++

	// UDP_SEGMENT cannot encode a zero-length segment.
	r.grpOpen = r.gso && n > 0
	r.grpDst, r.grpSeg, r.grpSegs, r.grpBytes = dst, n, 1, n
}

// unsafe.SliceData handles empty payloads; &payload[0] would panic.
func (r *relay) pushIov(payload []byte) {
	r.txIovs[r.nIov].Base = unsafe.SliceData(payload)
	r.txIovs[r.nIov].SetLen(len(payload))
	r.nIov++
}

// flush counts unsent datagrams as errors instead of stopping the relay.
func (r *relay) flush(c *relaystats.Local) {
	if r.nMsg == 0 {
		return
	}
	sent, errno := sendmmsg(r.out.fd, r.txMsgs[:r.nMsg], 0)
	if errno != 0 {
		sent = 0
	}
	for i := range r.nMsg {
		if i < sent {
			c.TxPackets += uint64(r.txSegs[i])
			c.TxBytes += uint64(r.txBytes[i])
		} else {
			c.TxErrors += uint64(r.txSegs[i])
		}
	}
	r.nMsg, r.nIov = 0, 0
	r.grpOpen = false
}
