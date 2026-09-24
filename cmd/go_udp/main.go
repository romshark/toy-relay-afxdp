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

	"github.com/romshark/toy-relay-afxdp/internal/key"
	"github.com/romshark/toy-relay-afxdp/internal/prof"
	"github.com/romshark/toy-relay-afxdp/internal/relaystats"
	"github.com/romshark/toy-relay-afxdp/wire"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "go_udp: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", "10.0.1.2:40000", "address to receive on")
	egress := flag.String("egress", ":0", "address to send from")
	rcvbuf := flag.Int("rcvbuf", 8<<20,
		"SO_RCVBUF in bytes; the kernel clamps to net.core.rmem_max")
	sndbuf := flag.Int("sndbuf", 8<<20,
		"SO_SNDBUF in bytes; the kernel clamps to net.core.wmem_max")
	cpuProfile := flag.String("cpuprofile", "",
		"write a CPU profile here on the way out, to be used as PGO input")
	statsEvery := flag.Duration("stats", time.Second,
		"progress interval, 0 to print only the summary")
	flag.Parse()

	macKey, err := key.Resolve()
	if err != nil {
		return err
	}

	in, err := listenUDP(*listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *listen, err)
	}
	defer func() { _ = in.Close() }()

	out, err := listenUDP(*egress)
	if err != nil {
		return fmt.Errorf("open egress socket on %s: %w", *egress, err)
	}
	defer func() { _ = out.Close() }()

	// The kernel clamps the request to net.core.rmem_max, about 200 kB by
	// default, and doubles what is left (sock_setsockopt in net/core/sock.c),
	// so getsockopt reports twice what was asked for when nothing was clamped.
	// Report what it granted, because a program that sets SO_RCVBUF and
	// assumes it worked is usually wrong.
	if err := in.SetReadBuffer(*rcvbuf); err != nil {
		return fmt.Errorf("set receive buffer: %w", err)
	}
	if err := out.SetWriteBuffer(*sndbuf); err != nil {
		return fmt.Errorf("set send buffer: %w", err)
	}
	gotRcv, _ := sockBuf(in, syscall.SO_RCVBUF)
	gotSnd, _ := sockBuf(out, syscall.SO_SNDBUF)

	fmt.Printf("go_udp: receiving on %s, sending from %s\n",
		in.LocalAddr(), out.LocalAddr())
	fmt.Printf("  net.UDPConn, one goroutine, one syscall per packet, " +
		"no allocations on the hot path\n")
	fmt.Printf("  SO_RCVBUF %d asked / %d granted, SO_SNDBUF %d asked / %d granted\n",
		*rcvbuf, gotRcv, *sndbuf, gotSnd)
	if gotRcv < 2**rcvbuf {
		fmt.Printf("  note: raise net.core.rmem_max to get the receive buffer you asked for\n")
	}
	if gotSnd < 2**sndbuf {
		fmt.Printf("  note: raise net.core.wmem_max to get the send buffer you asked for\n")
	}
	fmt.Println()

	var st relaystats.Stats
	var stopping atomic.Bool
	stop := make(chan struct{})

	// Closing the socket is the only way out of a blocking net.UDPConn read.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
		case <-stop:
			return
		}
		stopping.Store(true)
		_ = in.Close()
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
	err = forward(in, out, wire.NewSigner(macKey), &st, &stopping)
	close(stop)
	st.Summary(time.Since(start))
	return err
}

func forward(
	in, out *net.UDPConn, signer *wire.Signer,
	st *relaystats.Stats, stopping *atomic.Bool,
) error {
	const readBuf = wire.MaxPacket + 1
	buf := make([]byte, readBuf)
	var c relaystats.Local

	for {
		n, err := in.Read(buf)
		if err != nil {
			if stopping.Load() || errors.Is(err, net.ErrClosed) {
				st.Publish(&c)
				return nil
			}
			return fmt.Errorf("read: %w", err)
		}
		pkt := buf[:n]
		c.RxPackets++
		c.RxBytes += uint64(n)
		// Before the parse, so a run where every packet fails its MAC still
		// publishes. The batched relays tick once per batch for the same
		// reason.
		st.Tick(&c)

		h, err := wire.ParseHeader(pkt)
		if err != nil {
			if errors.Is(err, wire.ErrTooLong) {
				c.Oversize++
			} else {
				c.Malformed++
			}
			continue
		}

		// Before anything in the header is believed, including the destination.
		if !signer.Verify(pkt) {
			c.BadMAC++
			continue
		}

		dst := netip.AddrPortFrom(netip.AddrFrom4(h.DstIP), h.DstPort)
		payload := wire.Payload(pkt)
		m, err := out.WriteToUDPAddrPort(payload, dst)
		if err != nil {
			c.TxErrors++
			continue
		}
		c.TxPackets++
		c.TxBytes += uint64(m)
	}
}

func listenUDP(addr string) (*net.UDPConn, error) {
	a, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP("udp4", a)
}

func sockBuf(c *net.UDPConn, opt int) (int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var v int
	var serr error
	if err := rc.Control(func(fd uintptr) {
		v, serr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, opt)
	}); err != nil {
		return 0, err
	}
	return v, serr
}
