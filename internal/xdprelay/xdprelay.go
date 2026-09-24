package xdprelay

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

	"github.com/romshark/toy-relay-afxdp/internal/ether"
	"github.com/romshark/toy-relay-afxdp/internal/key"
	"github.com/romshark/toy-relay-afxdp/internal/relaystats"
	"github.com/romshark/toy-relay-afxdp/underlay/afxdp"
)

// Config is the AF_XDP relay's flag set, kept out of its main package so that
// the relay and everything that starts it, cmd/run's deployments and the
// acceptance suite, agree on what each flag means.
type Config struct {
	In         string
	Out        string
	Listen     string
	Egress     string
	NextHop    string
	Queue      int
	RSS        bool
	SharedUmem bool
	Mode       string
	CPU        int
	Batch      int
	Frames     int
	TTL        int
	Csum       bool
	Stats      time.Duration

	// CPUProfile is where to write the profile that feeds `go build`'s
	// profile-guided optimisation. Empty writes none.
	CPUProfile string
}

// Flags registers the common flags on fs and returns the Config they fill in.
func Flags(fs *flag.FlagSet) *Config {
	var c Config
	fs.StringVar(&c.In, "in", "", "ingress interface (required)")
	fs.StringVar(&c.Out, "out", "", "egress interface; defaults to -in")
	fs.StringVar(&c.Listen, "listen", "10.0.1.2:40000", "address to receive on")
	fs.StringVar(&c.Egress, "egress", "10.0.2.1:0",
		"address to send from; port 0 reuses the listen port")
	fs.StringVar(&c.NextHop, "next-hop", "",
		"IP whose MAC every forwarded frame is addressed to; "+
			"defaults to the one neighbour on the egress interface")
	fs.IntVar(&c.Queue, "queue", 0, "NIC queue to bind")
	fs.BoolVar(&c.RSS, "rss", true,
		"point the whole RSS table at the bound queue, and restore it on exit; "+
			"refuses a table that is not the even spread over the device's queues")
	fs.StringVar(&c.Mode, "xdp-mode", ModeAuto,
		"how hard to insist on zero-copy: "+ModeAuto+" asks and takes copy mode if the "+
			"driver declines, "+ModeZerocopy+" asks and fails if it declines, "+
			ModeCopy+" asks for copy mode")
	fs.BoolVar(&c.SharedUmem, "shared-umem", false,
		"bind the transmit socket over the receive socket's UMEM (XDP_SHARED_UMEM), "+
			"so that a received frame is forwarded from where it lies and no payload is copied")
	fs.IntVar(&c.CPU, "cpu", -1, "pin the dataplane to this CPU; -1 to leave it alone")
	fs.IntVar(&c.Batch, "batch", 64, "frames per receive batch")
	fs.IntVar(&c.Frames, "frames", 8192, "UMEM frames per socket")
	fs.IntVar(&c.TTL, "ttl", 64, "TTL of forwarded packets")
	fs.BoolVar(&c.Csum, "csum", true, "compute UDP checksums")
	fs.DurationVar(&c.Stats, "stats", time.Second,
		"progress interval, 0 to print only the summary")
	fs.StringVar(&c.CPUProfile, "cpuprofile", "",
		"write a CPU profile here on the way out, to be used as PGO input")
	return &c
}

// The values -xdp-mode takes. Every AF_XDP relay here has the same three, and
// the registry names a deployment after the one it passes.
const (
	// ModeAuto asks for zero-copy and takes copy mode if the driver declines,
	// which is what a relay that wants to run wants.
	ModeAuto = "auto"
	// ModeZerocopy asks for zero-copy and fails if the driver declines.
	// This prevents a zero-copy row from recording copy-mode results.
	ModeZerocopy = "zerocopy"
	// ModeCopy requires copy mode.
	ModeCopy = "copy"
)

// Resolved is a Config that has been validated and turned into the addresses,
// interfaces and key a relay actually forwards with.
type Resolved struct {
	*Config

	ListenAddr netip.AddrPort
	EgressAddr netip.AddrPort
	ListenIP   [4]byte
	ListenPort uint16

	EgressIface *net.Interface
	PeerMAC     net.HardwareAddr
	PeerIP      string
	Key         []byte
}

// Resolve checks the configuration and looks up everything that has to exist
// before a socket is opened, so a typo is an error before the NIC is touched.
func (c *Config) Resolve() (*Resolved, error) {
	if c.In == "" {
		return nil, errors.New("-in is required")
	}
	// Every ring is indexed with a mask, by the kernel as well as here, so a
	// size that is not a power of two indexes into the wrong slot rather than
	// failing. -frames is halved to size the rings, so it has to be one too.
	if c.Frames < 4 || c.Frames&(c.Frames-1) != 0 {
		return nil, fmt.Errorf("-frames must be a power of two, got %d", c.Frames)
	}
	if c.Batch < 1 {
		return nil, fmt.Errorf("-batch must be at least 1, got %d", c.Batch)
	}
	if c.TTL < 0 || c.TTL > 255 {
		return nil, fmt.Errorf("-ttl must be between 0 and 255, got %d", c.TTL)
	}
	switch c.Mode {
	case ModeAuto, ModeZerocopy, ModeCopy:
	default:
		return nil, fmt.Errorf("-xdp-mode: %q is not one of %s, %s, %s",
			c.Mode, ModeAuto, ModeZerocopy, ModeCopy)
	}
	if c.Out == "" {
		c.Out = c.In
	}

	macKey, err := key.Resolve()
	if err != nil {
		return nil, err
	}
	listenAddr, err := netip.ParseAddrPort(c.Listen)
	if err != nil {
		return nil, fmt.Errorf("-listen: %w", err)
	}
	if !listenAddr.Addr().Is4() {
		return nil, fmt.Errorf("-listen: %s is not IPv4", c.Listen)
	}
	egressAddr, err := netip.ParseAddrPort(c.Egress)
	if err != nil {
		return nil, fmt.Errorf("-egress: %w", err)
	}
	if !egressAddr.Addr().Is4() {
		return nil, fmt.Errorf("-egress: %s is not IPv4", c.Egress)
	}
	if egressAddr.Port() == 0 {
		egressAddr = netip.AddrPortFrom(egressAddr.Addr(), listenAddr.Port())
	}

	egressIface, err := net.InterfaceByName(c.Out)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", c.Out, err)
	}
	peerMAC, peerIP, err := ether.NextHop(c.Out, c.NextHop)
	if err != nil {
		return nil, err
	}

	return &Resolved{
		Config:      c,
		ListenAddr:  listenAddr,
		EgressAddr:  egressAddr,
		ListenIP:    listenAddr.Addr().As4(),
		ListenPort:  listenAddr.Port(),
		EgressIface: egressIface,
		PeerMAC:     peerMAC,
		PeerIP:      peerIP,
		Key:         macKey,
	}, nil
}

// Builder returns the egress frame builder this configuration describes.
func (r *Resolved) Builder() *ether.Builder {
	return ether.NewBuilder(r.EgressIface.HardwareAddr, r.PeerMAC,
		r.EgressAddr, uint8(r.TTL), r.Csum)
}

// Sockets is the pair of AF_XDP sockets a relay forwards between, and
// everything that has to be undone when it stops.
type Sockets struct {
	Rx *afxdp.Socket
	Tx *afxdp.Socket

	rxIface    *afxdp.Interface
	txIface    *afxdp.Interface
	restoreRSS func() error
}

// Open steers RSS, attaches the XDP programs and binds both sockets, each with
// a UMEM of its own. The caller must Close the result, including when it later
// fails to start.
func (r *Resolved) Open() (*Sockets, error) { return r.open(r.SharedUmem) }

// WantZerocopy reports whether the deployment asked for zero-copy at all, so
// that a relay can tell a driver's refusal from its own -xdp-mode=copy.
func (r *Resolved) WantZerocopy() bool { return r.Mode != ModeCopy }

func (r *Resolved) open(shared bool) (_ *Sockets, err error) {
	s := &Sockets{}
	// Anything already built has to come down if a later step fails, or the
	// NIC is left in XDP mode with the RSS table collapsed onto one queue.
	defer func() {
		if err != nil {
			s.Close()
		}
	}()

	if r.RSS {
		if r.Queue != 0 {
			return nil, fmt.Errorf("-rss can only steer onto queue 0, not %d; "+
				"pass -rss=false and steer it yourself", r.Queue)
		}
		restore, err := SteerRSS(r.In)
		if err != nil {
			return nil, err
		}
		s.restoreRSS = restore
	}

	// The ingress netdevice carries the sockfilter XDP program: it parses each
	// frame in the driver, looks the destination address and port up in a map,
	// and redirects the matches into this socket. Everything else, ARP, ICMP
	// and other ports, carries on into the kernel stack untouched, which is
	// why this relay needs no firewall rule to keep the kernel off its
	// traffic.
	s.rxIface, err = afxdp.NewInterface(r.In)
	if err != nil {
		return nil, fmt.Errorf("attach the XDP program to %s: %w", r.In, err)
	}
	if err := s.rxIface.AddAddrPort(r.ListenAddr); err != nil {
		return nil, fmt.Errorf("tell the XDP program about %s: %w", r.ListenAddr, err)
	}

	// The receive socket transmits nothing, but a UMEM-owning socket still
	// registers a TX and a completion ring. They are sized like the RX ring,
	// and afxdp.Open parks the frames the fill ring does not take, half the
	// UMEM, in a TX freelist this socket never uses. relay-c and relay-rs
	// size theirs the same way, so the rows stay comparable.
	rxConf := afxdp.SocketConfig{
		QueueID:   uint32(r.Queue),
		NumFrames: uint32(r.Frames),
		RxSize:    uint32(r.Frames / 2),
		TxSize:    uint32(r.Frames / 2),
		CqSize:    uint32(r.Frames / 2),
		BatchSize: uint32(r.Batch),

		NoZerocopyFallback: r.Mode == ModeZerocopy,
	}
	// Open validates its own copy of the config too; doing it here first puts
	// the socket's name on the error, before the NIC is touched.
	if err := rxConf.ValidateAndSetDefaults(); err != nil {
		return nil, fmt.Errorf("receive socket: %w", err)
	}
	s.Rx, err = afxdp.Open(rxConf, s.rxIface, true, r.WantZerocopy())
	if err != nil {
		return nil, fmt.Errorf("open queue %d on %s: %w", r.Queue, r.In, err)
	}

	// The egress netdevice needs an XDP program too, even though nothing is
	// received through it: mlx5 only opens a queue's AF_XDP rings while the
	// device is in XDP mode. See [afxdp.NewTxInterface].
	s.txIface, err = afxdp.NewTxInterface(r.Out)
	if err != nil {
		return nil, fmt.Errorf("prepare %s for AF_XDP TX: %w", r.Out, err)
	}

	// The completion ring has to be at least as large as the TX ring: a frame
	// is only free again once its completion has been read, so a completion
	// ring that cannot hold every outstanding descriptor is a ring that can
	// stall with frames the relay believes are in flight.
	txConf := afxdp.SocketConfig{
		QueueID:   uint32(r.Queue),
		NumFrames: uint32(r.Frames),
		TxSize:    uint32(r.Frames / 2),
		CqSize:    uint32(r.Frames / 2),
		BatchSize: uint32(r.Batch),
		TxOnly:    true,

		NoZerocopyFallback: r.Mode == ModeZerocopy,
	}
	if err := txConf.ValidateAndSetDefaults(); err != nil {
		return nil, fmt.Errorf("transmit socket: %w", err)
	}
	if shared {
		s.Tx, err = afxdp.OpenShared(txConf, s.txIface, s.Rx)
	} else {
		s.Tx, err = afxdp.Open(txConf, s.txIface, true, r.WantZerocopy())
	}
	if err != nil {
		return nil, fmt.Errorf("open TX queue %d on %s: %w", r.Queue, r.Out, err)
	}

	// afxdp.Open publishes frames [0, RxSize) before returning. Republishing
	// them would list each frame twice and let the NIC overwrite unread frames.
	// The dataplane returns consumed frames through ReleaseBatch.
	return s, nil
}

// Close undoes Open, in the reverse order, skipping whatever never came up.
func (s *Sockets) Close() {
	if s.Tx != nil {
		_ = s.Tx.Close()
	}
	if s.txIface != nil {
		_ = s.txIface.Close()
	}
	if s.Rx != nil {
		_ = s.Rx.Close()
	}
	if s.rxIface != nil {
		_ = s.rxIface.Close()
	}
	// Last, and reported rather than returned: leaving the RSS table collapsed
	// onto one queue silently halves the next unrelated thing that uses this
	// NIC, so a failure here has to be seen even on a path that ignores errors.
	if s.restoreRSS != nil {
		if err := s.restoreRSS(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "xdprelay: %v\n", err)
		}
	}
}

// Report prints the socket counters that mean packets were lost inside the
// relay rather than before it. Silent when there is nothing to say and on a
// Sockets whose sockets never came up.
func (s *Sockets) Report() {
	if s.Rx == nil || s.Tx == nil {
		return
	}
	if st, err := s.Rx.Stats(); err == nil {
		if st.RxDropped+st.RxRingFull+st.RxFillRingEmptyDescs+st.RxInvalidDescs > 0 {
			fmt.Printf("  rx socket: %d dropped, %d ring full, %d fill ring empty, %d invalid descs\n",
				st.RxDropped, st.RxRingFull, st.RxFillRingEmptyDescs, st.RxInvalidDescs)
		}
	}
	if st, err := s.Tx.Stats(); err == nil {
		if st.TxInvalidDescs+st.TxRingEmptyDescs > 0 {
			fmt.Printf("  tx socket: %d invalid descs, %d ring empty\n",
				st.TxInvalidDescs, st.TxRingEmptyDescs)
		}
	}
}

// Signals holds SIGINT and SIGTERM for a relay from before it changes the
// machine until after it has put the machine back. A signal outside that span
// takes its default action, which ends the process without running the
// deferred restores and leaves the RSS table collapsed onto one queue.
type Signals struct {
	c chan os.Signal
}

// CatchSignals starts holding SIGINT and SIGTERM. Call it before
// [Resolved.Open], and defer [Signals.Release] before deferring
// [Sockets.Close], so the release runs after the restore.
func CatchSignals() *Signals {
	s := &Signals{c: make(chan os.Signal, 1)}
	signal.Notify(s.c, os.Interrupt, syscall.SIGTERM)
	return s
}

// Release gives SIGINT and SIGTERM their default action back.
func (s *Signals) Release() { signal.Stop(s.c) }

// Session is the stop signal and the statistics reporter, which both relays
// drive identically.
type Session struct {
	Stats    relaystats.Stats
	Stopping atomic.Bool

	stop  chan struct{}
	start time.Time
}

// NewSession starts the progress reporter and sets Stopping on the first
// signal sigs holds, including one that arrived before the session started.
// A relay that leaves one running is worse than one that fails, so Ctrl-C sets
// Stopping and lets the dataplane unwind rather than killing it where it is.
func NewSession(sigs *Signals, statsEvery time.Duration) *Session {
	s := &Session{stop: make(chan struct{}), start: time.Now()}
	go func() {
		select {
		case <-sigs.c:
			s.Stopping.Store(true)
		case <-s.stop:
		}
	}()
	if statsEvery > 0 {
		go s.Stats.Report(statsEvery, s.stop)
	}
	return s
}

// Close stops the reporter and prints the summary for the run. Signals keep
// being held until [Signals.Release].
func (s *Session) Close() {
	close(s.stop)
	s.Stats.Summary(time.Since(s.start))
}
