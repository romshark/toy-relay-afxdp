package loadgen

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/romshark/toy-relay-afxdp/internal/pin"
	"github.com/romshark/toy-relay-afxdp/underlay/afxdp"
)

// counters holds one sender's progress. It is padded to 128 bytes, which
// puts the 40 bytes of counters of two senders at least 88 bytes apart
// wherever the allocator places them, so no 64-byte cache line holds both
// and two sending cores do not contend for one. 64 bytes of padding would
// not: in 80-byte allocations every fourth pair of senders shares a line.
type counters struct {
	packets   atomic.Uint64 // descriptors handed to the kernel
	completed atomic.Uint64 // descriptors the kernel is done with, i.e. on the wire
	bytes     atomic.Uint64
	starved   atomic.Uint64 // batches skipped for want of frames or ring space
	sleeps    atomic.Uint64 // pacing sleeps
	_         [88]byte
}

// sender owns one AF_XDP socket on one NIC queue from one pinned thread.
type sender struct {
	sock  *afxdp.Socket
	table *frameTable

	batch  int
	pacer  *pacer
	cpu    int
	budget uint64 // packets left to send; 0 means unbounded

	// addrs and lens are the batch handed to SubmitBatch, allocated once.
	addrs []uint64
	lens  []uint32

	c    *counters
	stop *atomic.Bool
}

func newSender(
	sock *afxdp.Socket, table *frameTable, batch int, p *pacer, cpu int,
	budget uint64, c *counters, stop *atomic.Bool,
) *sender {
	return &sender{
		sock: sock, table: table, batch: batch, pacer: p, cpu: cpu, budget: budget,
		addrs: make([]uint64, 0, batch),
		lens:  make([]uint32, 0, batch),
		c:     c, stop: stop,
	}
}

// run sends preallocated batches and performs only kernel-requested TX wakeups.
func (s *sender) run() error {
	unlock, err := pin.LockAndPin(s.cpu)
	if err != nil {
		return err
	}
	defer unlock()

	var (
		unpaced   = s.pacer.unlimited
		bounded   = s.budget > 0
		pkts      uint64
		completed uint64
		bytes     uint64
		starved   uint64
		sleeps    uint64
	)

	for !s.stop.Load() {
		// Only completions return frames to the TX freelist.
		completed += uint64(s.sock.PollCompletions(uint32(s.batch)))

		// Cap the batch before SubmitBatch so reservation never waits.
		n := s.batch
		if free := int(s.sock.FreeFrames()); free < n {
			n = free
		}
		if room := int(s.sock.TxFree()); room < n {
			n = room
		}
		if bounded {
			left := s.budget - pkts
			if left == 0 {
				break
			}
			if left < uint64(n) {
				n = int(left)
			}
		}
		if n == 0 {
			// Wake the kernel while waiting for frames or ring space. A
			// bounded sender waits here too: only a spent budget ends it.
			starved++
			if err := s.sock.FlushTx(); err != nil {
				return fmt.Errorf("flush: %w", err)
			}
			continue
		}

		if !unpaced {
			s.pacer.refill()
		}
		s.addrs, s.lens = s.addrs[:0], s.lens[:0]
		for range n {
			f := s.sock.NextFrame()
			if f.Buf == nil {
				break
			}
			length, bits := s.table.lookup(f.Addr)
			if !unpaced && !s.pacer.take(bits) {
				// Return an unsubmitted frame or the freelist loses it.
				s.sock.ReleaseTxFrame(f.Addr)
				break
			}
			s.addrs = append(s.addrs, f.Addr)
			s.lens = append(s.lens, length)
			bytes += uint64(length)
		}

		if len(s.addrs) == 0 {
			sleeps++
			s.c.sleeps.Store(sleeps)
			s.pacer.wait()
			continue
		}
		if _, err := s.sock.SubmitBatch(s.addrs, s.lens); err != nil {
			return fmt.Errorf("submit: %w", err)
		}
		if err := s.sock.FlushTx(); err != nil {
			return fmt.Errorf("flush: %w", err)
		}
		pkts += uint64(len(s.addrs))

		// The once-per-second reporter does not need per-packet publication.
		s.c.packets.Store(pkts)
		s.c.completed.Store(completed)
		s.c.bytes.Store(bytes)
		s.c.starved.Store(starved)
	}

	// Count only descriptors completed before the shutdown deadline.
	deadline := nanotime() + int64(drainTimeout)
	for completed < pkts && nanotime() < deadline {
		if err := s.sock.FlushTx(); err != nil {
			return fmt.Errorf("final flush: %w", err)
		}
		completed += uint64(s.sock.PollCompletions(uint32(s.batch)))
	}
	s.c.packets.Store(pkts)
	s.c.completed.Store(completed)
	s.c.bytes.Store(bytes)
	s.c.starved.Store(starved)
	s.c.sleeps.Store(sleeps)
	return nil
}

// drainTimeout bounds shutdown if the link stops completing descriptors.
const drainTimeout = 200 * time.Millisecond
