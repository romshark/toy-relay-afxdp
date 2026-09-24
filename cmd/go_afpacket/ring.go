package main

import (
	"fmt"
	"net"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ifaceIndex looks up an interface by name, in whatever
// network namespace this process is in.
func ifaceIndex(name string) (int, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("interface %q: %w", name, err)
	}
	return ifi.Index, nil
}

// htons puts a 16-bit value in network byte order.
func htons(v uint16) uint16 { return v<<8 | v>>8 }

// rxRing is a TPACKET_V3 receive ring. Ready blocks avoid receive syscalls on
// the busy path. AF_PACKET sees traffic after GRO and cannot request UDP_GRO.
type rxRing struct {
	fd        int
	mem       []byte
	blockSize int
	blocks    int
	cur       int
}

func newRxRing(iface string, blockSize, blocks, frameSize int) (*rxRing, error) {
	if blockSize%frameSize != 0 {
		return nil, fmt.Errorf("block size %d is not a multiple of frame size %d",
			blockSize, frameSize)
	}
	ifi, err := ifaceIndex(iface)
	if err != nil {
		return nil, err
	}

	// ETH_P_IP rather than ETH_P_ALL: ARP, IPv6 and the rest never reach the ring,
	// so they cost neither a copy nor a ring slot.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC,
		int(htons(unix.ETH_P_IP)))
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET socket: %w", err)
	}
	r := &rxRing{fd: fd, blockSize: blockSize, blocks: blocks}

	if err := unix.SetsockoptInt(
		fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3,
	); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("PACKET_VERSION TPACKET_V3: %w", err)
	}
	req := &unix.TpacketReq3{
		Block_size:     uint32(blockSize),
		Block_nr:       uint32(blocks),
		Frame_size:     uint32(frameSize),
		Frame_nr:       uint32(blockSize / frameSize * blocks),
		Retire_blk_tov: 10,
	}
	if err := unix.SetsockoptTpacketReq3(
		fd, unix.SOL_PACKET, unix.PACKET_RX_RING, req,
	); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("PACKET_RX_RING: %w", err)
	}
	mem, err := unix.Mmap(fd, 0, blockSize*blocks,
		unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("mmap %d bytes of ring: %w", blockSize*blocks, err)
	}
	r.mem = mem

	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_IP),
		Ifindex:  ifi,
	}); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("bind to %s: %w", iface, err)
	}
	return r, nil
}

func (r *rxRing) blockHdr(i int) *unix.TpacketHdrV1 {
	desc := (*unix.TpacketBlockDesc)(unsafe.Pointer(&r.mem[i*r.blockSize]))
	return (*unix.TpacketHdrV1)(unsafe.Pointer(&desc.Hdr[0]))
}

// ReadBlock hands every frame of the next ready block to f, then returns the
// block to the kernel. It waits up to timeoutMS for a block and returns 0 if
// none arrives, so a caller can check for shutdown between blocks.
func (r *rxRing) ReadBlock(timeoutMS int, f func(frame []byte)) (int, error) {
	h := r.blockHdr(r.cur)

	// The kernel writes this word from another CPU, so it has to be read atomically;
	// a plain load may be hoisted out of the loop and spin forever.
	for atomic.LoadUint32(&h.Block_status)&unix.TP_STATUS_USER == 0 {
		pfd := []unix.PollFd{{Fd: int32(r.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, timeoutMS)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return 0, fmt.Errorf("poll: %w", err)
		}
		if n == 0 {
			return 0, nil
		}
	}

	n := int(h.Num_pkts)
	off := r.cur*r.blockSize + int(h.Offset_to_first_pkt)
	for range n {
		hdr := (*unix.Tpacket3Hdr)(unsafe.Pointer(&r.mem[off]))
		start := off + int(hdr.Mac)
		f(r.mem[start : start+int(hdr.Snaplen)])
		off += int(hdr.Next_offset)
	}

	atomic.StoreUint32(&h.Block_status, unix.TP_STATUS_KERNEL)
	r.cur = (r.cur + 1) % r.blocks
	return n, nil
}

// Drops reports how many frames arrived and how many of those the kernel had
// nowhere to put, and resets both counters.
func (r *rxRing) Drops() (packets, drops uint64, err error) {
	st, err := unix.GetsockoptTpacketStatsV3(
		r.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS,
	)
	if err != nil {
		return 0, 0, err
	}
	return uint64(st.Packets), uint64(st.Drops), nil
}

func (r *rxRing) Close() error {
	if r.mem != nil {
		_ = unix.Munmap(r.mem)
		r.mem = nil
	}
	if r.fd >= 0 {
		err := unix.Close(r.fd)
		r.fd = -1
		return err
	}
	return nil
}

// virtioNetHdr is the packed, host-endian virtio_net_hdr prepended by
// PACKET_VNET_HDR. It describes checksum and segmentation offload.
type virtioNetHdr struct {
	Flags      uint8
	GSOType    uint8
	HdrLen     uint16
	GSOSize    uint16
	CsumStart  uint16
	CsumOffset uint16
}

const virtioNetHdrLen = 10

// Fail compilation if padding moves the frame past the kernel's 10-byte header.
const _ uintptr = virtioNetHdrLen - unsafe.Sizeof(virtioNetHdr{})

// txRing is a TPACKET_V2 transmit ring with PACKET_VNET_HDR. One sendto
// submits all requested slots. PACKET_VNET_HDR must precede PACKET_TX_RING.
type txRing struct {
	fd        int
	mem       []byte
	frameSize int
	frames    int
	cur       int
	// pending is the frame bytes, virtio headers excluded, committed and not
	// yet sent: what tpacket_snd counts in its return value.
	pending int
}

// txDataOffset follows the aligned tpacket2 header.
const txDataOffset = (unix.SizeofTpacket2Hdr + unix.TPACKET_ALIGNMENT - 1) &^
	(unix.TPACKET_ALIGNMENT - 1)

func newTxRing(
	iface string, blockSize, blocks, frameSize int, qdiscBypass bool,
) (*txRing, error) {
	if blockSize%frameSize != 0 {
		return nil, fmt.Errorf("block size %d is not a multiple of frame size %d",
			blockSize, frameSize)
	}
	ifi, err := ifaceIndex(iface)
	if err != nil {
		return nil, err
	}

	// Protocol 0: this socket only sends. A send-only socket bound to ETH_P_ALL
	// would receive a copy of every frame on the interface and drop it, at full cost.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET socket: %w", err)
	}
	t := &txRing{fd: fd, frameSize: frameSize, frames: blockSize / frameSize * blocks}

	if err := unix.SetsockoptInt(
		fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V2,
	); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("PACKET_VERSION TPACKET_V2: %w", err)
	}
	// A frame laid out for the wrong header format is read as ten bytes of
	// garbage followed by a truncated packet, so this has to be right before
	// anything is written, and it can only be set while there is no ring.
	if err := unix.SetsockoptInt(
		fd, unix.SOL_PACKET, unix.PACKET_VNET_HDR, 1,
	); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("PACKET_VNET_HDR: %w", err)
	}
	// Both of these have to precede the ring: the kernel returns EBUSY for a
	// socket that already has one. PACKET_LOSS is what stops a frame the
	// kernel will not accept from costing the whole ring. Without it the slot
	// is left TP_STATUS_WRONG_FORMAT, the transmit head never passes it,
	// and the relay silently forwards nothing from then on.
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_LOSS, 1); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("PACKET_LOSS: %w", err)
	}
	req := &unix.TpacketReq{
		Block_size: uint32(blockSize),
		Block_nr:   uint32(blocks),
		Frame_size: uint32(frameSize),
		Frame_nr:   uint32(blockSize / frameSize * blocks),
	}
	if err := unix.SetsockoptTpacketReq(
		fd, unix.SOL_PACKET, unix.PACKET_TX_RING, req,
	); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("PACKET_TX_RING: %w", err)
	}
	mem, err := unix.Mmap(fd, 0, blockSize*blocks,
		unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("mmap %d bytes of ring: %w", blockSize*blocks, err)
	}
	t.mem = mem

	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: ifi}); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("bind to %s: %w", iface, err)
	}
	// PACKET_QDISC_BYPASS cannot carry merged frames when validation segments
	// SKB_GSO_DODGY in software: direct transmit cannot accept the resulting list.
	if qdiscBypass {
		if err := unix.SetsockoptInt(
			fd, unix.SOL_PACKET, unix.PACKET_QDISC_BYPASS, 1,
		); err != nil {
			_ = t.Close()
			return nil, fmt.Errorf("PACKET_QDISC_BYPASS: %w", err)
		}
	}
	return t, nil
}

// MaxFrame is the most frame bytes one slot can hold, virtio header excluded.
func (t *txRing) MaxFrame() int { return t.frameSize - txDataOffset - virtioNetHdrLen }

// Frames is how many slots the ring has.
func (t *txRing) Frames() int { return t.frames }

// Reserve returns the virtio header and the frame area of the next free slot,
// or a nil frame when the ring is full and the caller should Flush. Nothing is
// queued until Commit.
func (t *txRing) Reserve() (*virtioNetHdr, []byte) {
	base := t.cur * t.frameSize
	hdr := (*unix.Tpacket2Hdr)(unsafe.Pointer(&t.mem[base]))
	if atomic.LoadUint32(&hdr.Status) != unix.TP_STATUS_AVAILABLE {
		return nil, nil
	}
	vnet := (*virtioNetHdr)(unsafe.Pointer(&t.mem[base+txDataOffset]))
	*vnet = virtioNetHdr{}
	return vnet, t.mem[base+txDataOffset+virtioNetHdrLen : base+t.frameSize]
}

// Commit queues a frame of n bytes, the virtio header not counted: the length
// the kernel is told includes it, because it reads the header out of the same
// run of bytes.
func (t *txRing) Commit(n int) {
	base := t.cur * t.frameSize
	hdr := (*unix.Tpacket2Hdr)(unsafe.Pointer(&t.mem[base]))
	hdr.Len = uint32(virtioNetHdrLen + n)
	hdr.Snaplen = uint32(virtioNetHdrLen + n)
	atomic.StoreUint32(&hdr.Status, unix.TP_STATUS_SEND_REQUEST)
	t.cur = (t.cur + 1) % t.frames
	t.pending += n
}

// Flush submits every queued slot with one syscall. EAGAIN, and a send that
// stops part way, keep what is left pending for the next call.
func (t *txRing) Flush() error {
	if t.pending == 0 {
		return nil
	}
	for {
		// A nil buffer means "send what is in the ring".
		n, err := unix.SendmsgN(t.fd, nil, nil, nil, unix.MSG_DONTWAIT)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN {
			return nil
		}
		if err != nil {
			t.pending = 0
			return fmt.Errorf("flush tx ring: %w", err)
		}
		// tpacket_snd returns the frame bytes it sent. When it cannot
		// allocate an skb after sending some, it returns those and leaves
		// the rest TP_STATUS_SEND_REQUEST; without this they would wait
		// for the next Commit, and the last batch of a run for ever.
		if n > 0 && n < t.pending {
			t.pending -= n
			return nil
		}
		t.pending = 0
		return nil
	}
}

func (t *txRing) Close() error {
	if t.mem != nil {
		_ = unix.Munmap(t.mem)
		t.mem = nil
	}
	if t.fd >= 0 {
		err := unix.Close(t.fd)
		t.fd = -1
		return err
	}
	return nil
}
