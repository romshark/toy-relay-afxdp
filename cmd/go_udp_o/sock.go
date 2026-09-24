package main

import (
	"fmt"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sock owns a UDP descriptor used directly by recvmmsg and sendmmsg. This
// avoids net.UDPConn per-packet locking, deadline checks, netpoller use, and
// address conversion. relay.receive manages blocking.
type sock struct {
	fd    int
	local *net.UDPAddr
}

// openSock parses addr like net.ListenUDP and binds a blocking IPv4 socket.
func openSock(addr string) (*sock, error) {
	a, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return nil, fmt.Errorf("socket: %w", err)
	}
	sa := &unix.SockaddrInet4{Port: a.Port}
	if ip4 := a.IP.To4(); ip4 != nil {
		copy(sa.Addr[:], ip4)
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind %s: %w", addr, err)
	}
	// Report the assigned port when addr uses :0.
	s := &sock{fd: fd}
	if bound, err := unix.Getsockname(fd); err == nil {
		if in4, ok := bound.(*unix.SockaddrInet4); ok {
			s.local = &net.UDPAddr{IP: net.IP(in4.Addr[:]), Port: in4.Port}
		}
	}
	return s, nil
}

func (s *sock) Close() error { return unix.Close(s.fd) }

func (s *sock) String() string {
	if s.local == nil {
		return "?"
	}
	return s.local.String()
}

// setBuf returns what the kernel granted, which is twice the request clamped
// to net.core.rmem_max or wmem_max: sock_setsockopt in net/core/sock.c clamps
// first and doubles after.
func (s *sock) setBuf(opt, want int) (int, error) {
	if err := unix.SetsockoptInt(s.fd, unix.SOL_SOCKET, opt, want); err != nil {
		return 0, err
	}
	return unix.GetsockoptInt(s.fd, unix.SOL_SOCKET, opt)
}

// setRecvTimeout lets receive poll the stop flag without closing the socket.
func (s *sock) setRecvTimeout(d time.Duration) error {
	tv := unix.NsecToTimeval(int64(d))
	return unix.SetsockoptTimeval(s.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
}

func (s *sock) enableGRO() error {
	return unix.SetsockoptInt(s.fd, unix.SOL_UDP, unix.UDP_GRO, 1)
}

// Setting UDP_SEGMENT to its default value of zero probes kernel support.
func (s *sock) hasGSO() bool {
	return unix.SetsockoptInt(s.fd, unix.SOL_UDP, unix.UDP_SEGMENT, 0) == nil
}

// SO_NO_CHECK permits a zero IPv4 UDP checksum. GSO sends ignore it and are
// always checksummed.
func (s *sock) disableTxChecksum() error {
	return unix.SetsockoptInt(s.fd, unix.SOL_SOCKET, unix.SO_NO_CHECK, 1)
}

// setBusyPoll spins on the device queue before sleeping.
func (s *sock) setBusyPoll(usec int) error {
	return unix.SetsockoptInt(s.fd, unix.SOL_SOCKET, unix.SO_BUSY_POLL, usec)
}

// mmsghdr mirrors Linux struct mmsghdr, which x/sys/unix omits.
type mmsghdr struct {
	hdr unix.Msghdr
	n   uint32
	_   [4]byte
}

// Kernel layout: Msghdr followed by uint32 and padding.
const _ uintptr = unsafe.Sizeof(mmsghdr{}) - unsafe.Sizeof(unix.Msghdr{}) - 8

// recvmmsg receives up to len(msgs) datagrams. With MSG_WAITFORONE it blocks
// for the first and then takes only what is queued; with MSG_DONTWAIT it
// does not block; with neither it blocks for each of them.
func recvmmsg(fd int, msgs []mmsghdr, flags int) (int, unix.Errno) {
	n, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, uintptr(fd),
		uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)),
		uintptr(flags), 0, 0)
	return int(n), errno
}

// A short sendmmsg return leaves msgs[n:] unsent.
func sendmmsg(fd int, msgs []mmsghdr, flags int) (int, unix.Errno) {
	n, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(fd),
		uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)),
		uintptr(flags), 0, 0)
	return int(n), errno
}

const cmsgAlign = int(unsafe.Sizeof(uintptr(0)))

var cmsgData = (int(unsafe.Sizeof(unix.Cmsghdr{})) + cmsgAlign - 1) &^ (cmsgAlign - 1)

var segmentCmsgLen = cmsgData + ((2 + cmsgAlign - 1) &^ (cmsgAlign - 1))

// putSegmentCmsg encodes UDP_SEGMENT; the last segment may be short.
func putSegmentCmsg(ctl []byte, size uint16) int {
	h := (*unix.Cmsghdr)(unsafe.Pointer(&ctl[0]))
	h.Level = unix.SOL_UDP
	h.Type = unix.UDP_SEGMENT
	h.SetLen(cmsgData + 2)
	*(*uint16)(unsafe.Pointer(&ctl[cmsgData])) = size
	return segmentCmsgLen
}

// groSegmentSize returns the UDP_GRO segment size, or zero if absent or invalid.
func groSegmentSize(ctl []byte) int {
	for len(ctl) >= cmsgData {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&ctl[0]))
		l := int(h.Len)
		if l < cmsgData || l > len(ctl) {
			return 0
		}
		if h.Level == unix.SOL_UDP && h.Type == unix.UDP_GRO && l >= cmsgData+4 {
			return int(*(*int32)(unsafe.Pointer(&ctl[cmsgData])))
		}
		step := (l + cmsgAlign - 1) &^ (cmsgAlign - 1)
		if step >= len(ctl) {
			return 0
		}
		ctl = ctl[step:]
	}
	return 0
}

// RawSockaddrInet4 stores ports in network byte order.
func putPort(sa *unix.RawSockaddrInet4, port uint16) {
	p := (*[2]byte)(unsafe.Pointer(&sa.Port))
	p[0], p[1] = byte(port>>8), byte(port)
}
