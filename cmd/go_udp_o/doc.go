// Package main implements a batched UDP socket relay.
//
// The relay owns its descriptors so it can use recvmmsg and sendmmsg. Each
// syscall handles a batch instead of one packet. Consecutive datagrams with
// the same destination and length may share a UDP_SEGMENT send.
//
// Transmit iovecs refer to the receive slab after the checked-datagram header,
// which avoids a userspace payload copy. A locked goroutine performs blocking
// I/O without the Go netpoller.
//
// UDP_GRO is optional and disabled by default. It increases every receive slot
// to 64 KiB and only coalesces consecutive packets from the same flow.
//
//	sudo ip netns exec dut ./go_udp_o -listen 10.0.1.2:40000 -egress 10.0.2.1:0
//
// Use -gso=false for syscall batching without segmentation, -gro for receive
// coalescing, and -cpu N to pin the forwarding goroutine.
package main
