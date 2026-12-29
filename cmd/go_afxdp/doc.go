// Package main provides the AF_XDP UDP relay.
//
// An XDP program filters packets by destination address and port,
// rejects IPv4 fragments, and redirects matches to an AF_XDP socket.
// Other traffic continues through the kernel stack.
//
// In zero-copy mode, the NIC transfers frames directly to and from UMEM.
// The relay parses and builds Ethernet, IPv4, and UDP headers in userspace.
//
// # Deployments
//
// One binary provides two measured rows:
//
//	go_afxdp_cp     -xdp-mode copy
//	go_afxdp_zc     -xdp-mode zerocopy
//
// Measured zero-copy rows fail when the driver declines zero-copy.
// The auto mode is intended for interactive use and may fall back to copy mode.
//
// # Payload passes
//
// Both sockets use the receive socket's UMEM. The relay rewrites headers in
// front of the payload and transmits the received frame without copying it.
// Completed transmit frames return to the receive fill ring.
//
// The MAC check reads the payload once. When the device supports AF_XDP TX metadata,
// the NIC computes the UDP checksum.
// Otherwise [github.com/romshark/toy-relay-afxdp/internal/ether.Sum]
// reads the payload a second time.
//
// The transmit socket inherits its mode from the UMEM, which means that startup fails
// when the ingress device takes zero-copy and the egress device does not.
// Pass -xdp-mode copy for such a pair.
//
// # Queues and rings
//
// An AF_XDP socket binds to one NIC queue.
// The relay directs RSS to that queue for the run and restores the table on exit.
// Use -rss=false to retain the existing RSS table.
//
// Socket statistics report full and empty ring drops. The summary prints these
// counters separately from packets rejected by the relay.
//
//	sudo ip netns exec dut ./go_afxdp -in bottom_1 -out bottom_2 \
//	    -listen 10.0.1.2:40000 -egress 10.0.2.1:0
package main
