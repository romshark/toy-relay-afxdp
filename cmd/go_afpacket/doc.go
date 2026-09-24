// Package main implements UDP forwarding with AF_PACKET.
//
// TPACKET_V3 supplies mmap receive blocks. TPACKET_V2 queues transmit frames
// and flushes each batch with one syscall. The relay parses and builds
// Ethernet, IPv4, and UDP headers and resolves one next-hop MAC at startup.
//
// PACKET_VNET_HDR places a virtio header before each outgoing frame.
// VIRTIO_NET_HDR_F_NEEDS_CSUM requests checksum offload.
// VIRTIO_NET_HDR_GSO_UDP_L4 represents a run of equal-size datagrams in one
// ring slot. Use -csum-offload=false or -gso=false to disable either feature.
//
// Merged sends cannot use PACKET_QDISC_BYPASS. Devices without tx-gso-robust
// segment SKB_GSO_DODGY frames in software, and __dev_direct_xmit rejects the
// resulting list. The relay limits merged frames to 64 datagrams for kernels
// that enforce the older ceiling.
//
// AF_PACKET also delivers each frame to the kernel network stack. The relay
// installs a raw-table drop rule by default to suppress ICMP port-unreachable
// replies. Use -kernel-drop=false to omit the rule.
//
//	sudo ip netns exec dut ./go_afpacket -in bottom_1 -out bottom_2 \
//	    -listen 10.0.1.2:40000 -egress 10.0.2.1:0
package main
