// Package main provides the AF_XDP relay with direct SHA-256 compression.
//
// It matches cmd/go_afxdp,
// but [github.com/romshark/toy-relay-afxdp/wire/fastsigner.Signer] replaces
// [github.com/romshark/toy-relay-afxdp/wire.Signer]. The replacement stores
// keyed SHA-256 states and calls the compression routine directly.
// Package fastsigner documents its limits and tests it against crypto/hmac.
//
// A separate command keeps signer dispatch out of the forwarding loop.
//
//	sudo ip netns exec dut ./go_afxdp_o -in bottom_1 -out bottom_2 \
//	    -listen 10.0.1.2:40000 -egress 10.0.2.1:0
package main
