// Package loadgen generates AF_XDP traffic for relay benchmarks.
//
// It sends pre-built UMEM frames through a NIC queue.
// Per packet, userspace pops a free frame and writes a descriptor.
// The AF_XDP layer is vendored in underlay/.
//
//	# Send 128-byte frames from top_1 at 10 Gbit/s for 30 seconds.
//	sudo ip netns exec gen ./bin/loadgen -i top_1 -rate 10000 -duration 30s
//
//	# Send unlimited mixed-size traffic from two queues.
//	sudo ip netns exec gen ./bin/loadgen -i top_1 -c profiles/mix.json \
//	    -queues 2 -cpus 2,4
package loadgen
