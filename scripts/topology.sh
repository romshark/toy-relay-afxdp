#!/usr/bin/env bash
# Shared description of the test rig. Sourced by the other scripts.
#
# The machine has three dual-port BlueField-2 NICs cross-wired to each other,
# so a packet leaving one port physically travels over a 25G cable and arrives
# at another port of the same machine. The wiring is what the MAC addresses
# below record; it's the one fact here that cannot be read off the running system:
#
#     top_1  <-> bottom_1
#     top_2  <-> center_1      (spare: a second link, for a later implementation)
#     center_2 <-> bottom_2
#
# Everything therefore lives on one box, which means the kernel would route
# the traffic through the loopback path and never put it on a wire.
# Network namespaces are what stop it: each role gets its own netns, so the
# only route from one to the next is the cable.
#
#     netns gen                netns dut                 netns sink
#     +-----------+            +--------------------+       +------------+
#     |    top_1  |===25G====>| bottom_1  bottom_2 |==25G=>|  center_2  |
#     | 10.0.1.1  |            | 10.0.1.2  10.0.2.1 |       |  10.0.2.2  |
#     |           |            |                    |       |  10.0.2.3  |
#     +-----------+            +--------------------+       +------------+
#       loadgen                  relay under test            packet sink
#
# The generator uses AF_XDP and writes its own Ethernet headers, so it does not
# strictly need an address, but with one ping can prove the wiring before a
# throughput number is trusted.

set -euo pipefail

NS_GEN=gen
NS_DUT=dut
NS_SINK=sink

# Each role's interface, its address with prefix length, and its MAC.
GEN_IF=top_1
GEN_IP=10.0.1.1/24
GEN_MAC=58:a2:e1:04:a9:da

DUT_IN_IF=bottom_1
DUT_IN_IP=10.0.1.2/24
DUT_IN_MAC=58:a2:e1:04:a9:ba

DUT_OUT_IF=bottom_2
DUT_OUT_IP=10.0.2.1/24
DUT_OUT_MAC=58:a2:e1:04:a9:bb

SINK_IF=center_2
SINK_IP=10.0.2.2/24
SINK_MAC=58:a2:e1:04:a9:9b

# A second address on the same port. The acceptance suite puts a sink on it to
# tell a relay that reads the destination address out of each packet from one
# that sends everything to a single configured address; nothing else uses it,
# and no measurement sends to it. It's not given a neighbour entry in the dut
# namespace: the frames still go to SINK_MAC, which is the only MAC on the far
# end of the cable.
SINK_IP2=10.0.2.3/24

# UDP ports: the relay listens on DUT_PORT, and forwards to SINK_PORT.
DUT_PORT=40000
SINK_PORT=40001

addr() { echo "${1%%/*}"; }

need_root() {
	if [[ $EUID -ne 0 ]]; then
		echo "$(basename "$0"): needs root (AF_XDP, netns and NIC config)" >&2
		exit 1
	fi
}
