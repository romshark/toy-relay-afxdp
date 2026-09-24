#!/usr/bin/env bash
# Undo setup-net.sh. Deleting a namespace returns its physical interfaces to
# the root namespace. The interface names in topology.sh are this rig's, given
# by a local udev rule keyed on each port's MAC address; on another machine,
# set them there to that machine's names.
set -euo pipefail
cd "$(dirname "$0")"
source ./topology.sh
need_root

for ns in "$NS_GEN" "$NS_DUT" "$NS_SINK"; do
	if ip netns list | grep -qw "$ns"; then
		ip netns del "$ns"
		echo "deleted netns $ns"
	fi
done

# Returning to the root namespace leaves the links down and unaddressed.
for ifc in "$GEN_IF" "$DUT_IN_IF" "$DUT_OUT_IF" "$SINK_IF"; do
	for _ in $(seq 20); do
		ip link show "$ifc" &>/dev/null && break
		sleep 0.1
	done
	if ip link show "$ifc" &>/dev/null; then
		ip link set "$ifc" up
		echo "$ifc back in the root namespace"
	else
		echo "$ifc did not come back: check 'ip link'" >&2
	fi
done
