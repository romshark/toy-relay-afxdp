#!/usr/bin/env bash
# Build the three-namespace test rig described in topology.sh.
#
# Idempotent: run it again after a reboot, or after teardown-net.sh.
set -euo pipefail
cd "$(dirname "$0")"
source ./topology.sh
need_root

echo "== namespaces"
for ns in "$NS_GEN" "$NS_DUT" "$NS_SINK"; do
	ip netns add "$ns" 2>/dev/null || true
	# The generator and the relay both spin on a core; loopback is only here
	# so that tooling inside the namespace does not trip over its absence.
	ip -n "$ns" link set lo up
	echo "   $ns"
done

move() { # interface namespace address
	local ifc=$1 ns=$2 ip4=$3
	local cur
	# Find where the interface currently is. Search every namespace on the box,
	# not just the three this script makes: renaming a namespace orphans the old
	# one, and an interface stranded there is otherwise reported as missing.
	if ip link show "$ifc" &>/dev/null; then
		cur=""
	else
		cur=$(for n in $(ip netns list | awk '{print $1}'); do
			ip -n "$n" link show "$ifc" &>/dev/null && echo "$n" && break
		done)
		if [[ -z $cur ]]; then
			echo "   $ifc: not found in the root namespace or in any of $(ip netns list | awk '{print $1}' | paste -sd/ -)" >&2
			exit 1
		fi
	fi
	if [[ $cur != "$ns" ]]; then
		if [[ -z $cur ]]; then
			ip link set "$ifc" netns "$ns"
		else
			ip -n "$cur" link set "$ifc" netns "$ns"
		fi
	fi
	ip -n "$ns" addr flush dev "$ifc"
	ip -n "$ns" addr add "$ip4" dev "$ifc"
	ip -n "$ns" link set "$ifc" up
	# Router advertisements and duplicate address detection would put
	# multicast on the wire during a measurement. Nothing here speaks IPv6.
	ip netns exec "$ns" sysctl -qw "net.ipv6.conf.$ifc.disable_ipv6=1"
	echo "   $ifc -> $ns  $ip4"
}

echo "== interfaces"
move "$GEN_IF" "$NS_GEN" "$GEN_IP"
move "$DUT_IN_IF" "$NS_DUT" "$DUT_IN_IP"
move "$DUT_OUT_IF" "$NS_DUT" "$DUT_OUT_IP"
move "$SINK_IF" "$NS_SINK" "$SINK_IP"
ip -n "$NS_SINK" addr add "$SINK_IP2" dev "$SINK_IF"
echo "   $SINK_IF -> $NS_SINK  $SINK_IP2"

# Static neighbours in both directions. ARP is not the thing under test, and
# leaving it live means the first packets of every run are queued or dropped
# while the relay resolves the next hop, which is the effect the SCION relay's
# MAC cache exists to avoid and noise in go_udp's numbers.
echo "== static neighbours"
neigh() { ip -n "$1" neigh replace "$(addr "$2")" lladdr "$3" dev "$4" nud permanent; }
neigh "$NS_GEN" "$DUT_IN_IP" "$DUT_IN_MAC" "$GEN_IF"
neigh "$NS_DUT" "$GEN_IP" "$GEN_MAC" "$DUT_IN_IF"
neigh "$NS_DUT" "$SINK_IP" "$SINK_MAC" "$DUT_OUT_IF"
neigh "$NS_SINK" "$DUT_OUT_IP" "$DUT_OUT_MAC" "$SINK_IF"
echo "   done"

# The sink counts packets with the NIC's own hardware counters, so it does not
# need to receive them in software. Dropping them in the raw table keeps the
# kernel from answering every single one with an ICMP port-unreachable, which
# would otherwise put a reverse flood on the wire and dominate the sink's CPU.
# ICMP and the other ports stay open so ping still proves the path.
# The table is deleted and rebuilt rather than added to. nft -f adds a rule to
# a chain that already has one, so without this a second run of the script
# leaves two identical drop rules and splits the counter between them.
echo "== sink drop rule (udp/$SINK_PORT)"
ip netns exec "$NS_SINK" nft -f - <<-EOF
	table ip sink {}
	delete table ip sink
	table ip sink {
		chain prerouting {
			type filter hook prerouting priority raw; policy accept;
			udp dport $SINK_PORT counter drop
		}
	}
EOF
echo "   done"

echo
echo "== verify"
fail=0
if ip netns exec "$NS_GEN" ping -c1 -W1 -q "$(addr "$DUT_IN_IP")" >/dev/null 2>&1; then
	echo "   gen -> relay  ($GEN_IF -> $DUT_IN_IF)   ok"
else
	echo "   gen -> relay  ($GEN_IF -> $DUT_IN_IF)   FAILED: check the cable"
	fail=1
fi
if ip netns exec "$NS_DUT" ping -c1 -W1 -q "$(addr "$SINK_IP")" >/dev/null 2>&1; then
	echo "   relay -> sink ($DUT_OUT_IF -> $SINK_IF)  ok"
else
	echo "   relay -> sink ($DUT_OUT_IF -> $SINK_IF)  FAILED: check the cable"
	fail=1
fi
echo
if [[ $fail -ne 0 ]]; then
	echo "the rig is not wired as topology.sh expects; fix that before measuring" >&2
	exit 1
fi
cat <<EOF
rig is up. Next:

  make bench IMPL=go_udp

or by hand, with a key both sides share:

  export WIRE_KEY=\$(openssl rand -hex 32)
  sudo -E ip netns exec $NS_DUT ./bin/go_udp -listen $(addr "$DUT_IN_IP"):$DUT_PORT
  sudo -E ip netns exec $NS_GEN ./bin/loadgen -i $GEN_IF -rate 1000 -duration 10s
  sudo ./scripts/measure.sh 10
EOF
