#!/usr/bin/env bash
# Sample the NICs' own hardware counters over a window and report what each
# link actually carried.
#
# For benchmarks use cmd/run instead: it reads the same counters and also
# starts the relay, sweeps offered rates and measures the relay's CPU. This is
# the tool for traffic you are driving by hand.
#
# Usage: measure.sh [seconds]
#
# These are the _phy counters: what the port put on or took off the medium,
# counted by the MAC before any driver, stack, XDP program or firewall rule
# gets a say. They are the ground truth a userspace counter has to be checked
# against: if the generator says it sent 20 Mpps and tx_packets_phy says 14,
# believe the NIC.
set -euo pipefail
cd "$(dirname "$0")"
source ./topology.sh
need_root

secs=${1:-5}

# ctr <ns> <iface> <counter> prints one of the NIC's ethtool -S counters.
ctr() { ip netns exec "$1" ethtool -S "$2" 2>/dev/null | awk -v k="$3:" '$1==k {print $2}'; }

declare -A links=(
	[gen.tx]="$NS_GEN $GEN_IF tx"
	[dut.rx]="$NS_DUT $DUT_IN_IF rx"
	[dut.tx]="$NS_DUT $DUT_OUT_IF tx"
	[sink.rx]="$NS_SINK $SINK_IF rx"
)
order=(gen.tx dut.rx dut.tx sink.rx)

# udpsnap <assoc-array-name> snapshots the relay namespace's UDP MIB.
udpsnap() {
	local -n dest=$1
	local names values i
	names=$(ip netns exec "$NS_DUT" sh -c "grep -m1 '^Udp:' /proc/net/snmp")
	values=$(ip netns exec "$NS_DUT" sh -c "grep -A1 '^Udp:' /proc/net/snmp | sed -n 2p")
	read -ra names <<<"$names"
	read -ra values <<<"$values"
	for ((i = 1; i < ${#names[@]}; i++)); do
		dest[${names[i]}]=${values[i]}
	done
}

declare -A p0 b0 p1 b1 u0 u1
udpsnap u0
for k in "${order[@]}"; do
	read -r ns ifc dir <<<"${links[$k]}"
	p0[$k]=$(ctr "$ns" "$ifc" "${dir}_packets_phy")
	b0[$k]=$(ctr "$ns" "$ifc" "${dir}_bytes_phy")
done

t0=$(date +%s.%N)
sleep "$secs"
t1=$(date +%s.%N)

udpsnap u1
for k in "${order[@]}"; do
	read -r ns ifc dir <<<"${links[$k]}"
	p1[$k]=$(ctr "$ns" "$ifc" "${dir}_packets_phy")
	b1[$k]=$(ctr "$ns" "$ifc" "${dir}_bytes_phy")
done

dt=$(echo "$t1 - $t0" | bc -l)
printf '\nover %.2fs\n\n' "$dt"
printf '%-11s %-9s %-4s %14s %12s %12s\n' where iface dir packets Mpps Gbit/s
printf '%-11s %-9s %-4s %14s %12s %12s\n' ----- ----- --- ------- ---- ------
for k in "${order[@]}"; do
	read -r ns ifc dir <<<"${links[$k]}"
	dp=$(( ${p1[$k]:-0} - ${p0[$k]:-0} ))
	db=$(( ${b1[$k]:-0} - ${b0[$k]:-0} ))
	# The _phy byte counters include the 4-byte FCS but not the 8-byte
	# preamble or the 12-byte interpacket gap (a 128-byte frame adds 132 on
	# this rig), so add the 20 bytes per packet the medium spends besides to
	# get the figure that has to fit inside 25 Gbit/s.
	printf '%-11s %-9s %-4s %14d %12.3f %12.3f\n' "${k%%.*}" "$ifc" "$dir" "$dp" \
		"$(echo "$dp / $dt / 1000000" | bc -l)" \
		"$(echo "($db + $dp * 20) * 8 / $dt / 1000000000" | bc -l)"
done

# Loss is the only number anyone actually wants, so compute it rather than
# leaving it as an exercise.
gen=$(( ${p1[gen.tx]:-0} - ${p0[gen.tx]:-0} ))
rrx=$(( ${p1[dut.rx]:-0} - ${p0[dut.rx]:-0} ))
rtx=$(( ${p1[dut.tx]:-0} - ${p0[dut.tx]:-0} ))
snk=$(( ${p1[sink.rx]:-0} - ${p0[sink.rx]:-0} ))
echo
if (( gen > 0 )); then
	printf 'offered %d, reached the relay %d, forwarded %d, reached the sink %d\n' "$gen" "$rrx" "$rtx" "$snk"
	printf 'dropped on the ingress wire %.3f%%, dropped by the relay %.3f%%, end to end %.3f%%\n' \
		"$(echo "($gen - $rrx) * 100 / $gen" | bc -l)" \
		"$(echo "($rrx - $rtx) * 100 / ($rrx + 0.0001)" | bc -l)" \
		"$(echo "($gen - $snk) * 100 / $gen" | bc -l)"
else
	echo 'the generator sent nothing in this window'
fi

# Where a kernel-stack relay loses packets, and why its own counters do not
# show it. A socket that cannot keep up has its backlog dropped in
# udp_queue_rcv_skb, which increments RcvbufErrors and returns success to the
# sender. The application is never told and reports a clean 100% forwarding
# rate on a fraction of the offered load, so the counters are printed every
# time.
echo
printf 'relay socket, same window (from /proc/net/snmp in netns %s):\n' "$NS_DUT"
printf '  %-14s %s\n' InDatagrams "$(( ${u1[InDatagrams]:-0} - ${u0[InDatagrams]:-0} ))  packets the application actually read"
printf '  %-14s %s\n' RcvbufErrors "$(( ${u1[RcvbufErrors]:-0} - ${u0[RcvbufErrors]:-0} ))  dropped at the socket buffer, invisible to the application"
printf '  %-14s %s\n' OutDatagrams "$(( ${u1[OutDatagrams]:-0} - ${u0[OutDatagrams]:-0} ))  packets it sent"
printf '  %-14s %s\n' SndbufErrors "$(( ${u1[SndbufErrors]:-0} - ${u0[SndbufErrors]:-0} ))  sends that failed"

# Anything here means the numbers above are not what you think they are.
echo
for k in "${order[@]}"; do
	read -r ns ifc dir <<<"${links[$k]}"
	for c in rx_discards_phy rx_crc_errors_phy tx_errors_phy; do
		v=$(ctr "$ns" "$ifc" "$c")
		[[ -n ${v:-} && ${v:-0} -gt 0 ]] && printf 'note: %s %s %s = %s (cumulative)\n' "${k%%.*}" "$ifc" "$c" "$v"
	done
done
exit 0
