#!/usr/bin/env bash
# Regenerate Go PGO profiles from real rig traffic.
#
# Usage: pgo.sh [relay ...]
#
# Each named cmd/<relay> runs with small and MTU-sized traffic. The script
# merges both profiles into cmd/<relay>/default.pgo. Go builds discover that
# file automatically. Regenerate profiles when the dataplane changes.
#
# Runs with and without PGO differ by less than 5% in CPU time per packet,
# because most of it is in the kernel or SHA-256 assembly. Profiles are
# committed to keep the Go build configuration consistent.
#
# The binaries are not built here. Build them first as yourself:
#
#	make && sudo ./scripts/pgo.sh
#
# so that the module and build caches stay out of root's ownership. This script
# needs root only for `ip netns exec`.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/topology.sh
need_root

# Every relay, including the baselines. A benchmark that compares
# implementations has to build them the same way: giving profile-guided
# optimisation to the fast ones only would fold a compiler flag into a number
# that is supposed to be about syscalls and copies.
RELAYS=("$@")
[[ ${#RELAYS[@]} -gt 0 ]] || RELAYS=(
	go_udp go_udp_o
	go_afpacket
	go_afxdp go_afxdp_o
)

# Both ends of the size range: at 128 bytes the per-packet path is everything,
# at the MTU the walk over the payload is, and a binary should be good at both.
PROFILES=${PROFILES:-"profiles/small.json profiles/mtu.json"}
# Enough offered load to keep the relay saturated, so the profile is of a
# dataplane doing its job rather than of one waiting for work.
RATE=${RATE:-2000}
DURATION=${DURATION:-10s}
# The go command, for merging the profiles at the end. sudo does not keep the
# invoking user's PATH, so this is looked up rather than assumed: `make pgo`
# passes the one it's using, and otherwise the usual places are tried.
GO=${GO:-}
if [[ -z $GO ]]; then
	# The last candidate is where golang.org/dl's downloader puts the
	# version go.mod names.
	want=$(sed -n 's/^go //p' go.mod)
	for candidate in "$(command -v go 2>/dev/null || true)" \
		/usr/local/go/bin/go "${HOME:-/root}/go/bin/go" \
		"$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)/sdk/go$want/bin/go"; do
		if [[ -n $candidate && -x $candidate ]]; then
			GO=$candidate
			break
		fi
	done
fi
[[ -n $GO ]] || { echo "pgo.sh: cannot find the go command; pass GO=/path/to/go" >&2; exit 1; }

export WIRE_KEY=${WIRE_KEY:-$(openssl rand -hex 32)}

# asuser runs a command as whoever invoked sudo, so that the files it writes,
# and any cache it touches, do not end up owned by root.
asuser() {
	if [[ -n ${SUDO_USER:-} ]]; then
		# HOME explicitly: without it the command runs as the user but with
		# root's home, and the go tool tries to write a module cache there.
		sudo -u "$SUDO_USER" \
			HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)" "$@"
	else
		"$@"
	fi
}

# relay_args prints the command line a relay needs to sit in the rig.
relay_args() {
	case "$1" in
	go_udp*)
		echo "-listen $(addr "$DUT_IN_IP"):$DUT_PORT -egress $(addr "$DUT_OUT_IP"):0"
		;;
	go_afpacket* | go_afxdp*)
		# -next-hop because the egress port can have more than one neighbour,
		# as it does after the acceptance suite, and a frame relay refuses to
		# guess; internal/impls passes the same.
		echo "-in $DUT_IN_IF -out $DUT_OUT_IF -next-hop $(addr "$SINK_IP")" \
			"-listen $(addr "$DUT_IN_IP"):$DUT_PORT -egress $(addr "$DUT_OUT_IP"):0"
		;;
	*)
		echo "pgo.sh: do not know how to start $1" >&2
		return 1
		;;
	esac
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# mktemp gives root a directory nobody else can look into, and the merge runs
# as the invoking user.
chmod 755 "$work"

for relay in "${RELAYS[@]}"; do
	bin="bin/$relay"
	dir="cmd/$relay"
	[[ -x $bin ]] || { echo "pgo.sh: $bin is not built; run make first" >&2; exit 1; }
	[[ -d $dir ]] || { echo "pgo.sh: $dir does not exist" >&2; exit 1; }
	mapfile -t args < <(xargs -n1 <<<"$(relay_args "$relay")")

	raw=()
	for profile in $PROFILES; do
		out="$work/$relay.$(basename "$profile" .json).pprof"
		echo "== $relay: profiling on $profile at ${RATE} Mbit/s for $DURATION"

		ip netns exec "$NS_DUT" "./$bin" "${args[@]}" -stats 0 -cpuprofile "$out" &
		relay_pid=$!
		sleep 1

		ip netns exec "$NS_GEN" ./bin/loadgen -i "$GEN_IF" -c "$profile" \
			-rate "$RATE" -duration "$DURATION" -cpus 2 >/dev/null

		# SIGINT rather than SIGKILL: the relay writes the profile out as it
		# unwinds, and a killed one leaves a file with a header and no samples.
		kill -INT "$relay_pid"
		wait "$relay_pid" || true
		[[ -s $out ]] || { echo "pgo.sh: $out is empty" >&2; exit 1; }
		chmod 644 "$out"
		raw+=("$out")
	done

	# One binary gets one profile, so the two runs are merged rather than the
	# second overwriting the first.
	echo "== $relay: merging $(printf '%s ' "${raw[@]}")into $dir/default.pgo"
	asuser "$GO" tool pprof -proto "${raw[@]}" >"$work/$relay.merged"
	asuser cp "$work/$relay.merged" "$dir/default.pgo"
done

echo
echo "Wrote:"
for relay in "${RELAYS[@]}"; do
	printf '  %-28s %s bytes\n' "cmd/$relay/default.pgo" "$(stat -c%s "cmd/$relay/default.pgo")"
done
echo "Rebuild with \`make\`; \`go version -m bin/<relay>\` will show the -pgo build setting."
