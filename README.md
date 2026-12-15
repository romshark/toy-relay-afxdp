# AF_XDP in Go

Material for a Zurich Gophers talk comparing Go UDP, AF_PACKET, and AF_XDP.

## Use case

TL;DR:

- Stateless UDP/IPv4 forwarding
- One HMAC-SHA256 verification per valid packet (128-bit tag)
- Single-threaded data plane
- Unfragmented datagrams only (1472-byte maximum)

This use case is artificial and only aims to somewhat mimic the work being done to speed up the [SCION open source border router](https://github.com/scionproto/scion/tree/master/router) with an AF_XDP underlay.

A checked datagram is a UDP packet that contains an authenticator and a forwarding destination. The relay verifies the MAC, reads the destination, and forwards the payload. It keeps no routing or per-flow state.

The format and validation rules are in [wire](wire/). Its 24-byte header makes the smallest Ethernet frame 66 bytes. Packets are limited to one unfragmented IPv4 datagram, up to 1472 bytes, so all relay implementations accept the same input.

This models the parts of SCION relevant to the dataplane demo: authenticated per-packet forwarding over UDP/IP. Paths, addressing, certificates, and the control plane are out of scope.

The benchmarks focus on single-flow performance. RSS can spread different flows across queues and threads, but one flow is normally kept on one queue to preserve packet order.

## Repository

| Path | Purpose |
| --- | --- |
| [wire/](wire/) | Packet format and MAC |
| [underlay/](underlay/) | Vendored SCION AF_XDP code |
| [loadgen/](loadgen/) | AF_XDP load generator |
| [cmd/loadgen/](cmd/loadgen/) | The generator binary over `loadgen/` |
| [cmd/go_udp/](cmd/go_udp/) | Allocation-free `net.UDPConn` baseline |
| [cmd/go_udp_o/](cmd/go_udp_o/) | The same sockets, batched with `recvmmsg`/`sendmmsg` and `UDP_SEGMENT` |
| [cmd/go_afpacket/](cmd/go_afpacket/) | AF_PACKET relay using mmap rings, checksum and segmentation on the NIC |
| [cmd/go_afxdp/](cmd/go_afxdp/) | AF_XDP relay: the payload walked once, or with `-shared-umem` not copied at all |
| [cmd/go_afxdp_o/](cmd/go_afxdp_o/) | The same relay with the HMAC unwrapped: Go's SHA-256 assembly driven directly, no `crypto/hmac` |
| [relay-c/](relay-c/) | The same AF_XDP relay in C, for what the language costs; `-shared-umem` is its copy-free row |
| [relay-rs/](relay-rs/) | The same AF_XDP relay in Rust, `unsafe` confined to the rings; `-shared-umem` likewise |
| [relay-zig/](relay-zig/) | The same AF_XDP relay in Zig, the standard library and libbpf; `-shared-umem` likewise |
| [cmd/run/](cmd/run/) | Benchmark driver |
| [cmd/perfstat/](cmd/perfstat/) | Hardware counters, topdown and symbol profiles per forwarded packet, as a Markdown report |
| [acceptance/](acceptance/) | Shared conformance tests |
| [internal/](internal/) | Shared packet, statistics, registry, deployment, and CPU-pinning code |
| [profiles/](profiles/) | Traffic profiles |
| [scripts/](scripts/) | Test-network setup and measurement scripts |

The Go module is `github.com/romshark/toy-relay-afxdp`. `make` writes binaries to `bin/`.

The repository uses the MIT License except for `underlay/`, which retains its
Apache-2.0 license and copyright notices. See [underlay/README.md](underlay/README.md).

## Test rig

The rig uses three dual-port BlueField-2 NICs and two 25 GbE links. Network namespaces prevent the kernel from sending traffic through loopback.

```
netns gen            netns dut                     netns sink
+-----------+        +--------------------+        +------------+
|    top_1  |==25G=> | bottom_1  bottom_2 |==25G=> |  center_2  |
| 10.0.1.1  |        | 10.0.1.2  10.0.2.1 |        |  10.0.2.2  |
|           |        |                    |        |  10.0.2.3  |
+-----------+        +--------------------+        +------------+
loadgen              relay under test              packet sink
```

`center_2` carries a second address, `10.0.2.3`. No measurement sends to it: it exists so the acceptance suite can tell a relay that reads the destination address out of each packet from one that sends everything to a single configured address. The addresses are in [scripts/topology.sh](scripts/topology.sh) and mirrored in [internal/rig/](internal/rig/), which `internal/rig/topology_test.go` checks.

[scripts/topology.sh](scripts/topology.sh) contains the full wiring and network configuration.

```sh
sudo ./scripts/setup-net.sh
sudo ./scripts/teardown-net.sh
```

The C, Rust and Zig relays use the same XDP object, wire format, ring geometry,
flags, and tuned deployment as the Go AF_XDP relay. Their READMEs document
language-specific dependencies and constraints. The shared acceptance suite
checks all implementations at the sink.

## Go runtime settings

Every tuned Go deployment sets `GOGC=400 GOMEMLIMIT=512MiB`. The dataplane
allocates nothing, and `GODEBUG=gctrace=1` reports no collection during a
relay run. `GOGC=off`, `GOMAXPROCS=1`, and `GODEBUG=asyncpreemptoff=1` each changed CPU
time per packet at 66-byte frames by less than 4%. `taskset` confines the
process to one CPU, from which the runtime derives `GOMAXPROCS=1`.

## Deployments

A deployment combines a binary, flags, and optional machine tuning.
[internal/impls/](internal/impls/) defines every row used by the benchmark and
acceptance commands. AF_XDP rows use separate cores for the relay, ingress
interrupts, and egress interrupts. The relay banner prints the active tuning.

The following 66-byte measurements used a quiet rig and 4.73 Mpps of offered
traffic. They are one earlier run of `go_afxdp_zc` under each placement, not
the dated run in [Results](#results): compare the rows with each other only.

| deployment | loss | CPU per packet |
| --- | --- | --- |
| stock: relay where the scheduler puts it, interrupts as found | 8.2% | 239 ns |
| relay pinned, interrupts as found | 7.1% | 234 ns |
| relay pinned, both NICs' interrupts on one other core | 6.7% | 233 ns |
| relay pinned, each NIC's interrupts on its own core | **0.09%** | **215 ns** |
| relay pinned, interrupts on the relay's core | 49% | 342 ns |
| relay pinned, interrupts on the relay's hyperthread | 12% | 247 ns |

Pinning alone changed CPU cost from 239 ns to 234 ns per packet. Separate
interrupt cores reduced it to 215 ns and loss to 0.09%. Placing interrupts on
the relay core raised CPU cost to 342 ns and loss to 49%. Governor, ring-depth,
and larger-batch changes remained within noise or reduced performance.

### A quiet rig

The default NIC configuration places channel-0 interrupts on CPU 0. Under
load, DUT receive polling can delay generator transmit completions on that
CPU. Unlimited offered load measured 4.5 Mpps with DUT interrupts on CPU 0
and 15 Mpps with those interrupts elsewhere.

`cmd/run` assigns generator and sink interrupts to CPUs 1 and 3. Relays and
DUT interrupts use the remaining CPUs. This gives every row the same traffic
source conditions. `-quiet-rig=false` retains the shared-machine placement.

`unlimited` rows compare deployments only when their offered column matches, which on a quiet rig it does. On a shared rig a tuned deployment frees the generator, whose interrupts leave CPU 0, and is offered three times what the stock row was, while forwarding slightly fewer packets. The tuned deployment's advantage is a lossless relay at loads the stock one drops 8% of, not a faster relay at a load that drowns either. `cmd/run -v` prints each relay's own counters after its row, and they showed every loss here to be `rx ring full` and none a send error.

## Counting what the core does

`cmd/perfstat` runs the same tuned deployment and traffic for each relay. It
reads hardware counters in windows of at most eight events, grouped so that
perf multiplexes none of them (the run fails if a counter was not enabled for
its whole window), and divides them by egress NIC packets from the same
window. The topdown levels are perf's metric groups, which do multiplex; the
report states by how much. The Markdown report contains counters per packet,
topdown metrics, `perf record` symbols, and Go `pprof` output. It requires
root, `perf`, and the rig namespaces.

```sh
make
sudo ./bin/perfstat > perfstat.md
sudo ./bin/perfstat -profile profiles/min.json -rates 3400,0 go_afxdp_zc go_afxdp_ozc rs_afxdp_zc
```

With no names it measures every deployment the registry pins to a CPU, which is what counting per CPU needs; the raw `perf` output is kept in a directory the report names. A full set of windows is about a minute per relay per rate.

## Profile-guided optimization

Every relay carries a `default.pgo` in its own directory, so `go build` compiles it around the paths a real run says are hot. Regenerate them on the rig with `make pgo`, which runs each dataplane under load at both ends of the packet size range, merges the two profiles, and rebuilds. `go version -m bin/<relay>` shows the `-pgo` setting the binary was built with.

Runs with and without PGO differed by less than 5% in CPU time per packet. Most CPU time is in the kernel or SHA-256 assembly. Every Go
relay uses its profile to keep build configuration consistent across rows. The
C relay uses clang where available with `-O2 -march=native`.

## Deployment requirements

Five AF_XDP relays produce fourteen deployment rows. `_cp` selects copy mode,
`_zc` selects zero-copy, and `_su` selects zero-copy with one UMEM shared by
both sockets. `go_afxdp_o` uses `_ozc` and `_osu` for its two rows.

Every measured row passes `-xdp-mode` explicitly. Zero-copy rows fail when the
driver declines zero-copy, which prevents copy-mode results from appearing
under a zero-copy name. The binaries retain `auto` as their interactive
default.

Runtime requirements only, one row per deployment. The capabilities column is what the process needs, rather than "root": `make bench` runs everything under `sudo` because `ip netns exec` needs it anyway, but these are the privileges the relay itself uses, and a row with none really does run unprivileged. `CAP_` prefixes are left off. Every kernel version below is the release the feature the row cannot do without first appeared in, checked against the kernel tree rather than recalled.

| deployment | capabilities | OS | driver | hardware | also needs |
| --- | --- | --- | --- | --- | --- |
| `go_udp` | none | any Unix | any | none; loopback will do | - |
| `go_udp_o` | none | Linux 3.0+ | any | none; loopback will do | - |
| `go_afpacket` | `NET_RAW`, `NET_ADMIN` | Linux 3.2+ | any | any NIC | `nft` |
| `go_afxdp_cp` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.4+ | XDP | one NIC queue | `ethtool` |
| `go_afxdp_zc` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.4+ | XDP, zero-copy | one NIC queue | `ethtool` |
| `go_afxdp_su` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.10+ | XDP, zero-copy | two NICs, agreeing on mode | `ethtool` |
| `go_afxdp_ozc` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.4+ | XDP, zero-copy | one NIC queue | `ethtool` |
| `go_afxdp_osu` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.10+ | XDP, zero-copy | two NICs, agreeing on mode | `ethtool` |
| `c_afxdp_cp` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.4+ | XDP | one NIC queue | - |
| `c_afxdp_zc` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.4+ | XDP, zero-copy | one NIC queue | - |
| `c_afxdp_su` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.10+ | XDP, zero-copy | two NICs, agreeing on mode | - |
| `rs_afxdp_cp` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.4+ | XDP | one NIC queue | `ethtool` |
| `rs_afxdp_zc` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.4+ | XDP, zero-copy | one NIC queue | `ethtool` |
| `rs_afxdp_su` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.10+ | XDP, zero-copy | two NICs, agreeing on mode | `ethtool` |
| `zig_afxdp_cp` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.4+ | XDP | one NIC queue | - |
| `zig_afxdp_zc` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.4+ | XDP, zero-copy | one NIC queue | - |
| `zig_afxdp_su` | `NET_RAW`, `NET_ADMIN`, `BPF` | Linux 5.10+ | XDP, zero-copy | two NICs, agreeing on mode | - |

What each capability is for:

- **`NET_RAW`** opens the socket. `xsk_create` and `packet_create` both begin with `ns_capable(net->user_ns, CAP_NET_RAW)`, so it is a per-namespace check and the relays are started inside one.
- **`NET_ADMIN`** attaches the XDP program, since `BPF_PROG_TYPE_XDP` is a net-admin program type and refused without it, and collapses the RSS table. For `go_afpacket` it is the `nft` rule instead.
- **`BPF`** loads the programs and creates the maps. It is `CAP_BPF` from Linux 5.8; before that the same work wanted `CAP_SYS_ADMIN`, which still satisfies all three checks. On kernels before 5.11 the maps are also charged against `RLIMIT_MEMLOCK`, which these relays do not raise.
- The UDP rows need no capabilities. They bind unprivileged port 40000, and `go_udp_o` disables `SO_BUSY_POLL` by default.

What is in **also needs** is a program, not a library. `go_afpacket` runs `nft` for the raw-table rule that keeps the kernel's ICMP replies off the wire; `-kernel-drop=false` skips it and floods the sender instead. The Go and Rust AF_XDP relays run `ethtool -X` to collapse the RSS table and put it back, so they want that binary on the path; `-rss=false` steers nothing and needs neither. The C and Zig relays are the exception: they do the same thing through the `SIOCETHTOOL` ioctl and need no external program at all. In Rust that ioctl would be an `unsafe` call for something that runs twice per process, so relay-rs shells out instead. All four collapse only a table that is the even spread `ethtool -X equal N` writes, and refuse any other, since that is the one table `ethtool -X` can put back.

Where the kernel versions come from, and what is wanted rather than required:

- **`go_udp`** is `net.UDPConn` and nothing else. It cross-compiles for macOS and the BSDs; only the statistics reporter stops it building for Windows.
- **`go_udp_o`** needs `sendmmsg` (Linux 3.0; `recvmmsg` is 2.6.33). `UDP_SEGMENT` (4.18) and `UDP_GRO` (5.0) are probed at startup and done without when absent. The banner says so, and what is lost is the merged sends, not correctness.
- **`go_afpacket`** needs `TPACKET_V3` (3.2) for the receive ring and `PACKET_VNET_HDR` (2.6.35) for the transmit one. The merged sends it does by default also need `VIRTIO_NET_HDR_GSO_UDP_L4`, which is Linux 6.3; `-gso=false` runs without them below that.
- **The AF_XDP rows** are 5.4 rather than AF_XDP's own 4.18 because they always bind with `XDP_USE_NEED_WAKEUP`, which arrived in 5.4 and which `xsk_bind` rejects as an unknown flag before that.
- **The `_su` and `_osu` rows** are 5.10 because that is where `xp_assign_dev_shared` arrived: `XDP_SHARED_UMEM` across two devices rather than one. Their transmit socket binds with no mode flag of its own, since the kernel refuses one there and applies the UMEM's instead, so the two NICs have to agree: a zero-copy receive socket and an egress device that cannot do zero-copy is a failed bind, not a fall back to copy mode. Both ports of this rig are the same card. It also means `-xdp-mode zerocopy` reaches only their receive socket; the transmit side inherits, and `XDP_OPTIONS` is read after the bind rather than assumed.
- **Zero-copy** is required by every AF_XDP row but the `_cp` ones, which ask for copy mode and so need nothing of the driver beyond XDP. `-xdp-mode zerocopy` makes a driver's refusal a failed bind, so a row cannot quietly measure copy mode under a zero-copy name; `-xdp-mode auto`, the binaries' default and no row's, falls back on the errnos drivers use to decline and says in the banner which it got. On this mlx5 zero-copy also needs an XDP program on the *egress* device, which the relays attach themselves.
- **Checksum offload** needs `struct xsk_tx_metadata` and the netdev-netlink feature query, both Linux 6.8, and a NIC that advertises it; without either the checksum is computed on the CPU. **Huge pages** are tried for the UMEM and ordinary pages used when there are none.

Build requirements are a different list and live with each relay: [relay-c/](relay-c/) needs libbpf and libcrypto, [relay-rs/](relay-rs/) needs only a Rust toolchain, [relay-zig/](relay-zig/) needs Zig 0.17.1 and libbpf, and the Go rows need only the module.

## Running benchmarks

`cmd/run` starts each selected relay, runs the generator at several rates, and reads the NIC counters. It requires root and the network namespaces above.

```sh
make bench
make bench IMPL=go_udp
make bench IMPL=go_udp ARGS="-rates 1000,0"

sudo ./bin/run go_udp
sudo ./bin/run -h
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-rates` | `100,300,600,1000,2000,0` | Offered Mbit/s; `0` means unlimited |
| `-duration` | `5s` | Time measured at each rate |
| `-profile` | `profiles/small.json` | Traffic profile |
| `-queues` | `1` | Generator transmit queues |
| `-cpus` | `2` | CPUs available to generator threads |
| `-settle` | `700ms` | Relay startup time |
| `-keep` | off | Continue after a failed step |
| `-quiet-rig` | on | Keep the traffic source clear of the relay under test; `=false` measures on a shared box. See [A quiet rig](#a-quiet-rig) |
| `-v` | off | Print each relay's own counters after its row |

The configuration is printed once, and every measurement is one row of a single table:

- **relay** and **offered**: the implementation and the rate it was offered;
- **offered**, **forwarded**, and **sink**: NIC packet counters at the generator, relay egress, and sink, divided by the generator's transmit window, not by the lifetime of its process, which starts up and shuts down with nothing on the wire;
- **offered Mbit/s** and **sink Mbit/s**: the same counters as on-wire bit rates. The NIC's byte counters include the 4-byte FCS but not the 8-byte preamble or the 12-byte interpacket gap, so 20 bytes per packet are added, which makes them comparable with `-rates`;
- **loss**: end-to-end packet loss;
- **invisible drops**: UDP `RcvbufErrors` in the relay namespace; and
- **CPU per packet** and **core used**: process resource usage for the relay; and
- **peak MiB** and **mean MiB**: the relay's resident set, peak from `VmHWM` over its whole life, so it includes the rings and UMEM mapped at startup, and mean sampled across the measurement window.

Compare packet counts across the relay, not bit rates. The relay removes the 24-byte checked-datagram header, so egress frames are smaller.

To run the programs by hand:

```sh
make
export WIRE_KEY=$(openssl rand -hex 32)

sudo -E ip netns exec dut ./bin/go_udp -listen 10.0.1.2:40000
sudo -E ip netns exec gen ./bin/loadgen -i top_1 -c profiles/small.json \
    -rate 2000 -duration 30s -cpus 2
sudo ./scripts/measure.sh 10
```

The programs require the same `WIRE_KEY`. `cmd/run` and the acceptance suite set it for their child processes. Available profiles are `min` (66 B), `small` (128 B), `mtu` (1514 B), and `mix`. Use `loadgen -dry-run` to inspect generated frames without sending them.

## Testing

```sh
make test                       # all four languages, no hardware, no root
make acceptance                 # the rig half; needs root and the namespaces
```

`make test` runs `go test ./...`, the C relay's unit tests (`make -C relay-c test`, once as built for the relay and again under ASan and UBSan with clang and gcc), the Rust ones (`cargo test`) and the Zig ones (`zig build test`). Together they cover the parts the four implementations have to agree on byte for byte: the wire format, the checksums, the frame builder and parser, the key decoder and the neighbour-table parser. None of it needs a NIC or root, and [.github/workflows/ci.yml](.github/workflows/ci.yml) runs all of `make test` and `make lint` on every push.

`make acceptance` is the other half: every implementation, as the real binary, forwarding across the rig. All of them run the same cases and every assertion is made at the sink, on what came out the far end, never on what a relay says about itself. It needs root, for `setns` and `ip netns exec`, and the namespaces [scripts/setup-net.sh](scripts/setup-net.sh) builds. `go test ./...` runs the hermetic half of it on loopback, which is what CI gets.

## Static analysis

```sh
make lint                       # all four
make lint-go / lint-c / lint-rust / lint-zig
make lint-tools                 # (re)install the two Go linters
```

A finding fails the build. Each language gets the analyzers that find bugs, not the ones that argue about style:

| | tools | configured in |
|---|---|---|
| Go | `gofmt`, `go vet`, `golangci-lint`, `staticcheck` | `.golangci.yml` |
| C | `clang` and `gcc` at `-Werror`, `gcc -fanalyzer`, `clang-tidy`, `cppcheck` | `relay-c/.clang-tidy`, `relay-c/Makefile` |
| Rust | `cargo fmt --check`, `cargo clippy -D warnings` | `relay-rs/Makefile` |
| Zig | `zig fmt --check --ast-check`; the compiler rejects unused locals, shadowing and discarded errors | `relay-zig/Makefile` |

The C analysers read the tests as well as the relay.

Both compilers run on the C relay because each sees things the other does not. The Go linters are installed with `go install`, so they are built against whichever toolchain is on `PATH`. A `golangci-lint` built by an older Go refuses to run at all, which is what `make lint-tools` is for. `clang-tidy` and `cppcheck` are distribution packages (`apt install clang-tidy cppcheck`). A missing tool is skipped with a note rather than silently.

## Results

Hardware: 25 GbE mlx5 NICs, Xeon w5-2455X, Linux 6.8. Compare measurements
within one run because machine state changes absolute results. Each relay uses
one worker and one core.

The AF_XDP tables here and in [relay-c/](relay-c/README.md) and
[relay-rs/](relay-rs/README.md) are one run of `cmd/run` on the quiet rig,
2026-09-23 20:22 to 20:30, 5 s per rate, every row in its registry
deployment. The 66-byte rows were measured twice in that run. Between the two
passes, CPU time per packet at unlimited load repeated within 2.2% and
forwarded packets within 2.1%, except `rs_afxdp_su` at 6.4% (7.81 and 8.31
Mpps); at 3400 Mbit/s CPU time per packet repeated within 8.3%. That is the
run-to-run spread the comparisons below are read against. The 128-byte and
MTU rows were measured once. [perfstat.md](perfstat.md), taken the same day,
has the hardware counters behind the 66-byte rows.

### Relay designs

128-byte frames, `cmd/run` on the quiet rig, 2026-09-23 20:31 to 20:33, 5 s
per rate, measured once. Each entry is forwarded packets per second followed
by CPU time per forwarded packet:

| Offered | `go_udp` | `go_afpacket` | `go_afxdp_zc` |
| --- | --- | --- | --- |
| 300 Mbit/s, 246 kpps | 246 kpps / 2976 ns | 247 kpps / 275 ns | 245 kpps / 482 ns |
| 600 Mbit/s, 494 kpps | 380 kpps / 2647 ns | 494 kpps / 271 ns | 493 kpps / 344 ns |
| 1000 Mbit/s, 816-823 kpps | 365 kpps / 2763 ns | 816 kpps / 260 ns | 823 kpps / 297 ns |
| 2000 Mbit/s, 1.64 Mpps | 356 kpps / 2829 ns | 1.64 Mpps / 261 ns | 1.64 Mpps / 269 ns |
| Unlimited, 12.6 Mpps | 335 kpps / 3007 ns | 3.79 Mpps / 259 ns | 4.24 Mpps / 232 ns |

CPU time is the relay process's own, user and system. Kernel work done in
softirq on the interrupt CPUs is not in it for any row, and the three designs
leave different amounts of their receive path there.

`go_udp` performs one receive and one send syscall per packet. `go_udp_o`
batches both directions and merges compatible sends with `UDP_SEGMENT`.
`go_afpacket` uses TPACKET rings with checksum and segmentation metadata.
`go_afxdp` redirects traffic before skb allocation and maps NIC queues to
UMEM in zero-copy mode.

### AF_XDP implementations

Unlimited 66-byte traffic, both passes of the dated run; each cell is CPU
time per forwarded packet and forwarded packets per second:

| Language | Separate UMEMs | Shared UMEM | Difference |
| --- | --- | --- | --- |
| Go (`go_afxdp_ozc`, `go_afxdp_osu`) | 139-140 ns, 7.08-7.09 Mpps | 125-126 ns, 7.84 Mpps | 14 ns |
| C (`c_afxdp_zc`, `c_afxdp_su`) | 140-141 ns, 7.04-7.05 Mpps | 123 ns, 8.00-8.03 Mpps | 17-18 ns |
| Rust (`rs_afxdp_zc`, `rs_afxdp_su`) | 137-140 ns, 7.11-7.26 Mpps | 119-121 ns, 7.81-8.31 Mpps | 16-21 ns |

Shared UMEM removes the payload copy between ingress and egress sockets, and
saved 14 to 21 ns per packet. With separate UMEMs the three languages are
within 4 ns of each other (137 to 141 ns), inside the run-to-run spread. With
a shared UMEM Go is 2 to 3 ns behind C and 4 to 7 ns behind Rust.

The Zig relay postdates that run. [relay-zig/](relay-zig/README.md#results)
has its own run, with the C and Rust rows measured again beside it.

`go_afxdp_o` replaces `crypto/hmac` with `fastsigner.Signer` ([wire/fastsigner/](wire/fastsigner/)), which is experimental and says so. At 66-byte frames,
the change reduced the Go relay from 2,112 instructions and 768 cycles per
packet to 1,178 instructions and 566 cycles (`go_afxdp_zc` against
`go_afxdp_ozc` in [perfstat.md](perfstat.md), which contains the counter and
symbol breakdown).

### Generator

| Frames | Queues | Result |
| --- | --- | --- |
| 1514 B | 1 | 2.03 Mpps, **25.000 Gbit/s** |
| 128 B | 1 | 12.58 Mpps, 15.30 Gbit/s |
| 128 B | 2 | 20.48 Mpps, 24.91 Gbit/s |
| 128 B at 10 Gbit/s | 1 | 8.22 Mpps at 13% of one core |

At full rate, the generator made 75 `sendto` calls for 62,960,832 packets. It reuses frames built at startup, sends batches, and uses `XDP_USE_NEED_WAKEUP`. Zero-copy reached 12.58 Mpps; copy mode reached 1.45 Mpps.

## Practical notes

- On this mlx5 setup, zero-copy transmit needs an XDP program even on a transmit-only device. Without it, binding succeeds but the transmit ring never drains. `NewTxInterface` attaches a small `XDP_PASS` program.
- Short Go sleeps take about 1.08 ms on this rig. The load generator paces with `nanosleep(2)` directly. Asked for 100, 1000 and 10000 Mbit/s of 128-byte frames, 24 bytes of wire overhead included, it offered 82.30 k, 820.8 k and 8.22 M pps against 82.24 k, 822.4 k and 8.224 M: within 0.2% (`cmd/run` on the quiet rig, `c_afxdp_zc`, 5 s per rate, 2026-09-23).
- A queue may remain busy for a few hundred milliseconds after its socket closes while the driver releases it.
- Huge pages made no measurable difference for this workload.

## MAC cost

Packets use HMAC-SHA256 truncated to 16 bytes. Results from `go test -bench Verify ./wire/...`:

| Implementation | 16 B payload | 1400 B payload |
| --- | --- | --- |
| New `hmac.Hash` per packet | 627 ns, 6 allocations | 1437 ns, 6 allocations |
| Reused `wire.Signer` | **131 ns, 0 allocations** | **799 ns, 0 allocations** |
| `fastsigner.Signer`, no `crypto/hmac` | **119 ns, 0 allocations** | **797 ns, 0 allocations** |

Every relay reuses one `wire.Signer` per worker; `go_afxdp_o` a `fastsigner.Signer`. The microbenchmark understates the difference between the two, because it runs hot in L1 with nothing else in flight; in the relay the same change is about 200 cycles per packet (see `go_afxdp_o` above). For small packets, the MAC alone limits one core to about 7.6 Mpps before I/O.
