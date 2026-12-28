# AF_XDP in Go

The same UDP relay written with `net.UDPConn`, AF_PACKET and [AF_XDP](https://docs.kernel.org/networking/af_xdp.html), measured on one core and 25 GbE NICs. Material for a Zurich Gophers talk.

With 128-byte frames `net.UDPConn` forwards 0.31 Mpps and AF_XDP in Go forwards 4.35 Mpps. With 66-byte frames AF_XDP forwards 5.35 Mpps in Go, 7.70 in C and 7.87 in Rust. Go reaches 7.40 when it calls its SHA-256 assembly without `crypto/hmac`.

For each packet the relay verifies a truncated HMAC-SHA256, reads the next destination from the header, strips the header and forwards the payload. It keeps no routing or flow state. [wire/doc.go](wire/doc.go) defines the format. The workload is a simplified model of the [SCION border router](https://github.com/scionproto/scion/tree/master/router): no paths, no control plane, no fragments, one flow on one queue.

## Relays

| Relay | I/O |
| --- | --- |
| [go_udp](cmd/go_udp/) | `net.UDPConn`, one syscall per receive and per send |
| [go_udp_o](cmd/go_udp_o/doc.go) | `recvmmsg`, `sendmmsg` and `UDP_SEGMENT` |
| [go_afpacket](cmd/go_afpacket/doc.go) | AF_PACKET mmap rings, checksum and segmentation offload |
| [go_afxdp](cmd/go_afxdp/doc.go) | AF_XDP, one UMEM shared by both NICs, no payload copy in the relay |
| [go_afxdp_o](cmd/go_afxdp_o/doc.go) | `go_afxdp` with the experimental [fastsigner](wire/fastsigner/doc.go) in place of `crypto/hmac` |
| [c_afxdp](relay-c/) | `go_afxdp` in C |
| [rs_afxdp](relay-rs/) | `go_afxdp` in Rust |
| [zig_afxdp](relay-zig/) | `go_afxdp` in Zig |

Benchmark rows add the AF_XDP mode to the name: `_cp` is copy mode, `_zc` is zero-copy. `go_afxdp_ozc` is `go_afxdp_o` in zero-copy mode. A `_zc` row fails if the driver declines zero-copy.

## Results

Xeon w5-2455X, mlx5 25 GbE NICs, Linux 6.8. The tables here and in the [C](relay-c/README.md#results) and [Rust](relay-rs/README.md#results) READMEs are from one `cmd/run` session on 2026-12-28, 5 s per rate, unless a table gives another date. The 66-byte rows were measured twice, the rest once. Between the two passes, CPU time repeated within 1 ns at unlimited load and within 11% at 3400 Mbit/s. Forwarded packets repeated within 2.2%.

CPU time is that of the relay process. It excludes softirq work on the interrupt CPUs, and the share of the receive path done there differs between the designs.

### Relay designs

128-byte frames, packets forwarded per second and CPU time per forwarded packet:

| Offered | `go_udp` | `go_afpacket` | `go_afxdp_zc` |
| --- | --- | --- | --- |
| 300 Mbit/s, 247 kpps | 247 kpps, 3006 ns | 247 kpps, 275 ns | 247 kpps, 494 ns |
| 600 Mbit/s, 493-494 kpps | 373 kpps, 2697 ns | 493 kpps, 255 ns | 494 kpps, 365 ns |
| 1000 Mbit/s, 822-823 kpps | 363 kpps, 2769 ns | 822 kpps, 275 ns | 823 kpps, 306 ns |
| 2000 Mbit/s, 1.64-1.65 Mpps | 348 kpps, 2905 ns | 1.65 Mpps, 300 ns | 1.64 Mpps, 269 ns |
| unlimited, 12.6 Mpps | 309 kpps, 3266 ns | 3.84 Mpps, 247 ns | 4.35 Mpps, 226 ns |

### AF_XDP implementations

66-byte frames, unlimited load, both passes:

| Relay | CPU per packet | Forwarded |
| --- | --- | --- |
| `go_afxdp_zc` | 183-184 ns | 5.35-5.36 Mpps |
| `go_afxdp_ozc` | 133 ns | 7.40-7.41 Mpps |
| `c_afxdp_zc` | 128 ns | 7.70-7.71 Mpps |
| `rs_afxdp_zc` | 123 ns | 7.87-8.04 Mpps |

`zig_afxdp` was not in that session. [Its README](relay-zig/README.md#results) has a run of it beside the C and Rust relays.

Up to commit `65af28f` the `_zc` rows used one UMEM per socket and copied each payload between them. Results from before that change are not comparable with these. Both designs in one run on 2026-09-23, same traffic:

| Relay | Separate UMEMs | Shared UMEM |
| --- | --- | --- |
| `go_afxdp_o` | 139-140 ns, 7.08-7.09 Mpps | 125-126 ns, 7.84 Mpps |
| `c_afxdp` | 140-141 ns, 7.04-7.05 Mpps | 123 ns, 8.00-8.03 Mpps |
| `rs_afxdp` | 137-140 ns, 7.11-7.26 Mpps | 119-121 ns, 7.81-8.31 Mpps |

The separate design also held up to 4096 packets in the TX ring until more traffic arrived, and dropped them at exit.

### MAC cost

`go test -bench Verify -count 6 ./wire/...`, pinned to one core, Go 1.27.5, 2026-12-28:

| Signer | 16 B payload | 1400 B payload | Allocations |
| --- | --- | --- | --- |
| new `hmac.Hash` per packet | 431-436 ns | 1168-1172 ns | 6 |
| reused `wire.Signer` | 144 ns | 883-884 ns | 0 |
| `fastsigner.Signer` | 97 ns | 828-829 ns | 0 |

In the relay, `fastsigner` reduced the cost of a 66-byte packet from 768 to 566 cycles and from 2,112 to 1,178 instructions (`cmd/perfstat`, 2026-09-23, separate UMEMs).

## Running

```sh
make        # build everything into bin/
make test   # needs no root and no NIC
make lint
```

The rest needs root and the rig: three dual-port NICs in one machine, cabled to each other, with a network namespace per role to keep the traffic off loopback.

```
netns gen            netns dut                     netns sink
+-----------+        +--------------------+        +------------+
|    top_1  |==25G=> | bottom_1  bottom_2 |==25G=> |  center_2  |
+-----------+        +--------------------+        +------------+
loadgen              relay under test              packet sink
```

```sh
sudo ./scripts/setup-net.sh
make acceptance                                 # conformance, asserted at the sink
make bench                                      # every deployment
make bench IMPL=go_afxdp_zc ARGS="-rates 1000,0"
sudo ./bin/perfstat go_afxdp_zc > report.md     # hardware counters per packet
sudo ./scripts/teardown-net.sh
```

`./bin/run -h` lists the benchmark flags and deployment names. `setup-net.sh` prints the commands for running a relay and the generator by hand. For other hardware, change [scripts/topology.sh](scripts/topology.sh) and [internal/rig](internal/rig/) together.

Reading the `cmd/run` table:

- Compare packet rates across the relay, not bit rates: egress frames are 24 bytes smaller.
- Mbit/s is the rate on the wire, including FCS, preamble and interpacket gap.
- "Invisible drops" is `RcvbufErrors`: packets dropped at the UDP socket buffer.
- Compare `unlimited` rows only if their offered rates match.

### Requirements

| Relay | Linux | Capabilities | Also |
| --- | --- | --- | --- |
| `go_udp` | any Unix | none | |
| `go_udp_o` | 3.0, `sendmmsg` | none | `UDP_SEGMENT` (4.18) is used if present |
| `go_afpacket` | 3.2, `TPACKET_V3` | `NET_RAW`, `NET_ADMIN` | `nft`. Merged sends need 6.3, use `-gso=false` below that |
| AF_XDP | 5.10, `XDP_SHARED_UMEM` across two devices | `NET_RAW`, `NET_ADMIN`, `BPF` | `ethtool` for Go and Rust. Checksum offload needs 6.8 |

- The AF_XDP relays use `NET_ADMIN` to attach the XDP program and to point RSS at one queue. They restore the RSS table on a clean exit, not after `SIGKILL`.
- Before 5.11, BPF maps count against `RLIMIT_MEMLOCK`, which the relays do not raise.
- Both NICs must support the same AF_XDP mode, because the transmit socket inherits it from the UMEM. Use `-xdp-mode copy` if only one supports zero-copy.

## Deployments

A deployment is a binary, its flags and the machine tuning. [internal/impls](internal/impls/impls.go) defines all of them. The AF_XDP deployments pin the relay, the ingress interrupts and the egress interrupts to three separate cores, because interrupt placement had the largest effect of all tuning tried:

| Placement | Loss | CPU per packet |
| --- | --- | --- |
| relay unpinned, interrupts as found | 8.2% | 239 ns |
| relay pinned, interrupts as found | 7.1% | 234 ns |
| relay pinned, both NICs' interrupts on one other core | 6.7% | 233 ns |
| relay pinned, each NIC's interrupts on its own core | **0.09%** | **215 ns** |
| relay pinned, interrupts on the relay's core | 49% | 342 ns |
| relay pinned, interrupts on the relay's hyperthread | 12% | 247 ns |

66-byte frames, 4.73 Mpps offered, `go_afxdp` in zero-copy mode, one run before 2026-09-24 with separate UMEMs. Compare these rows only with each other.

The generator needs its own interrupt core too. With the relay's interrupts on the generator's CPU 0 it sent 4.5 Mpps, with those interrupts elsewhere 15 Mpps. `cmd/run` separates them unless `-quiet-rig=false` is set.

No gain from:

- CPU governor, deeper NIC rings, larger batches, huge pages.
- `GOGC=off`, `GOMAXPROCS=1`, `GODEBUG=asyncpreemptoff=1`: under 4% at 66 bytes. The forwarding loops do not allocate.
- PGO: under 5%. Every Go relay has a profile anyway, to keep the builds comparable. `make pgo` regenerates them.

## Notes

- On mlx5, zero-copy transmit needs an XDP program on the egress NIC too. Without one the bind succeeds and the TX ring never drains.
- `time.Sleep` below 1 ms takes about 1.08 ms on the rig. The generator calls `nanosleep(2)` to pace packets.
- A NIC queue can stay busy for a few hundred milliseconds after its AF_XDP socket closes.
- The generator is not the limit: from one queue it sends 12.58 Mpps of 128-byte frames, or 1514-byte frames at 25 Gbit/s.

## License

MIT, except [underlay/](underlay/README.md), which is vendored from SCION under Apache-2.0.
