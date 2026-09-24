# c_afxdp

This directory implements `cmd/go_afxdp` in C. It uses the same packet
format, XDP object, ring geometry, flags, frame rules, and deployment settings.

The C symbols and the Go code each one mirrors:

| C | Go |
| --- | --- |
| `wire_check`, `verifier_*` | `wire.ParseHeader`, `wire.Signer` |
| `ether_parse`, `builder_*` | `internal/ether` |
| `xsk_*` | `underlay/afxdp` |
| `rss_collapse` | `internal/xdprelay.SteerRSS` |
| `parse_go_bool`, `parse_go_duration`, `parse_addr_port` | the `flag` package, `netip.ParseAddrPort` |
| counters and reports | `internal/relaystats` |

## Build

```sh
make -C relay-c
make -C relay-c test
make -C relay-c lint
```

The build needs Linux headers with `struct xsk_tx_metadata`, libbpf,
libcrypto, and pkg-config. The Makefile prefers clang and falls back to gcc.
It compiles one binary directly from the source files with
`-O2 -march=native`.

Measured on the rig, CPU time per forwarded packet, one run per build; the
run's offered load and date were not recorded. clang `-O2` is the fastest at
66 bytes, where the compiler's share of the packet is largest, and within
0.5% of the fastest at the MTU:

| Build | 66-byte CPU cost | MTU CPU cost |
| --- | --- | --- |
| clang `-O2 -march=native` | 146 ns | 917 ns |
| gcc `-O2 -march=native` | 151 ns | 943 ns |
| clang `-O3` | 151 ns | 913 ns |
| clang `-O2 -flto` | 151 ns | 943 ns |

`CFLAGS=... CC=... make` overrides the defaults.

## Shared UMEM

`-shared-umem` opens the transmit socket with `XDP_SHARED_UMEM` over the
receive socket's mapping. The relay rewrites headers before the received
payload and submits the same frame to the egress NIC. Transmit completions
return to the ingress fill ring.

The shared socket registers its own fill and completion rings because the
kernel requires them for each device and queue. Its bind carries the owner's
file descriptor and no copy-mode flag; it inherits zero-copy and
need-wakeup from the UMEM.

Unlimited offered load, CPU time per forwarded packet, from the dated run in
the top-level [README](../README.md#results) (66 B measured twice, the rest
once):

| Frame | `c_afxdp_zc` | `c_afxdp_su` |
| --- | --- | --- |
| 66 B | 140-141 ns, 7.04-7.05 Mpps | 123 ns, 8.00-8.03 Mpps |
| 128 B | 175 ns, 5.64 Mpps | 149 ns, 6.62 Mpps |
| 1514 B | 850 ns, 1.17 Mpps | 838 ns, 1.19 Mpps |
| Resident set | 36.5-36.6 MiB | 20.5-20.6 MiB |

## Implementation differences

- `builder_layout` reads checksum inputs from the header it wrote. The Go and
  Rust builders pass those sums in a `Laid` value. While the header was
  written a byte at a time the read-back cost about 20 cycles, 4-5 ns, per
  packet with a software checksum, from two loads that could not be
  forwarded (`review-c.md`, finding 3). `put16` writes two bytes at a time,
  which removes those two stalls; what the read-back costs since has not been
  measured.
- `rss_collapse` uses the ethtool ioctl and restores the table saved at
  startup. The Go and Rust relays run `ethtool -X`. All three collapse only
  a table that is the even spread `ethtool -X equal N` writes, and refuse
  any other.
- The C relay links libbpf and libcrypto. The Go relay embeds its loader and
  uses `crypto/hmac`; the Rust relay uses aya and RustCrypto.
- `die` exits through `exit`, which runs the RSS `atexit` handler.
  `SIGKILL` cannot restore the RSS table in any implementation.

`genl_talk` omits `NLM_F_ACK` for generic-netlink GET requests. Such a
request returns data followed by an ACK. Leaving the ACK unread would make the
next request consume the wrong response.

## Results

The dated run in the top-level [README](../README.md#results), each relay in
its registry deployment; 0-byte payloads (66-byte frames) measured twice, the
rest once. Each cell is forwarded packets per second, loss where the load is
below saturation, and CPU time per forwarded packet:

| Payload | Offered | `go_afxdp_zc` | `c_afxdp_zc` |
| --- | --- | --- | --- |
| 0 B | 3400 Mbit/s, 4.73 Mpps | 4.72 Mpps, 0.07-0.16% loss, 195-200 ns | 4.72 Mpps, 0.05% loss, 150 ns |
| 0 B | unlimited, 14.7-16.1 Mpps | 5.12-5.19 Mpps, 189-191 ns | 7.04-7.05 Mpps, 140-141 ns |
| 62 B | 3400 Mbit/s, 2.80 Mpps | 2.80 Mpps, 0.07% loss, 247 ns | 2.80 Mpps, 0.05% loss, 179 ns |
| 62 B | unlimited, 12.6 Mpps | 4.28 Mpps, 231 ns | 5.64 Mpps, 175 ns |
| 1448 B | 12 Gbit/s, 976 kpps | 976 kpps, 0.02% loss, 974 ns | 975 kpps, 0.02% loss, 913 ns |
| 1448 B | unlimited, 2.03 Mpps | 1.06 Mpps, 940 ns | 1.17 Mpps, 850 ns |
| Resident set | | 39.5 MiB | 36.5-36.6 MiB |

Small packets spend most of their time on rings, parsing, frame construction,
and HMAC setup. At the MTU, the SHA-256 pass dominates and the measured
difference narrows.
