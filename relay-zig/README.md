# zig_afxdp

This directory implements `cmd/go_afxdp` in Zig. It uses the same packet
format, XDP object, ring geometry, flags, frame rules, and deployment
settings.

The Zig symbols and the Go code each one mirrors:

| Zig | Go |
| --- | --- |
| `wire.check`, `wire.Verifier` | `wire.ParseHeader`, `wire.Signer` |
| `ether.parse`, `ether.Builder` | `internal/ether` |
| `xsk.Socket` | `underlay/afxdp` |
| `net.rssCollapse` | `internal/xdprelay.SteerRSS` |
| `options.parse` | the `flag` package, `netip.ParseAddrPort` |
| `Counters`, `Reporter`, `summary` in `main.zig` | `internal/relaystats` |

The relay uses the Zig standard library and libbpf, which links libc.

## Build

```sh
make -C relay-zig
make -C relay-zig test
make -C relay-zig lint
```

The build needs Zig 0.17.1 and libbpf, with libbpf's own libelf, zlib and
libzstd. The Makefile uses `~/.local/opt/zig-0.17.1/zig` if it exists and
`zig` on `PATH` otherwise; `ZIG=...` overrides both. It builds with
`-Doptimize=ReleaseFast -Dcpu=native`. Under `sudo` it runs Zig as the
invoking user, which keeps the Zig cache out of root ownership.

`xdp.zig` declares the ten libbpf functions it calls by hand, so the build
needs the library but not its headers. The BPF object,
`underlay/ebpf/sockfilter_bpfel.o`, is embedded in the binary.

## HMAC

`wire.Verifier` absorbs the inner and outer pads once at startup and copies
the two SHA-256 states for each packet. `std.crypto.auth.hmac` hashes the
outer pad again for every message, one more SHA-256 block per packet.

`std.crypto.hash.sha2.Sha256` picks its SHA-NI path at compile time, when the
target CPU has `sha` and `avx2`. `-Dcpu=native` selects it on this rig; a
build for a baseline CPU gets the portable code.

## Shared UMEM

With `-shared-umem`, the transmit socket binds over the receive socket's UMEM.
The relay rewrites headers before the received payload and submits the same
frame to the egress NIC. Transmit completions return to the ingress fill ring.

`xsk.Socket.openShared` gives the second socket its own fill and completion
rings, which the kernel requires for each device and queue. It binds with no
mode flag, inherits zero-copy and need-wakeup from the UMEM, and reads
`XDP_OPTIONS` afterwards to learn which mode it got.

## Implementation differences

- `ether.Builder.layout` sums the IP checksum from the values it writes and
  returns the UDP partial sums in a `Laid`, as the Go and Rust builders do.
  The first version read the header back instead. `cmd/perfstat` on the rig
  (2026-12-15, 66-byte frames, unlimited) put 106 cycles per packet in
  `layout` with separate UMEMs and 52 with a shared one, most of it on one
  vector load of bytes just written with 2-byte stores, which store
  forwarding could not serve.
- The forwarding loops write the TX checksum metadata next to the headers
  they just wrote, and `xsk.Socket.submit` writes only descriptors. Writing
  the metadata in `submit`, a second pass over the frames, stalled on stores.
- `net.rssCollapse` uses the `SIOCETHTOOL` ioctl, as the C relay does, and
  needs no `ethtool` binary. Like the others it collapses only a table that is
  the even spread `ethtool -X equal N` writes.
- `std.posix` in 0.17 no longer wraps `socket`, `bind`, `ioctl` and
  `getsockopt`. The relay calls `std.os.linux` directly, and `sys.check`
  turns the errno into a Zig error.
- `std.Io.Dir.readFileAlloc` reads up to the size `stat` reports, which is 0
  for files in `/proc`. `net.readProc` reads `/proc/net/arp` as a stream.
- `options.parse` follows the `flag` package's rules, but rejects a
  positional argument with exit status 2. Go stops parsing at one and ignores
  the rest, which turns `-rss false` into `-rss` with `false` dropped.
- `-cpuprofile` is accepted and ignored with a warning: this relay has no CPU
  profiler.
- `fatal` restores the RSS table before it exits. `SIGKILL` cannot restore
  it in any implementation.

## Results

One run of `cmd/run` on the quiet rig, 2026-12-15 15:30 to 15:34, 5 s per
rate, every row in its registry deployment; Xeon w5-2455X, Linux 6.8, 25 GbE
mlx5. An unrelated process idled on loopback, at 0.0% CPU. This relay postdates the dated run in the top-level
[README](../README.md#results), so the C and Rust rows were measured again in
the same run. Each cell is loss where the load is below saturation, forwarded
packets per second at unlimited load, and CPU time per forwarded packet.

Separate UMEMs:

| Payload | Offered | `c_afxdp_zc` | `rs_afxdp_zc` | `zig_afxdp_zc` |
| --- | --- | --- | --- | --- |
| 0 B | 3400 Mbit/s, 4.72-4.73 Mpps | 0.07%, 155 ns | 0.03%, 157 ns | 0.04%, 149 ns |
| 0 B | unlimited, 14.2-14.3 Mpps | 6.86 Mpps, 144 ns | 6.96 Mpps, 143 ns | 7.29 Mpps, 136 ns |
| 62 B | 3400 Mbit/s, 2.80 Mpps | 0.04%, 184 ns | 0.03%, 177 ns | 0.00%, 172 ns |
| 62 B | unlimited, 12.6 Mpps | 5.59 Mpps, 177 ns | 5.98 Mpps, 165 ns | 6.35 Mpps, 156 ns |
| 1448 B | 12 Gbit/s, 975-976 kpps | 0.05%, 936 ns | 0.08%, 947 ns | 0.06%, 991 ns |
| 1448 B | unlimited, 2.03 Mpps | 1.11 Mpps, 895 ns | 1.08 Mpps, 918 ns | 1.03 Mpps, 969 ns |
| Peak resident set | | 36.5 MiB | 55.9-64.8 MiB | 35.6 MiB |

Shared UMEM:

| Payload | Offered | `c_afxdp_su` | `rs_afxdp_su` | `zig_afxdp_su` |
| --- | --- | --- | --- | --- |
| 0 B | 3400 Mbit/s, 4.72-4.73 Mpps | 0.04%, 138 ns | 0.06%, 138 ns | 0.00%, 138 ns |
| 0 B | unlimited, 14.2-14.3 Mpps | 7.61 Mpps, 127 ns | 7.89 Mpps, 125 ns | 7.77 Mpps, 127 ns |
| 62 B | 3400 Mbit/s, 2.80 Mpps | 0.01%, 175 ns | 0.03%, 167 ns | 0.00%, 164 ns |
| 62 B | unlimited, 12.6 Mpps | 6.17 Mpps, 159 ns | 6.53 Mpps, 151 ns | 6.66 Mpps, 148 ns |
| 1448 B | 12 Gbit/s, 976 kpps | 0.00%, 918 ns | 0.00%, 916 ns | 0.00%, 986 ns |
| 1448 B | unlimited, 2.03 Mpps | 1.12 Mpps, 884 ns | 1.14 Mpps, 869 ns | 1.04 Mpps, 960 ns |
| Peak resident set | | 20.5 MiB | 39.8-48.8 MiB | 19.6 MiB |

The 0-byte rows were also measured in a run at 15:28 the same day. Between
the two, CPU time per packet at unlimited load repeated within 2 ns and
forwarded packets within 1.3%.

At 66 and 128 bytes Zig used less CPU per packet than C and Rust, or the
same, except in one cell: 0 bytes, shared UMEM, unlimited, 127 ns against
Rust's 125. At the MTU it used 5-8% more with separate UMEMs and 7-10% more
with a shared one. The difference is SHA-256, which at 1448 bytes is 24 blocks per
packet. A microbenchmark outside the repository, 200,000 hashes of 22 blocks
on CPU 5, measured 118.1 TSC ticks per block for `std.crypto` `Sha256` and
105.3 for RustCrypto's `sha2` 0.10.9 as relay-rs builds it. Over 24 blocks
that is about 96 ns, against the 91 ns between `zig_afxdp_su` and
`rs_afxdp_su`. About half the per-block difference is std storing the state
after each block and loading it for the next: the same round code with the
state held in registers across blocks measured 111.9.

## Testing

`make -C relay-zig test` runs the unit tests without root. They cover the
checksums at every length, frame construction against the bytes
`internal/ether` writes, frame parsing, the HMAC against a packet signed by
Go and a long-key tag from `crypto/hmac`, the key decoder against
`internal/key`'s cases, flag parsing, and the neighbour table parser.
`make acceptance` runs the built binary across the rig with the shared
conformance suite.
