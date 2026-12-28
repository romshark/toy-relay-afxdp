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

The transmit socket binds over the receive socket's UMEM. The relay rewrites
headers before the received payload and submits the same frame to the egress
NIC. Transmit completions return to the ingress fill ring.

`xsk.Socket.openShared` gives the second socket its own fill and completion
rings, which the kernel requires for each device and queue. It binds with no
mode flag, inherits zero-copy and need-wakeup from the UMEM, and reads
`XDP_OPTIONS` afterwards to learn which mode it got.

The top-level [README](../README.md#af_xdp-implementations) has the measured
difference from one UMEM per socket for Go, C and Rust. For Zig it was 136 ns
and 7.29 Mpps with separate UMEMs against 127 ns and 7.77 Mpps with a shared
one (66-byte frames, unlimited load, one run on 2026-12-15).

## Implementation differences

- `ether.Builder.layout` sums the IP checksum from the values it writes and
  returns the UDP partial sums in a `Laid`, as the Go and Rust builders do.
  The first version read the header back instead. `cmd/perfstat` on the rig
  (2026-12-15, 66-byte frames, unlimited) put 106 cycles per packet in
  `layout` with separate UMEMs and 52 with a shared one, most of it on one
  vector load of bytes just written with 2-byte stores, which store
  forwarding could not serve.
- `forward` writes the TX checksum metadata next to the headers it just wrote,
  and `xsk.Socket.submit` writes only descriptors. Writing the metadata in
  `submit`, a second pass over the frames, stalled on stores.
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

One session of `cmd/run` on the quiet rig, 2026-12-28 18:54 to 18:57, 5 s per
rate, every row in its registry deployment; Xeon w5-2455X, Linux 6.8, 25 GbE
mlx5. It is a later session than the one in the top-level
[README](../README.md#results), which has no Zig row. The C and Rust rows were
measured again here: compare only within this table. The 0-byte rows were
measured twice, the rest once. Each cell is loss where the load is below
saturation, forwarded packets per second at unlimited load, and CPU time per
forwarded packet.

| Payload | Offered | `c_afxdp_zc` | `rs_afxdp_zc` | `zig_afxdp_zc` |
| --- | --- | --- | --- | --- |
| 0 B | 3400 Mbit/s, 4.72-4.73 Mpps | 0.01-0.04%, 140-149 ns | 0.03-0.10%, 137-145 ns | 0.04-0.05%, 145 ns |
| 0 B | unlimited, 14.2-14.4 Mpps | 7.51-7.64 Mpps, 128-129 ns | 7.87-7.95 Mpps, 123-124 ns | 7.77-7.86 Mpps, 125-127 ns |
| 62 B | 3400 Mbit/s, 2.79-2.80 Mpps | 0.08%, 175 ns | 0.01%, 167 ns | 0.00%, 164 ns |
| 62 B | unlimited, 12.6 Mpps | 6.23 Mpps, 157 ns | 6.59 Mpps, 150 ns | 6.68 Mpps, 148 ns |
| 1448 B | 12 Gbit/s, 975-976 kpps | 0.00%, 923 ns | 0.00%, 913 ns | 0.00%, 983 ns |
| 1448 B | unlimited, 2.03 Mpps | 1.13 Mpps, 879 ns | 1.14 Mpps, 873 ns | 1.04 Mpps, 960 ns |
| Peak resident set | | 20.4-20.5 MiB | 39.8-48.8 MiB | 19.5-19.6 MiB |

At unlimited load Zig's CPU cost per packet was between C's and Rust's at 66
bytes and below both at 128 bytes. At the MTU it was 9-10% above both. The
difference is SHA-256, which at 1448 bytes is 24 blocks per packet. A
microbenchmark outside the repository, 200,000 hashes of 22 blocks on CPU 5,
measured 118.1 TSC ticks per block for `std.crypto` `Sha256` and 105.3 for
RustCrypto's `sha2` 0.10.9 as relay-rs builds it. Over 24 blocks that is about
96 ns, against the 87 ns between `zig_afxdp_zc` and `rs_afxdp_zc`. About half
the per-block difference is std storing the state after each block and loading
it for the next: the same round code with the state held in registers across
blocks measured 111.9.

## Testing

`make -C relay-zig test` runs the unit tests without root. They cover the
checksums at every length, frame construction against the bytes
`internal/ether` writes, frame parsing, the HMAC against a packet signed by
Go and a long-key tag from `crypto/hmac`, the key decoder against
`internal/key`'s cases, flag parsing, and the neighbour table parser.
`make acceptance` runs the built binary across the rig with the shared
conformance suite.
