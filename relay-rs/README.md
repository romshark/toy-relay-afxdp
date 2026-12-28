# rs_afxdp

This directory implements `cmd/go_afxdp` in Rust. It uses the same packet
format, XDP program, UMEM and ring geometry, flags, frame rules, and deployment
settings.

The implementation uses aya for eBPF loading, rustix for syscalls, and
RustCrypto for HMAC-SHA256. It does not require libbpf, libelf, or libcrypto.

## Build

```sh
make -C relay-rs
make -C relay-rs test
make -C relay-rs lint
```

Rust 1.88 or later is required. The release profile enables fat LTO, one
codegen unit, and `target-cpu=native`. When invoked under `sudo`, the
Makefile runs Cargo as the invoking user to keep Cargo and rustup caches out of
root ownership.

## Compile-time SHA feature

The build explicitly disables the compile-time `sha` target feature:

```text
-C target-cpu=native -C target-feature=-sha
```

RustCrypto then selects its SHA-NI backend with a runtime CPUID check. On this
rig, enabling the target feature selects a slower backend:

| rustflags | CPU time per 66-byte packet |
| --- | --- |
| `-C target-cpu=native` | 4171 ns |
| `-C target-cpu=native -C target-feature=-sha` | 140 ns |
| `-C target-cpu=x86-64-v3` | 139 ns |

The slow build spends 99% of its cycles in `Verifier::verify`. The
`sha256rnds2` instruction exists in both binaries; the flag changes which
backend reaches it.

## Shared UMEM

The transmit socket binds over the receive socket's UMEM.
The relay rewrites headers before the received payload and submits the same
frame to the egress NIC. Transmit completions return to the ingress fill ring.

`SharedTx` represents the second socket separately. It owns transmit,
completion, and required fill rings, but it does not own or map the UMEM.
Frame access and TX metadata writes remain with the receiving `Socket`.

The top-level [README](../README.md#af_xdp-implementations) has the measured
difference from one UMEM per socket.

## Unsafe boundary

The crate denies `unsafe_code` except in `src/xsk/ring.rs`. That module has
two unsafe conversions:

| Function | Conversion | Purpose |
| --- | --- | --- |
| `RingMap::word32` | mapped address to `AtomicU32` | producer, consumer, and flags words |
| `RingMap::words` | mapped address to an atomic slice | ring slots |

The kernel and process access ring memory concurrently. Atomics express that
shared access, but creating atomic references from a kernel-provided mapping
requires unsafe pointer conversion. `RingMap::new` checks once, with
overflow-checked arithmetic, that every index word and the slot array lie
inside the mapping and are aligned for their types; both conversions rely on
those checks. All per-packet ring operations use safe code.

Other operations use safe wrappers:

- memmap2 owns the mappings and the UMEM. The UMEM is the one place the
  accounting above does not reach: the NIC writes received frames into it by
  DMA while the relay holds slices of it. That is sound because a slice only
  covers a frame the relay owns at that moment, one taken from the RX ring
  and neither submitted nor returned to the fill ring. The ring code keeps that discipline; the types do not express
  it.
- rustix provides AF_XDP socket options, bind, poll, send, and CPU affinity.
- aya loads, attaches, and updates the XDP programs.
- RSS steering runs `ethtool -X`, avoiding a local ioctl wrapper.

Dependencies contain their own audited unsafe code for mmap, syscalls, eBPF,
and SHA-NI intrinsics.

## Implementation differences

- The 16-byte tag comparison uses two `u64` XOR operations and one OR. It has
  no branch on tag bytes.
- The egress `XDP_PASS` program is the committed
  [bpf/xdp_pass.o](bpf/xdp_pass.o), built from
  [bpf/xdp_pass.c](bpf/xdp_pass.c). aya loads ELF objects.
- aya parses the kernel BTF before `btf(None)` discards it. Freed small
  allocations remain in glibc's heap, accounting for about 20 MiB more
  resident memory than the C relay.
- Clap expects double-dash long options. The argument adapter promotes Go-style
  single-dash long options before parsing.
- CPU time comes from `/proc/self/stat`. `-cpuprofile` is accepted and
  ignored because this relay has no CPU profiler.

## Results

The dated session in the top-level [README](../README.md#results), each relay
in its registry deployment; 0-byte payloads (66-byte frames) measured twice, the
rest once. Each cell is loss where the load is below saturation, forwarded
packets per second at unlimited load, and CPU time per forwarded packet:

| Payload | Offered | `go_afxdp_zc` | `c_afxdp_zc` | `rs_afxdp_zc` |
| --- | --- | --- | --- | --- |
| 0 B | 3400 Mbit/s, 4.72-4.73 Mpps | 0.09-0.15% loss, 195-196 ns | 0.03-0.08%, 140-155 ns | 0.03-0.04%, 136-137 ns |
| 0 B | unlimited, 14.1-14.4 Mpps | 5.35-5.36 Mpps, 183-184 ns | 7.70-7.71 Mpps, 128 ns | 7.87-8.04 Mpps, 123 ns |
| 62 B | 3400 Mbit/s, 2.78-2.80 Mpps | 0.15%, 255 ns | 0.27%, 174 ns | 0.08%, 165 ns |
| 62 B | unlimited, 12.6 Mpps | 4.35 Mpps, 226 ns | 6.11 Mpps, 157 ns | 6.32 Mpps, 149 ns |
| 1448 B | 12 Gbit/s, 975-976 kpps | 0.00%, 974 ns | 0.00%, 918 ns | 0.00%, 919 ns |
| 1448 B | unlimited, 2.03 Mpps | 1.06 Mpps, 940 ns | 1.12 Mpps, 886 ns | 1.15 Mpps, 867 ns |
| Resident set | | 23.4 MiB | 20.4-20.5 MiB | 48.7-48.8 MiB |

At unlimited load Rust used 4% less CPU per packet than C at 66-byte frames,
5% less at 128 bytes and 2% less at the MTU. The 128-byte and MTU rows were
measured once.

## Testing

`make -C relay-rs test` runs unit tests without root. Tests cover frame
construction, checksums, HMAC vectors, neighbor and netlink parsing, embedded
BPF objects, and ring index wraparound. `make acceptance` runs the built
binary across the rig with the shared conformance suite.
