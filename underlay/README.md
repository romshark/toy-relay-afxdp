# Vendored from the SCION router

This directory is a copy of the AF_XDP underlay from
[scionproto/scion#4892](https://github.com/scionproto/scion/pull/4892),
`private/underlay/`. It's **their code, not ours**: Apache-2.0, Copyright
SCION Association, headers intact.

It's vendored rather than reimplemented on purpose. The talk is about this
package; a parallel reimplementation would only raise the question of whether
the thing being demonstrated is the thing that ships.

## What was taken

| Here | Upstream |
| --- | --- |
| `afxdp/afxdp.go` | `private/underlay/afxdp/afxdp.go` |
| `afxdp/netdev.go` | `private/underlay/afxdp/netdev.go` |
| `afxdp/netdev_test.go` | `private/underlay/afxdp/netdev_test.go` |
| `ebpf/portfilter.go` | `private/underlay/ebpf/portfilter.go` |
| `ebpf/sockfilter.c` | `private/underlay/ebpf/sockfilter.c` |
| `ebpf/sockfilter_bpfel.go`, `.o` | `bpf2go` output, embedded by the package |
| `ebpf/bpf_helpers.h`, `bpf_helper_defs.h` | needed only to rebuild the `.o` |
| `ebpf/drop_reasons_test.go` | `private/underlay/ebpf/drop_reasons_test.go` |

## Deliberate omissions

`ebpf/portfilter_test.go` and `port_filter_test_cap.sh` were left out. They are
good tests, but they drive the XDP program through `AF_PACKET` and pull in
`gopacket` (three packages) plus `vishvananda/netlink` for a talk repository
that otherwise has four dependencies. The eBPF program itself is unmodified, so
those tests still apply upstream.

## Local modifications

The files carry no inline change markers. `git log -- underlay/` contains the
diffs, and `afxdp/MODIFICATIONS.md` records the local policy.

## Import path

`github.com/scionproto/scion/private/underlay/ebpf` was rewritten to
`github.com/romshark/toy-relay-afxdp/underlay/ebpf`. That is the only mechanical edit.

## Regenerating the eBPF object

`ebpf/sockfilter_bpfel.go` and `ebpf/sockfilter_bpfel.o` are `bpf2go`
output, and the package embeds the `.o`. After a change to `sockfilter.c`,
regenerate both from `underlay/ebpf/` with the `bpf2go` of the cilium/ebpf
version in `go.mod` and clang with the BPF target:

```sh
cd underlay/ebpf
GOPACKAGE=ebpf go run github.com/cilium/ebpf/cmd/bpf2go \
    -tags linux -type addrPort sockfilter sockfilter.c -- -I.
```

The committed object is the one upstream built, and is left as it came. The
command above with clang 18.1.3 and cilium/ebpf v0.22.0 gives a
`sockfilter_bpfel.go` that differs from the committed one only in what the
newer `bpf2go` emits (a block of object-name constants, `any` for
`interface{}`), and an object of 174 instructions against the committed 173:
the same source through a different compiler, so it cannot be checked byte
for byte. `ebpf/README.md` is the licence note for the two helper headers.
