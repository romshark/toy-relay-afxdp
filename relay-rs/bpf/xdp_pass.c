/* The egress device's XDP program: two instructions that say XDP_PASS.
 *
 * mlx5 opens a queue's AF_XDP rings only while the device is in XDP mode, and
 * without a program the failure is a bind that succeeds and a TX ring the
 * driver never drains (see afxdp.NewTxInterface in the Go underlay). The Go
 * relay assembles this program in memory and the C relay hands the two
 * instructions to bpf_prog_load; Rust loads ELF objects, so this one is
 * compiled once and committed next to its source:
 *
 *     clang -target bpf -O2 -c xdp_pass.c -o xdp_pass.o
 *
 * It uses no helpers, so the GPL license string is a formality, kept so the
 * object is the same shape as sockfilter_bpfel.o. */
#define SEC(name) __attribute__((section(name), used))

struct xdp_md;

SEC("xdp")
int afxdp_txpass(struct xdp_md *ctx)
{
	/* XDP_PASS */
	return 2;
}

char __license[] SEC("license") = "GPL";
