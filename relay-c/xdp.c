#include "relay.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <linux/if_link.h>

/* One libbpf logger for the whole program, so the verifier's opinion of the
 * object reaches stderr if it has one. */
static int quiet_libbpf(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level == LIBBPF_WARN)
		return vfprintf(stderr, fmt, args);
	return 0;
}

static int attach(struct xdp_iface *x, const char *iface, int prog_fd)
{
	x->ifindex = iface_index(iface);
	if (x->ifindex < 0)
		return x->ifindex;
	/* A link rather than a plain attach: the program leaves the device when
	 * the link fd closes, which includes the process dying, so a killed
	 * relay leaves nothing behind. cilium's link.AttachXDP does the same. */
	LIBBPF_OPTS(bpf_link_create_opts, opts);
	x->link_fd = bpf_link_create(prog_fd, x->ifindex, BPF_XDP, &opts);
	if (x->link_fd < 0)
		return x->link_fd;
	return 0;
}

int xdp_attach_filter(struct xdp_iface *x, const char *iface)
{
	libbpf_set_print(quiet_libbpf);
	memset(x, 0, sizeof *x);
	x->link_fd = -1;
	/* The two symbols are the ends of one .incbin block, which cppcheck
	 * cannot see from the declarations alone. */
	/* cppcheck-suppress comparePointers */
	size_t filter_len = (size_t)(sockfilter_bpfel_o_end - sockfilter_bpfel_o);
	x->obj = bpf_object__open_mem(sockfilter_bpfel_o, filter_len, NULL);
	if (!x->obj)
		return -errno;
	int rc = bpf_object__load(x->obj);
	if (rc)
		goto fail;
	struct bpf_program *prog = bpf_object__find_program_by_name(x->obj, "bpf_sock_filter");
	if (!prog) {
		rc = -ENOENT;
		goto fail;
	}
	x->prog_fd = bpf_program__fd(prog);
	x->xsks_map_fd = bpf_object__find_map_fd_by_name(x->obj, "xsks_map");
	x->filter_map_fd = bpf_object__find_map_fd_by_name(x->obj, "sock_map_flt");
	if (x->xsks_map_fd < 0 || x->filter_map_fd < 0) {
		rc = -ENOENT;
		goto fail;
	}
	if ((rc = attach(x, iface, x->prog_fd)))
		goto fail;
	return 0;
fail:
	/* The object owns prog_fd and both map fds, so closing it is the whole
	 * undo. xdp_close does the same and is safe to call after this. */
	bpf_object__close(x->obj);
	x->obj = NULL;
	x->prog_fd = -1;
	x->xsks_map_fd = -1;
	x->filter_map_fd = -1;
	return rc;
}

/* xdp_attach_pass is afxdp.NewTxInterface: two instructions that say XDP_PASS,
 * because mlx5 only opens a queue's AF_XDP rings once the device is in XDP
 * mode. Without a program the failure is a bind that succeeds and a TX ring
 * the driver never drains. */
int xdp_attach_pass(struct xdp_iface *x, const char *iface)
{
	libbpf_set_print(quiet_libbpf);
	memset(x, 0, sizeof *x);
	x->link_fd = -1;
	struct bpf_insn insns[2] = {
		{.code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = XDP_PASS},
		{.code = BPF_JMP | BPF_EXIT},
	};
	x->prog_fd = bpf_prog_load(BPF_PROG_TYPE_XDP, "afxdp_txpass", "GPL", insns, 2, NULL);
	if (x->prog_fd < 0)
		return -errno;
	int rc = attach(x, iface, x->prog_fd);
	if (rc) {
		close(x->prog_fd);
		x->prog_fd = -1;
	}
	return rc;
}

/* xdp_add_addr_port is afxdp.Interface.AddAddrPort: the 20-byte addrPort key
 * of sockfilter.c, which is 16 bytes of address, the port in network order,
 * the address family as 4 or 6, and one byte of padding. */
int xdp_add_addr_port(struct xdp_iface *x, const uint8_t ip[4], uint16_t port)
{
	uint8_t key[20] = {0};
	memcpy(key, ip, 4);
	key[16] = port >> 8;
	key[17] = (uint8_t)port;
	key[18] = 4;
	uint8_t value = 0;
	return bpf_map_update_elem(x->filter_map_fd, key, &value, 0);
}

int xdp_register_xsk(struct xdp_iface *x, uint32_t queue, int fd)
{
	uint32_t v = (uint32_t)fd;
	return bpf_map_update_elem(x->xsks_map_fd, &queue, &v, 0);
}

void xdp_close(struct xdp_iface *x)
{
	if (x->link_fd >= 0) {
		close(x->link_fd);
		x->link_fd = -1;
	}
	if (x->obj) {
		bpf_object__close(x->obj);
		x->obj = NULL;
	} else if (x->prog_fd > 0) {
		close(x->prog_fd);
	}
	x->prog_fd = -1;
}
