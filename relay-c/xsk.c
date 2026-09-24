#include "relay.h"

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <linux/if_xdp.h>
#include <linux/mman.h>

#ifndef MAP_HUGE_2MB
#define MAP_HUGE_2MB (21 << MAP_HUGE_SHIFT)
#endif

/* The mirror of underlay/afxdp/afxdp.go: same defaults, same ring geometry,
 * same fallbacks, same 16 bytes of TX metadata headroom. */

enum {
	DEFAULT_NUM_FRAMES = 4096,
	DEFAULT_FRAME_SIZE = 2048,
	DEFAULT_RING = 2048,
	DEFAULT_BATCH = 64,
	TX_MD_LEN = 16,
};

static inline uint32_t load_acq(uint32_t *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
static inline void store_rel(uint32_t *p, uint32_t v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }

static int ring_map(struct xsk *s, struct ring *r, const struct xdp_ring_offset *off,
		    uint32_t size, size_t desc_size, off_t pgoff, bool is_tx)
{
	size_t len = off->desc + (size_t)size * desc_size;
	void *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, s->fd, pgoff);
	if (m == MAP_FAILED)
		return -errno;
	s->maps[s->nmaps].base = m;
	s->maps[s->nmaps].len = len;
	s->nmaps++;
	r->prod = (uint32_t *)((char *)m + off->producer);
	r->cons = (uint32_t *)((char *)m + off->consumer);
	r->flags = (uint32_t *)((char *)m + off->flags);
	r->desc = (char *)m + off->desc;
	r->size = size;
	r->mask = size - 1;
	r->cached_prod = 0;
	/* A transmit ring starts with every slot free: cached_cons is what
	 * reserve_tx measures free space against, so it starts at size. */
	r->cached_cons = is_tx ? size : 0;
	return 0;
}

/* fail undoes whatever xsk_open has built so far and returns rc. xsk_close is
 * written to take a half-built socket: an fd of -1, a NULL umem, ring mappings
 * that go with the fd. It is the C shape of Go's Open, which defers the same thing. */
static int fail(struct xsk *s, int rc)
{
	xsk_close(s);
	return rc;
}

/* fill_initial publishes frames [0, rx_size) to the fill ring, once. The
 * TX freelist holds the rest, so no frame is in both. */
static void fill_initial(struct xsk *s)
{
	uint64_t *addrs = s->fq.desc;
	for (uint32_t i = 0; i < s->rx_size; i++)
		addrs[(s->fq.cached_prod + i) & s->fq.mask] = (uint64_t)i * s->frame_size;
	s->fq.cached_prod += s->rx_size;
	store_rel(s->fq.prod, s->fq.cached_prod);
}

int xsk_open(struct xsk *s, struct xsk_config c, struct xdp_iface *x)
{
	memset(s, 0, sizeof *s);
	s->fd = -1;
	if (!c.num_frames) c.num_frames = DEFAULT_NUM_FRAMES;
	if (!c.frame_size) c.frame_size = DEFAULT_FRAME_SIZE;
	if (c.tx_only) c.rx_size = 0;
	else if (!c.rx_size) c.rx_size = DEFAULT_RING;
	if (!c.tx_size) c.tx_size = DEFAULT_RING;
	if (!c.cq_size) c.cq_size = DEFAULT_RING;
	if (!c.batch) c.batch = DEFAULT_BATCH;
	if (c.batch > 256) c.batch = 256;
	if (c.frame_size > (uint32_t)sysconf(_SC_PAGESIZE))
		return -EINVAL;
	if (c.num_frames < c.tx_size + c.rx_size)
		return -EINVAL;
	s->frame_size = c.frame_size;
	s->num_frames = c.num_frames;
	s->rx_size = c.rx_size;
	s->batch = c.batch;

	s->fd = socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0);
	if (s->fd < 0)
		return -errno;

	/* UMEM: huge pages if the machine has them to give, so the TLB is not
	 * the thing being measured; ordinary pages otherwise. */
	s->umem_len = (size_t)c.num_frames * c.frame_size;
	s->umem = mmap(NULL, s->umem_len, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | MAP_HUGE_2MB, -1, 0);
	if (s->umem == MAP_FAILED) {
		s->umem = mmap(NULL, s->umem_len, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
		if (s->umem == MAP_FAILED) {
			s->umem = NULL;
			return fail(s, -errno);
		}
	}

	/* Register with TX metadata headroom; a kernel that does not know the
	 * flag refuses, and the socket then lives without offload. */
	struct xdp_umem_reg reg = {
		.addr = (uint64_t)(uintptr_t)s->umem,
		.len = s->umem_len,
		.chunk_size = c.frame_size,
		.headroom = 0,
		.flags = XDP_UMEM_TX_METADATA_LEN,
		.tx_metadata_len = TX_MD_LEN,
	};
	bool has_md = true;
	if (setsockopt(s->fd, SOL_XDP, XDP_UMEM_REG, &reg, sizeof reg) < 0) {
		reg.flags = 0;
		reg.tx_metadata_len = 0;
		has_md = false;
		if (setsockopt(s->fd, SOL_XDP, XDP_UMEM_REG, &reg, sizeof reg) < 0)
			return fail(s, -errno);
	}
	s->tx_md_len = has_md ? TX_MD_LEN : 0;

	/* A UMEM-owning socket must register a fill and a completion ring even
	 * to transmit only; the TX-only socket's fill ring is never populated. */
	uint32_t fill = c.tx_only ? c.cq_size : c.rx_size;
	if (setsockopt(s->fd, SOL_XDP, XDP_UMEM_FILL_RING, &fill, sizeof fill) < 0 ||
	    setsockopt(s->fd, SOL_XDP, XDP_UMEM_COMPLETION_RING, &c.cq_size, sizeof c.cq_size) < 0 ||
	    setsockopt(s->fd, SOL_XDP, XDP_TX_RING, &c.tx_size, sizeof c.tx_size) < 0)
		return fail(s, -errno);
	if (!c.tx_only && setsockopt(s->fd, SOL_XDP, XDP_RX_RING, &c.rx_size, sizeof c.rx_size) < 0)
		return fail(s, -errno);

	struct xdp_mmap_offsets off;
	socklen_t optlen = sizeof off;
	if (getsockopt(s->fd, SOL_XDP, XDP_MMAP_OFFSETS, &off, &optlen) < 0)
		return fail(s, -errno);
	int rc;
	if ((rc = ring_map(s, &s->tx, &off.tx, c.tx_size, sizeof(struct xdp_desc), XDP_PGOFF_TX_RING, true)))
		return fail(s, rc);
	if (!c.tx_only &&
	    (rc = ring_map(s, &s->rx, &off.rx, c.rx_size, sizeof(struct xdp_desc), XDP_PGOFF_RX_RING, false)))
		return fail(s, rc);
	if ((rc = ring_map(s, &s->fq, &off.fr, fill, sizeof(uint64_t), XDP_UMEM_PGOFF_FILL_RING, false)))
		return fail(s, rc);
	if ((rc = ring_map(s, &s->cq, &off.cr, c.cq_size, sizeof(uint64_t), XDP_UMEM_PGOFF_COMPLETION_RING, false)))
		return fail(s, rc);
	if (!c.tx_only)
		fill_initial(s);

	/* Zero-copy with need-wakeup, falling back to copy mode on the errnos
	 * drivers use to decline; mlx5 says EINVAL. */
	struct sockaddr_xdp sa = {
		.sxdp_family = AF_XDP,
		.sxdp_ifindex = (uint32_t)x->ifindex,
		.sxdp_queue_id = c.queue,
		.sxdp_flags = (c.prefer_zerocopy ? XDP_ZEROCOPY : XDP_COPY) | XDP_USE_NEED_WAKEUP,
	};
	s->zerocopy = c.prefer_zerocopy;
	if (bind(s->fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
		/* The first arm and the last return the same thing for different reasons:
		 * asked not to fall back, and an error there is no fallback for.
		 * Merging them would hide which is which. */
		/* NOLINTNEXTLINE(bugprone-branch-clone) */
		if (s->zerocopy && c.no_fallback) {
			return fail(s, -errno);
		} else if (s->zerocopy && (errno == EPROTONOSUPPORT || errno == EOPNOTSUPP || errno == EINVAL)) {
			sa.sxdp_flags = XDP_COPY | XDP_USE_NEED_WAKEUP;
			s->zerocopy = false;
			if (bind(s->fd, (struct sockaddr *)&sa, sizeof sa) < 0)
				return fail(s, -errno);
		} else {
			return fail(s, -errno);
		}
	}
	if (!c.tx_only && (rc = xdp_register_xsk(x, c.queue, s->fd)))
		return fail(s, rc);

	/* The TX freelist: every frame the receive ring does not own. */
	s->free_frames = malloc((size_t)(c.num_frames - c.rx_size) * sizeof(uint64_t));
	if (!s->free_frames)
		return fail(s, -ENOMEM);
	for (uint32_t i = c.rx_size; i < c.num_frames; i++)
		s->free_frames[s->nfree++] = (uint64_t)i * c.frame_size;

	/* Offload needs the headroom, zero-copy, and a device that says so. */
	bool dev_csum = false;
	if (has_md && netdev_tx_checksum(x->ifindex, &dev_csum))
		dev_csum = false;
	s->csum_offload = has_md && s->zerocopy && dev_csum;
	return 0;
}

int xsk_open_shared(struct xsk *s, struct xsk_config c, struct xdp_iface *x, struct xsk *owner)
{
	if (!c.tx_only || !owner || owner->fd < 0 || !owner->umem)
		return -EINVAL;
	memset(s, 0, sizeof *s);
	s->fd = -1;
	c.num_frames = owner->num_frames;
	c.frame_size = owner->frame_size;
	c.rx_size = 0;
	if (!c.tx_size) c.tx_size = DEFAULT_RING;
	if (!c.cq_size) c.cq_size = DEFAULT_RING;
	if (!c.batch) c.batch = DEFAULT_BATCH;
	if (c.batch > 256) c.batch = 256;
	s->frame_size = c.frame_size;
	s->num_frames = c.num_frames;
	s->batch = c.batch;
	s->shared = true;
	/* The umem is owner's: the same bytes, not a second mapping, and not
	 * this socket's to unmap. */
	s->umem = owner->umem;
	s->umem_len = owner->umem_len;
	s->tx_md_len = owner->tx_md_len;

	s->fd = socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0);
	if (s->fd < 0)
		return -errno;

	/* No XDP_UMEM_REG: the umem is registered, by owner. Its own fill and
	 * completion rings, which the kernel requires of every device and queue
	 * a umem is shared with, and a transmit ring. */
	if (setsockopt(s->fd, SOL_XDP, XDP_UMEM_FILL_RING, &c.cq_size, sizeof c.cq_size) < 0 ||
	    setsockopt(s->fd, SOL_XDP, XDP_UMEM_COMPLETION_RING, &c.cq_size, sizeof c.cq_size) < 0 ||
	    setsockopt(s->fd, SOL_XDP, XDP_TX_RING, &c.tx_size, sizeof c.tx_size) < 0)
		return fail(s, -errno);

	struct xdp_mmap_offsets off;
	socklen_t optlen = sizeof off;
	if (getsockopt(s->fd, SOL_XDP, XDP_MMAP_OFFSETS, &off, &optlen) < 0)
		return fail(s, -errno);
	int rc;
	if ((rc = ring_map(s, &s->tx, &off.tx, c.tx_size, sizeof(struct xdp_desc), XDP_PGOFF_TX_RING, true)))
		return fail(s, rc);
	if ((rc = ring_map(s, &s->fq, &off.fr, c.cq_size, sizeof(uint64_t), XDP_UMEM_PGOFF_FILL_RING, false)))
		return fail(s, rc);
	if ((rc = ring_map(s, &s->cq, &off.cr, c.cq_size, sizeof(uint64_t), XDP_UMEM_PGOFF_COMPLETION_RING, false)))
		return fail(s, rc);

	/* The share itself. No XDP_ZEROCOPY, XDP_COPY or XDP_USE_NEED_WAKEUP:
	 * the kernel refuses them on a shared bind and applies owner's. */
	struct sockaddr_xdp sa = {
		.sxdp_family = AF_XDP,
		.sxdp_flags = XDP_SHARED_UMEM,
		.sxdp_ifindex = (uint32_t)x->ifindex,
		.sxdp_queue_id = c.queue,
		.sxdp_shared_umem_fd = (uint32_t)owner->fd,
	};
	if (bind(s->fd, (struct sockaddr *)&sa, sizeof sa) < 0)
		return fail(s, -errno);

	/* The mode was inherited; ask which one rather than assume. */
	int opts = 0;
	optlen = sizeof opts;
	if (getsockopt(s->fd, SOL_XDP, XDP_OPTIONS, &opts, &optlen) < 0)
		return fail(s, -errno);
	s->zerocopy = (opts & XDP_OPTIONS_ZEROCOPY) != 0;

	/* No freelist of its own, since frames come from owner, but xsk_submit
	 * reclaims into one when the transmit ring is full, and xsk_completed
	 * hands those back, so the room has to be there. */
	s->free_frames = malloc((size_t)c.num_frames * sizeof(uint64_t));
	if (!s->free_frames)
		return fail(s, -ENOMEM);

	bool dev_csum = false;
	if (s->tx_md_len && netdev_tx_checksum(x->ifindex, &dev_csum))
		dev_csum = false;
	s->csum_offload = s->tx_md_len && s->zerocopy && dev_csum;
	return 0;
}

uint32_t xsk_completed(struct xsk *s, uint64_t *out, uint32_t max)
{
	uint32_t n = 0;
	while (n < max && s->nfree > 0)
		out[n++] = s->free_frames[--s->nfree];
	struct ring *r = &s->cq;
	uint32_t entries = r->cached_prod - r->cached_cons;
	if (entries == 0) {
		r->cached_prod = load_acq(r->prod);
		entries = r->cached_prod - r->cached_cons;
	}
	if (entries > max - n)
		entries = max - n;
	const uint64_t *addrs = r->desc;
	uint64_t base_mask = ~(uint64_t)(s->frame_size - 1);
	for (uint32_t i = 0; i < entries; i++) {
		out[n++] = addrs[r->cached_cons & r->mask] & base_mask;
		r->cached_cons++;
	}
	if (entries)
		store_rel(r->cons, r->cached_cons);
	return n;
}

void xsk_release_addrs(struct xsk *s, const uint64_t *addrs, uint32_t n)
{
	uint64_t *slots = s->fq.desc;
	for (uint32_t i = 0; i < n; i++)
		slots[(s->fq.cached_prod + i) & s->fq.mask] = addrs[i];
	s->fq.cached_prod += n;
	store_rel(s->fq.prod, s->fq.cached_prod);
}

void xsk_close(struct xsk *s)
{
	if (s->fd >= 0) {
		close(s->fd);
		s->fd = -1;
	}
	if (s->umem && !s->shared) {
		munmap(s->umem, s->umem_len);
	}
	s->umem = NULL;
	for (int i = 0; i < s->nmaps; i++)
		munmap(s->maps[i].base, s->maps[i].len);
	s->nmaps = 0;
	free(s->free_frames);
	s->free_frames = NULL;
}

int xsk_wait(struct xsk *s, int timeout_ms)
{
	struct pollfd p = {.fd = s->fd, .events = POLLIN};
	int rc = poll(&p, 1, timeout_ms);
	if (rc < 0 && errno != EINTR)
		return -errno;
	return 0;
}

uint32_t xsk_recv(struct xsk *s, struct xsk_desc *out, uint32_t n)
{
	struct ring *r = &s->rx;
	uint32_t avail = r->cached_prod - r->cached_cons;
	if (avail == 0) {
		r->cached_prod = load_acq(r->prod);
		avail = r->cached_prod - r->cached_cons;
		if (avail == 0)
			return 0;
	}
	if (avail > n)
		avail = n;
	const struct xdp_desc *descs = r->desc;
	for (uint32_t i = 0; i < avail; i++) {
		const struct xdp_desc *d = &descs[r->cached_cons & r->mask];
		out[i].addr = d->addr;
		out[i].len = d->len;
		r->cached_cons++;
	}
	store_rel(r->cons, r->cached_cons);
	return avail;
}

void xsk_release(struct xsk *s, const struct xsk_desc *d, uint32_t n)
{
	uint64_t *addrs = s->fq.desc;
	for (uint32_t i = 0; i < n; i++)
		addrs[(s->fq.cached_prod + i) & s->fq.mask] = d[i].addr;
	s->fq.cached_prod += n;
	store_rel(s->fq.prod, s->fq.cached_prod);
}

static uint32_t xsk_poll_completions(struct xsk *s, uint32_t max)
{
	struct ring *r = &s->cq;
	uint32_t entries = r->cached_prod - r->cached_cons;
	if (entries == 0) {
		r->cached_prod = load_acq(r->prod);
		entries = r->cached_prod - r->cached_cons;
	}
	if (entries > max)
		entries = max;
	const uint64_t *addrs = r->desc;
	/* Back to the frame's base: the kernel completes the address it was given,
	 * which points past the metadata headroom, and frames are
	 * aligned chunks, so the low bits are the offset. */
	uint64_t base_mask = ~(uint64_t)(s->frame_size - 1);
	for (uint32_t i = 0; i < entries; i++) {
		s->free_frames[s->nfree++] = addrs[r->cached_cons & r->mask] & base_mask;
		r->cached_cons++;
	}
	if (entries)
		store_rel(r->cons, r->cached_cons);
	return entries;
}

uint64_t xsk_next_frame(struct xsk *s)
{
	if (s->nfree == 0) {
		xsk_poll_completions(s, s->batch);
		if (s->nfree == 0)
			return UINT64_MAX;
	}
	return s->free_frames[--s->nfree];
}

static int kick(struct xsk *s)
{
	if (sendto(s->fd, NULL, 0, MSG_DONTWAIT, NULL, 0) < 0 &&
	    errno != EAGAIN && errno != EBUSY && errno != ENOBUFS)
		return -errno;
	return 0;
}

static uint32_t reserve_tx(struct ring *r, uint32_t n, uint32_t *idx)
{
	if (r->cached_cons - r->cached_prod < n) {
		r->cached_cons = load_acq(r->cons) + r->size;
		if (r->cached_cons - r->cached_prod < n)
			return 0;
	}
	*idx = r->cached_prod;
	r->cached_prod += n;
	return n;
}

int xsk_submit(struct xsk *s, const uint64_t *addrs, const uint32_t *lens, uint32_t n,
	       bool offload, uint16_t csum_start, uint16_t csum_offset)
{
	uint32_t idx;
	while (reserve_tx(&s->tx, n, &idx) == 0) {
		/* Publish what is reserved before waiting on it, or the kernel
		 * has nothing to complete and this spins forever. */
		store_rel(s->tx.prod, s->tx.cached_prod);
		if (xsk_poll_completions(s, s->batch) == 0) {
			int rc = kick(s);
			if (rc)
				return rc;
		}
	}
	struct xdp_desc *descs = s->tx.desc;
	for (uint32_t i = 0; i < n; i++) {
		if (offload) {
			/* In the frame's own headroom, immediately before the packet:
			 * memory the caller has just written next to. Copied, not
			 * stored through a cast: in the shared-UMEM path the address
			 * moves with the received IP header length in steps of 4, and
			 * flags is a __u64. */
			struct xsk_tx_metadata md = {
				.flags = XDP_TXMD_FLAGS_CHECKSUM,
				.request = {.csum_start = csum_start, .csum_offset = csum_offset},
			};
			memcpy(s->umem + addrs[i], &md, sizeof md);
		}
		struct xdp_desc *d = &descs[(idx + i) & s->tx.mask];
		d->addr = addrs[i] + s->tx_md_len;
		d->len = lens[i];
		d->options = offload ? XDP_TX_METADATA : 0;
	}
	return 0;
}

int xsk_flush_tx(struct xsk *s)
{
	store_rel(s->tx.prod, s->tx.cached_prod);
	/* With XDP_USE_NEED_WAKEUP the kernel says when it needs the doorbell,
	 * and a relay that is keeping the NIC busy is rarely asked. */
	if (load_acq(s->tx.flags) & XDP_RING_NEED_WAKEUP)
		return kick(s);
	return 0;
}

int xsk_get_stats(struct xsk *s, struct xsk_stats *st)
{
	struct xdp_statistics x;
	socklen_t len = sizeof x;
	if (getsockopt(s->fd, SOL_XDP, XDP_STATISTICS, &x, &len) < 0)
		return -errno;
	st->rx_dropped = x.rx_dropped;
	st->rx_invalid_descs = x.rx_invalid_descs;
	st->tx_invalid_descs = x.tx_invalid_descs;
	st->rx_ring_full = x.rx_ring_full;
	st->rx_fill_ring_empty_descs = x.rx_fill_ring_empty_descs;
	st->tx_ring_empty_descs = x.tx_ring_empty_descs;
	return 0;
}
