/* c_afxdp mirrors cmd/go_afxdp in C: the same packet format, XDP
 * program, UMEM geometry, flags, and deployment settings. */
#ifndef RELAY_H
#define RELAY_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>

/* The checked-datagram format, mirroring wire/wire.go. */
enum {
	WIRE_MAC_LEN = 16,
	WIRE_HEADER_LEN = 24,
	WIRE_VERSION = 1,
	WIRE_MAX_PACKET = 1472,
	WIRE_OFF_DST_IP = 16,
	WIRE_OFF_DST_PORT = 20,
	WIRE_OFF_VERSION = 22,
	WIRE_OFF_RESERVED = 23,
};

/* wire_check applies wire.ParseHeader's rules in its order: too short, too
 * long, then the version and the reserved byte. It does not check the MAC.
 * The two results that are not WIRE_OK are the relay's two counters, so a
 * packet that breaks two rules lands in the same bucket as in Go. */
enum wire_check { WIRE_OK, WIRE_MALFORMED, WIRE_OVERSIZE };
static inline enum wire_check wire_check(const uint8_t *pkt, size_t len)
{
	if (len < WIRE_HEADER_LEN)
		return WIRE_MALFORMED;
	if (len > WIRE_MAX_PACKET)
		return WIRE_OVERSIZE;
	if (pkt[WIRE_OFF_VERSION] != WIRE_VERSION || pkt[WIRE_OFF_RESERVED] != 0)
		return WIRE_MALFORMED;
	return WIRE_OK;
}

/* verifier is an HMAC-SHA256 engine with the key already absorbed: the inner
 * and outer states are computed once, and a packet costs two context copies
 * and one pass over its bytes. It is what Go's hmac.New + Reset amounts to. */
struct verifier;
struct verifier *verifier_new(const uint8_t *key, size_t keylen);
/* verifier_ok reports whether pkt[0:16] is the MAC of pkt[16:len], in constant time.
 * len must be at least WIRE_HEADER_LEN. */
bool verifier_ok(struct verifier *v, const uint8_t *pkt, size_t len);
int hex_decode(const char *hex, uint8_t **out, size_t *outlen);

/* The underlay headers, mirroring internal/ether/ether.go. */
enum {
	ETH_LEN = 14,
	IP_LEN = 20,
	UDP_LEN = 8,
	ETHER_HEADER_LEN = ETH_LEN + IP_LEN + UDP_LEN,
	ETHER_MAX_FRAME = ETHER_HEADER_LEN + WIRE_MAX_PACKET,
	CSUM_START = ETH_LEN + IP_LEN,
	CSUM_OFFSET = 6,
};

/* ether_parse returns the checked datagram from an unfragmented IPv4 UDP
 * frame addressed to ip:port. Dataplanes validate the wire header separately.
 * Like ether.Parse, it verifies neither the IP nor the UDP checksum; the Go
 * doc comment says why and what it means for the socket relays. */
const uint8_t *ether_parse(const uint8_t *frame, size_t len, const uint8_t ip[4],
			   uint16_t port, size_t *pktlen);

/* builder writes egress frames from a template, like ether.Builder. */
struct builder {
	uint8_t template[ETHER_HEADER_LEN];
	uint8_t src_ip[4];
	uint16_t src_port;
	uint16_t id;
	bool csum;
};
void builder_init(struct builder *b, const uint8_t src_mac[6], const uint8_t dst_mac[6],
		  const uint8_t src_ip[4], uint16_t src_port, uint8_t ttl, bool csum);
/* builder_layout writes everything around a payload of paylen bytes to dst and
 * returns the frame length; the payload goes at out + ETHER_HEADER_LEN. */
size_t builder_layout(struct builder *b, uint8_t *out, const uint8_t dst_ip[4],
		      uint16_t dst_port, size_t paylen);
/* builder_finish_offload seeds the UDP checksum with the pseudo-header sum,
 * for a NIC that will finish it: the CHECKSUM_PARTIAL contract. */
void builder_finish_offload(struct builder *b, uint8_t *frame, size_t n);
/* builder_finish_sum completes the UDP checksum from the payload's folded
 * ones-complement sum, as returned by csum_copy. */
void builder_finish_sum(struct builder *b, uint8_t *frame, size_t n, uint32_t paysum);
/* csum_copy copies n bytes and returns their folded ones-complement sum: the
 * one walk over the payload, doing both jobs. */
uint32_t csum_copy(uint8_t *dst, const uint8_t *src, size_t n);
/* csum_sum is csum_copy without the copy, for a payload that does not move. */
uint32_t csum_sum(const uint8_t *src, size_t n);

/* The netdev helpers, in net.c. */
int iface_index(const char *name);
int iface_mac(const char *name, uint8_t mac[6]);
/* next_hop finds the MAC to forward to: the one neighbour on iface, or the one
 * at want if want is not NULL. Fills ip_out with its dotted address. */
int next_hop(const char *iface, const char *want, uint8_t mac[6], char ip_out[64]);
/* next_hop_scan is next_hop over an already-open neighbour table, which is
 * what makes the parser testable without /proc. relay-rs splits it the same
 * way, as pick_neighbour. */
int next_hop_scan(FILE *f, const char *iface, const char *want, uint8_t mac[6],
		  char ip_out[64]);
/* rss_collapse directs all RSS traffic to queue 0 and restores the saved table
 * through an atexit handler. It refuses a table that is not the even spread
 * `ethtool -X equal N` writes over the device's N receive rings, as
 * xdprelay.SteerRSS and relay-rs do: that is the one table the other two can
 * put back, and the three have to agree on what they touch. */
int rss_collapse(const char *iface);

/* The option parsers in flags.c, each Go's rule for the same flag. */
/* parse_go_bool is strconv.ParseBool: 1, t, T, TRUE, true, True and their
 * false counterparts, nothing else. */
int parse_go_bool(const char *s, bool *out);
/* parse_go_duration is time.ParseDuration, in seconds: an optional sign, then
 * "0" or numbers with units (ns, us, ms, s, m, h), such as "1m30s". */
int parse_go_duration(const char *s, double *secs);
/* parse_addr_port parses "a.b.c.d:port" as netip.ParseAddrPort does for
 * IPv4: a dotted quad, a colon and a decimal port of digits only, no sign,
 * no space, at most 65535. */
int parse_addr_port(const char *s, uint8_t ip[4], uint16_t *port);
/* netdev_tx_checksum reports whether the kernel advertises AF_XDP TX checksum
 * offload for ifindex, through the netdev generic-netlink family. */
int netdev_tx_checksum(int ifindex, bool *supported);

/* xdp_iface is an interface with an XDP program on it, attached in xdp.c: the
 * sockfilter for ingress, a bare XDP_PASS for egress, because mlx5 opens a
 * queue's AF_XDP rings only in XDP mode (see afxdp.NewTxInterface). Closing
 * the link detaches. */
struct xdp_iface {
	int ifindex;
	int link_fd;
	int prog_fd;
	int xsks_map_fd;
	int filter_map_fd;
	struct bpf_object *obj;
};
int xdp_attach_filter(struct xdp_iface *x, const char *iface);
int xdp_attach_pass(struct xdp_iface *x, const char *iface);
int xdp_add_addr_port(struct xdp_iface *x, const uint8_t ip[4], uint16_t port);
int xdp_register_xsk(struct xdp_iface *x, uint32_t queue, int fd);
void xdp_close(struct xdp_iface *x);

/* One AF_XDP socket, in xsk.c, mirroring underlay/afxdp. */
struct ring {
	uint32_t cached_prod, cached_cons, mask, size;
	uint32_t *prod, *cons, *flags;
	void *desc;
};

struct xsk_desc { uint64_t addr; uint32_t len; };

struct xsk {
	int fd;
	uint8_t *umem;
	size_t umem_len;
	uint32_t frame_size, num_frames, rx_size, batch;
	uint32_t tx_md_len;     /* metadata headroom the kernel accepted, 16 or 0 */
	bool zerocopy, csum_offload;
	/* shared: this socket transmits out of another socket's UMEM, opened by
	 * xsk_open_shared, and so does not own the mapping or hand out frames. */
	bool shared;
	struct ring rx, tx, fq, cq;
	uint64_t *free_frames;  /* TX freelist */
	uint32_t nfree;
	/* Where the four ring mappings are, for xsk_close to unmap. Kept out
	 * of struct ring, whose fields the dataplane reads every batch, so
	 * those stay together. Closing the fd does not unmap them; the
	 * mapping holds its own reference to the socket. */
	struct { void *base; size_t len; } maps[4];
	int nmaps;
};

struct xsk_config {
	uint32_t queue, num_frames, frame_size, rx_size, tx_size, cq_size, batch;
	bool tx_only, prefer_zerocopy;
	/* no_fallback makes a declined zero-copy bind an error, preventing a
	 * zero-copy row from recording copy-mode results. */
	bool no_fallback;
};

/* xsk_open opens, registers and binds a socket. A receiving socket's fill
 * ring holds frames [0, rx_size) before the bind, as afxdp.Open's does, so no
 * frame the XDP program redirects to it finds the ring empty. */
int xsk_open(struct xsk *s, struct xsk_config c, struct xdp_iface *x);
/* xsk_open_shared binds a transmit-only socket over owner's UMEM. It inherits
 * mode and need-wakeup flags and registers per-device fill and completion rings.
 * The caller returns completed frame addresses to owner's fill ring. */
int xsk_open_shared(struct xsk *s, struct xsk_config c, struct xdp_iface *x, struct xsk *owner);
void xsk_close(struct xsk *s);
/* xsk_wait blocks until the socket is readable or timeout_ms passes. */
int xsk_wait(struct xsk *s, int timeout_ms);
/* xsk_recv takes up to n descriptors from the RX ring. */
uint32_t xsk_recv(struct xsk *s, struct xsk_desc *out, uint32_t n);
/* xsk_release returns received frames to the fill ring. */
void xsk_release(struct xsk *s, const struct xsk_desc *d, uint32_t n);
/* xsk_next_frame pops a TX frame; returns its address or UINT64_MAX. The
 * writable bytes start at umem + addr + tx_md_len and run to the frame's end. */
uint64_t xsk_next_frame(struct xsk *s);
/* xsk_submit publishes a batch of frames, with checksum metadata if offload. */
int xsk_submit(struct xsk *s, const uint64_t *addrs, const uint32_t *lens, uint32_t n,
	       bool offload, uint16_t csum_start, uint16_t csum_offset);
/* xsk_flush_tx commits the producer index and kicks the kernel if it asked. */
int xsk_flush_tx(struct xsk *s);
/* xsk_completed returns base addresses completed by a shared TX socket,
 * including frames reclaimed while waiting for TX ring space. */
uint32_t xsk_completed(struct xsk *s, uint64_t *out, uint32_t max);
/* xsk_release_addrs is xsk_release for frames named by address alone. */
void xsk_release_addrs(struct xsk *s, const uint64_t *addrs, uint32_t n);

struct xsk_stats {
	uint64_t rx_dropped, rx_invalid_descs, tx_invalid_descs,
		 rx_ring_full, rx_fill_ring_empty_descs, tx_ring_empty_descs;
};
int xsk_get_stats(struct xsk *s, struct xsk_stats *st);

extern const unsigned char sockfilter_bpfel_o[], sockfilter_bpfel_o_end[];

void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void warnf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
