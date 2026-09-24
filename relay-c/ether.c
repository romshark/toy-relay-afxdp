#include "relay.h"

#include <string.h>

static inline uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
/* One two-byte store, not two one-byte stores. builder_finish_sum reads the
 * UDP length and destination port back with two-byte loads, and a load that
 * spans two stores cannot be forwarded from either of them: it waits for both
 * to drain. With byte stores the builder measured 2.1 blocked loads per packet
 * against 0.1 for a builder that reads nothing back, and 4-5 ns more on the
 * software-checksum path (review-c.md, finding 3); the two-byte stores remove
 * both of the loads that spanned them. */
static inline void put16(uint8_t *p, uint16_t v)
{
	uint16_t b = __builtin_bswap16(v);
	__builtin_memcpy(p, &b, 2);
}

const uint8_t *ether_parse(const uint8_t *frame, size_t len, const uint8_t ip[4],
			   uint16_t port, size_t *pktlen)
{
	if (len < ETHER_HEADER_LEN)
		return NULL;
	if (be16(frame + 12) != 0x0800)
		return NULL;
	const uint8_t *hdr = frame + ETH_LEN;
	if (hdr[0] >> 4 != 4)
		return NULL;
	size_t ihl = (size_t)(hdr[0] & 0x0f) * 4;
	if (ihl < IP_LEN || len < ETH_LEN + ihl + UDP_LEN)
		return NULL;
	if (hdr[9] != 17)
		return NULL;
	/* A fragment, first or later, is dropped: forwarding one is how a
	 * frame-level relay disagrees with a socket-level one. */
	if (be16(hdr + 6) & 0x3fff)
		return NULL;
	if (memcmp(hdr + 16, ip, 4) != 0)
		return NULL;
	/* The IP header's length over the frame's: a short frame is padded to
	 * 60 bytes, and the padding is not payload. */
	size_t total = be16(hdr + 2);
	if (total < ihl + UDP_LEN || ETH_LEN + total > len)
		return NULL;
	const uint8_t *udp = frame + ETH_LEN + ihl;
	size_t udplen = total - ihl;
	if (be16(udp + 2) != port)
		return NULL;
	size_t ulen = be16(udp + 4);
	if (ulen < UDP_LEN || ulen > udplen)
		return NULL;
	*pktlen = ulen - UDP_LEN;
	return udp + UDP_LEN;
}

/* checksum is the internet checksum over b, seeded, complemented. */
static uint16_t checksum(const uint8_t *b, size_t n, uint32_t seed)
{
	uint32_t sum = seed;
	for (; n >= 2; n -= 2, b += 2)
		sum += be16(b);
	if (n)
		sum += (uint32_t)b[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

static uint32_t pseudo_header(const uint8_t src[4], const uint8_t dst[4], size_t udplen)
{
	return be16(src) + be16(src + 2) + be16(dst) + be16(dst + 2) + 17 + (uint32_t)udplen;
}

void builder_init(struct builder *b, const uint8_t src_mac[6], const uint8_t dst_mac[6],
		  const uint8_t src_ip[4], uint16_t src_port, uint8_t ttl, bool csum)
{
	memset(b, 0, sizeof *b);
	memcpy(b->src_ip, src_ip, 4);
	b->src_port = src_port;
	b->csum = csum;
	uint8_t *t = b->template;
	memcpy(t, dst_mac, 6);
	memcpy(t + 6, src_mac, 6);
	put16(t + 12, 0x0800);
	uint8_t *ip = t + ETH_LEN;
	/* IPv4, no options, and Don't Fragment. */
	ip[0] = 0x45;
	put16(ip + 6, 0x4000);
	ip[8] = ttl;
	ip[9] = 17;
	memcpy(ip + 12, src_ip, 4);
	put16(t + ETH_LEN + IP_LEN, src_port);
}

size_t builder_layout(struct builder *b, uint8_t *out, const uint8_t dst_ip[4],
		      uint16_t dst_port, size_t paylen)
{
	size_t total = ETHER_HEADER_LEN + paylen;
	memcpy(out, b->template, ETHER_HEADER_LEN);
	uint8_t *ip = out + ETH_LEN;
	put16(ip + 2, (uint16_t)(total - ETH_LEN));
	put16(ip + 4, ++b->id);
	memcpy(ip + 16, dst_ip, 4);
	ip[10] = ip[11] = 0;
	put16(ip + 10, checksum(ip, IP_LEN, 0));
	uint8_t *udp = out + ETH_LEN + IP_LEN;
	put16(udp + 2, dst_port);
	put16(udp + 4, (uint16_t)(UDP_LEN + paylen));
	udp[6] = udp[7] = 0;
	return total;
}

void builder_finish_offload(struct builder *b, uint8_t *frame, size_t n)
{
	if (!b->csum)
		return;
	uint8_t *udp = frame + ETH_LEN + IP_LEN;
	uint32_t sum = pseudo_header(b->src_ip, frame + ETH_LEN + 16, n - ETH_LEN - IP_LEN);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	put16(udp + 6, (uint16_t)sum);
}

void builder_finish_sum(struct builder *b, uint8_t *frame, size_t n, uint32_t paysum)
{
	if (!b->csum)
		return;
	uint8_t *udp = frame + ETH_LEN + IP_LEN;
	uint32_t sum = pseudo_header(b->src_ip, frame + ETH_LEN + 16, n - ETH_LEN - IP_LEN) + paysum;
	uint16_t c = checksum(udp, UDP_LEN, sum);
	put16(udp + 6, c ? c : 0xffff);
}

/* csum_sum is csum_copy without the copy: the same loop, the same answer, for
 * a relay whose payload is already where it has to be. */
uint32_t csum_sum(const uint8_t *src, size_t n)
{
	uint64_t sum = 0, carries = 0;
	size_t i = 0;
	for (; i + 8 <= n; i += 8) {
		uint64_t v;
		memcpy(&v, src + i, 8);
		v = __builtin_bswap64(v);
		uint64_t s = sum + v;
		carries += s < sum;
		sum = s;
	}
	uint64_t s = sum + carries;
	carries = s < sum;
	sum = s;
	sum = (sum >> 32) + (sum & 0xffffffffu) + carries;
	sum = (sum >> 32) + (sum & 0xffffffffu);
	sum = (sum >> 16) + (sum & 0xffff);
	sum = (sum >> 16) + (sum & 0xffff);
	uint32_t tail = (uint32_t)sum;
	for (; i + 2 <= n; i += 2)
		tail += be16(src + i);
	if (i < n)
		tail += (uint32_t)src[i] << 8;
	while (tail >> 16)
		tail = (tail & 0xffff) + (tail >> 16);
	return tail;
}

/* csum_copy combines copying with a big-endian ones-complement sum. */
uint32_t csum_copy(uint8_t *dst, const uint8_t *src, size_t n)
{
	uint64_t sum = 0, carries = 0;
	size_t i = 0;
	for (; i + 8 <= n; i += 8) {
		uint64_t v;
		memcpy(&v, src + i, 8);
		memcpy(dst + i, &v, 8);
		v = __builtin_bswap64(v);
		uint64_t s = sum + v;
		carries += s < sum;
		sum = s;
	}
	uint64_t s = sum + carries;
	carries = s < sum;
	sum = s;
	sum = (sum >> 32) + (sum & 0xffffffffu) + carries;
	sum = (sum >> 32) + (sum & 0xffffffffu);
	sum = (sum >> 16) + (sum & 0xffff);
	sum = (sum >> 16) + (sum & 0xffff);
	uint32_t tail = (uint32_t)sum;
	for (; i + 2 <= n; i += 2) {
		dst[i] = src[i];
		dst[i + 1] = src[i + 1];
		tail += be16(src + i);
	}
	if (i < n) {
		dst[i] = src[i];
		tail += (uint32_t)src[i] << 8;
	}
	while (tail >> 16)
		tail = (tail & 0xffff) + (tail >> 16);
	return tail;
}
