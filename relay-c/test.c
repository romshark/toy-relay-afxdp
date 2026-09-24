/* Unit tests for wire format, checksums, frame construction, and parsing shared
 * with the Go and Rust relays. The acceptance suite tests the forwarding loop. */
#include "relay.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond, ...)                                                       \
	do {                                                                   \
		if (!(cond)) {                                                 \
			printf("  FAIL %s:%d: ", __FILE__, __LINE__);          \
			printf(__VA_ARGS__);                                   \
			printf("\n");                                          \
			failures++;                                            \
		}                                                              \
	} while (0)

static uint16_t be16v(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

/* plain_sum is an independent 16-bit reference for csum_copy and csum_sum. */
static uint32_t plain_sum(const uint8_t *b, size_t n)
{
	uint32_t sum = 0;
	size_t i = 0;
	for (; i + 2 <= n; i += 2)
		sum += be16v(b + i);
	if (i < n)
		sum += (uint32_t)b[i] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return sum;
}

/* test_checksum walks every length up to two 8-byte blocks past the point the
 * unrolled loop takes over, so the tail path is exercised at every alignment.
 * TestFusedMatchesBuild in internal/ether walks every length for Go, through
 * the builder. */
static void test_checksum(void)
{
	printf("checksum\n");
	uint8_t src[300], dst[300];
	for (size_t i = 0; i < sizeof src; i++)
		src[i] = (uint8_t)(i * 31 + 7);

	for (size_t n = 0; n <= sizeof src; n++) {
		memset(dst, 0xcc, sizeof dst);
		uint32_t got = csum_copy(dst, src, n);
		uint32_t want = plain_sum(src, n);
		CHECK(got == want, "csum_copy(%zu) = %#x, want %#x", n, got, want);
		CHECK(memcmp(dst, src, n) == 0, "csum_copy(%zu) copied the wrong bytes", n);
		for (size_t i = n; i < sizeof dst; i++)
			if (dst[i] != 0xcc) {
				CHECK(false, "csum_copy(%zu) wrote past the end at %zu", n, i);
				break;
			}
		got = csum_sum(src, n);
		CHECK(got == want, "csum_sum(%zu) = %#x, want %#x", n, got, want);
	}

	/* An all-ones block sums to 0xffff and must not fold to zero: the UDP
	 * checksum uses zero to mean "not computed", which is why
	 * builder_finish_sum sends 0xffff instead. */
	uint8_t ones[64];
	memset(ones, 0xff, sizeof ones);
	CHECK(csum_sum(ones, sizeof ones) == 0xffff, "an all-ones block folded to zero");
}

/* gold_frame is the byte-for-byte result from internal/ether.Builder. */
static const uint8_t gold_frame[] = {
	0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x00, 0x45, 0x00, 0x00, 0x44, 0x00, 0x01, 0x40, 0x00, 0x40, 0x11,
	0x22, 0xa6, 0x0a, 0x00, 0x02, 0x01, 0x0a, 0x00, 0x02, 0x02, 0x9c, 0x40,
	0x9c, 0x41, 0x00, 0x30, 0x4c, 0x93, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
	0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
	0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x61, 0x62, 0x63, 0x64,
	0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e,
};

static const uint8_t src_mac[6] = {0x02, 0, 0, 0, 0, 1};
static const uint8_t dst_mac[6] = {0x02, 0, 0, 0, 0, 2};
static const uint8_t src_ip[4] = {10, 0, 2, 1};
static const uint8_t dst_ip[4] = {10, 0, 2, 2};

static void test_builder_matches_go(void)
{
	printf("builder against the Go bytes\n");
	uint8_t payload[40];
	for (size_t i = 0; i < sizeof payload; i++)
		payload[i] = (uint8_t)('a' + i % 26);

	struct builder b;
	builder_init(&b, src_mac, dst_mac, src_ip, 40000, 64, true);
	uint8_t frame[ETHER_MAX_FRAME];
	size_t n = builder_layout(&b, frame, dst_ip, 40001, sizeof payload);
	uint32_t paysum = csum_copy(frame + ETHER_HEADER_LEN, payload, sizeof payload);
	builder_finish_sum(&b, frame, n, paysum);

	CHECK(n == sizeof gold_frame, "frame is %zu bytes, Go writes %zu",
	      n, sizeof gold_frame);
	if (n == sizeof gold_frame) {
		for (size_t i = 0; i < n; i++)
			if (frame[i] != gold_frame[i]) {
				CHECK(false, "byte %zu is %#04x, Go writes %#04x",
				      i, frame[i], gold_frame[i]);
				break;
			}
	}
}

/* test_builder_checksums checks the two finishes against the receiver's rule
 * rather than against a constant: a UDP checksum is right when the sum over
 * the pseudo-header, the UDP header and the payload comes to 0xffff. */
static void test_builder_checksums(void)
{
	printf("builder checksums\n");
	uint8_t payload[WIRE_MAX_PACKET];
	for (size_t i = 0; i < sizeof payload; i++)
		payload[i] = (uint8_t)(i * 17 + 3);

	struct builder b;
	builder_init(&b, src_mac, dst_mac, src_ip, 40000, 64, true);
	uint8_t frame[ETHER_MAX_FRAME];

	/* Lengths either side of the 8-byte loop and at both ends of the range. */
	const size_t lens[] = {0, 1, 7, 8, 9, 63, 64, 65, 1448, WIRE_MAX_PACKET};
	for (size_t li = 0; li < sizeof lens / sizeof *lens; li++) {
		size_t paylen = lens[li];
		size_t n = builder_layout(&b, frame, dst_ip, 40001, paylen);
		uint32_t paysum = csum_copy(frame + ETHER_HEADER_LEN, payload, paylen);
		builder_finish_sum(&b, frame, n, paysum);

		const uint8_t *ip = frame + ETH_LEN;
		CHECK(plain_sum(ip, IP_LEN) == 0xffff,
		      "paylen %zu: the IP header checksum does not verify", paylen);

		uint8_t pseudo[12];
		memcpy(pseudo, src_ip, 4);
		memcpy(pseudo + 4, dst_ip, 4);
		pseudo[8] = 0;
		pseudo[9] = 17;
		pseudo[10] = (uint8_t)((UDP_LEN + paylen) >> 8);
		pseudo[11] = (uint8_t)(UDP_LEN + paylen);
		uint32_t sum = plain_sum(pseudo, sizeof pseudo) +
			       plain_sum(frame + CSUM_START, n - CSUM_START);
		while (sum >> 16)
			sum = (sum & 0xffff) + (sum >> 16);
		CHECK(sum == 0xffff, "paylen %zu: the UDP checksum does not verify (%#x)",
		      paylen, sum);

		/* The offload form writes the pseudo-header sum into the field and
		 * leaves the rest to the NIC: CHECKSUM_PARTIAL. The NIC sums from
		 * CSUM_START to the end, the seed included, and stores the
		 * complement at CSUM_OFFSET, so doing that here has to give the
		 * checksum the software path just wrote. */
		uint16_t want = be16v(frame + CSUM_START + CSUM_OFFSET);
		size_t m = builder_layout(&b, frame, dst_ip, 40001, paylen);
		memcpy(frame + ETHER_HEADER_LEN, payload, paylen);
		builder_finish_offload(&b, frame, m);
		uint16_t done = (uint16_t)~plain_sum(frame + CSUM_START, m - CSUM_START);
		if (done == 0)
			done = 0xffff;
		CHECK(done == want,
		      "paylen %zu: offload completes to %#06x, the software path writes %#06x",
		      paylen, done, want);
	}

	/* With csum false neither finish may touch the field. */
	builder_init(&b, src_mac, dst_mac, src_ip, 40000, 64, false);
	size_t n = builder_layout(&b, frame, dst_ip, 40001, 16);
	memset(frame + ETHER_HEADER_LEN, 0xa5, 16);
	builder_finish_sum(&b, frame, n, csum_sum(frame + ETHER_HEADER_LEN, 16));
	CHECK(be16v(frame + CSUM_START + CSUM_OFFSET) == 0,
	      "csum false still wrote a UDP checksum");
}

/* test_parse builds a frame and reads it back, then breaks one field at a time.
 * Each rejection is a frame the socket relays never see, because the kernel
 * drops it for them; ether_parse is where this relay has to drop it. */
static void test_parse(void)
{
	printf("ether_parse\n");
	uint8_t payload[64];
	for (size_t i = 0; i < sizeof payload; i++)
		payload[i] = (uint8_t)(i + 1);

	struct builder b;
	builder_init(&b, src_mac, dst_mac, src_ip, 40000, 64, true);
	uint8_t frame[ETHER_MAX_FRAME];
	size_t n = builder_layout(&b, frame, dst_ip, 40001, sizeof payload);
	uint32_t paysum = csum_copy(frame + ETHER_HEADER_LEN, payload, sizeof payload);
	builder_finish_sum(&b, frame, n, paysum);

	size_t got_len = 0;
	const uint8_t *got = ether_parse(frame, n, dst_ip, 40001, &got_len);
	CHECK(got != NULL, "a frame this builder wrote did not parse");
	if (got) {
		CHECK(got_len == sizeof payload, "payload is %zu bytes, want %zu",
		      got_len, sizeof payload);
		CHECK(got == frame + ETHER_HEADER_LEN, "payload points at the wrong offset");
		CHECK(memcmp(got, payload, sizeof payload) == 0, "payload came back changed");
	}

	/* A frame padded to the Ethernet minimum: the IP header's length,
	 * not the frame's, says where the payload ends. */
	uint8_t small[ETHER_MAX_FRAME];
	size_t sn = builder_layout(&b, small, dst_ip, 40001, 4);
	memset(small + ETHER_HEADER_LEN, 0x11, 4);
	memset(small + sn, 0, 60 - sn);
	got = ether_parse(small, 60, dst_ip, 40001, &got_len);
	CHECK(got != NULL && got_len == 4, "a padded frame yielded %zu payload bytes, want 4",
	      got ? got_len : (size_t)0);

	/* An IP header with one word of options: the payload starts 4 bytes
	 * later, which is where the zero-copy rewrite offset moves to. */
	uint8_t opt[ETHER_MAX_FRAME];
	memcpy(opt, frame, ETH_LEN + IP_LEN);
	memset(opt + ETH_LEN + IP_LEN, 0, 4);
	memcpy(opt + ETH_LEN + IP_LEN + 4, frame + ETH_LEN + IP_LEN, n - ETH_LEN - IP_LEN);
	opt[ETH_LEN] = 0x46;
	uint16_t total = (uint16_t)(be16v(frame + ETH_LEN + 2) + 4);
	opt[ETH_LEN + 2] = (uint8_t)(total >> 8);
	opt[ETH_LEN + 3] = (uint8_t)total;
	got = ether_parse(opt, n + 4, dst_ip, 40001, &got_len);
	CHECK(got == opt + ETHER_HEADER_LEN + 4, "an IHL of 6 put the payload at the wrong offset");
	CHECK(got && got_len == sizeof payload && memcmp(got, payload, sizeof payload) == 0,
	      "an IHL of 6 changed the payload");

	struct {
		const char *name;
		size_t off;
		uint8_t val;
		size_t len;
	} bad[] = {
		{"a frame that is not IPv4", 12, 0x86, n},
		{"an IP version that is not 4", ETH_LEN, 0x65, n},
		{"an IHL below the minimum", ETH_LEN, 0x44, n},
		{"a protocol that is not UDP", ETH_LEN + 9, 6, n},
		{"a first fragment", ETH_LEN + 6, 0x20, n},
		{"a later fragment", ETH_LEN + 7, 0x01, n},
		{"a frame for another address", ETH_LEN + 19, 9, n},
		{"a frame for another port", ETH_LEN + IP_LEN + 3, 0x42, n},
		{"an IP total length past the frame", ETH_LEN + 2, 0xff, n},
		{"a UDP length below its own header", ETH_LEN + IP_LEN + 5, 1, n},
		{"a UDP length past the IP total length", ETH_LEN + IP_LEN + 4, 0xff, n},
	};
	for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
		uint8_t broken[ETHER_MAX_FRAME];
		memcpy(broken, frame, n);
		broken[bad[i].off] = bad[i].val;
		CHECK(ether_parse(broken, bad[i].len, dst_ip, 40001, &got_len) == NULL,
		      "%s was accepted", bad[i].name);
	}

	/* Anything shorter than the headers it claims, at every length. */
	for (size_t len = 0; len < ETHER_HEADER_LEN; len++)
		CHECK(ether_parse(frame, len, dst_ip, 40001, &got_len) == NULL,
		      "a %zu-byte frame was accepted", len);
}

/* test_hex_decode pins what a key may look like. The three relays have to
 * agree: when one accepts what another refuses, a run looks like a relay
 * silently forwarding nothing. */
static void test_hex_decode(void)
{
	printf("hex_decode\n");
	uint8_t *out = NULL;
	size_t outlen = 0;

	CHECK(hex_decode("00ff10AB", &out, &outlen) == 0, "a valid key was refused");
	if (outlen == 4) {
		const uint8_t want[4] = {0x00, 0xff, 0x10, 0xab};
		CHECK(memcmp(out, want, 4) == 0, "a valid key decoded to the wrong bytes");
	} else {
		CHECK(false, "a 4-byte key decoded to %zu bytes", outlen);
	}
	free(out);
	out = NULL;

	CHECK(hex_decode("", &out, &outlen) == 0 && outlen == 0, "the empty key was refused");
	free(out);
	out = NULL;

	const char *reject[] = {
		"abc",     /* odd length */
		"zz",      /* not hex */
		"+1",      /* a sign, which hex.DecodeString refuses */
		"-1",
		" 1",      /* leading space, likewise */
		"1 ",
		"0x10",
		"ab\tcd",
	};
	for (size_t i = 0; i < sizeof reject / sizeof *reject; i++) {
		out = NULL;
		CHECK(hex_decode(reject[i], &out, &outlen) != 0, "%s was accepted as a key",
		      reject[i]);
		free(out);
	}
}

/* test_parse_addr_port checks the -listen and -egress parser against what
 * netip.ParseAddrPort accepts and refuses. */
static void test_parse_addr_port(void)
{
	printf("parse_addr_port\n");
	uint8_t ip[4];
	uint16_t port;
	CHECK(parse_addr_port("10.0.1.2:40000", ip, &port) == 0 && port == 40000 &&
		      ip[0] == 10 && ip[3] == 2,
	      "10.0.1.2:40000 did not parse");
	CHECK(parse_addr_port("10.0.2.1:0", ip, &port) == 0 && port == 0, "port 0 was refused");
	CHECK(parse_addr_port("1.2.3.4:65535", ip, &port) == 0 && port == 65535,
	      "port 65535 was refused");

	const char *reject[] = {
		"10.0.1.2:",       /* no port */
		"10.0.1.2:4000x",  /* trailing junk: strtol took the 4000 */
		"10.0.1.2: 40000", /* leading space */
		"10.0.1.2:+40000", /* a sign */
		"10.0.1.2:-1",
		"10.0.1.2:65536",
		"10.0.1.2:99999999999999999999",
		"10.0.1.2",        /* no colon */
		"10.0.1:40000",    /* not a dotted quad */
		":40000",
	};
	for (size_t i = 0; i < sizeof reject / sizeof *reject; i++)
		CHECK(parse_addr_port(reject[i], ip, &port) != 0, "%s was accepted", reject[i]);
}

/* test_flags pins the three option parsers to Go's rules for the same flags:
 * strconv.ParseBool, time.ParseDuration and netip.ParseAddrPort. relay-rs
 * tests the same inputs. */
static void test_flags(void)
{
	printf("flags\n");
	const char *yes[] = {"1", "t", "T", "TRUE", "true", "True"};
	const char *no[] = {"0", "f", "F", "FALSE", "false", "False"};
	for (size_t i = 0; i < sizeof yes / sizeof *yes; i++) {
		bool v = false;
		CHECK(parse_go_bool(yes[i], &v) == 0 && v, "%s is not true", yes[i]);
		v = true;
		CHECK(parse_go_bool(no[i], &v) == 0 && !v, "%s is not false", no[i]);
	}
	const char *not_bool[] = {"", "maybe", "yes", "tRUE", "true ", "2"};
	for (size_t i = 0; i < sizeof not_bool / sizeof *not_bool; i++) {
		bool v;
		CHECK(parse_go_bool(not_bool[i], &v) != 0, "%s was taken as a boolean", not_bool[i]);
	}

	struct {
		const char *s;
		double secs;
	} dur[] = {
		{"0", 0}, {"+0", 0}, {"-0", 0}, {"1s", 1}, {"500ms", 0.5}, {"1m30s", 90},
		{"1.5s", 1.5}, {".5s", 0.5}, {"1.s", 1}, {"250us", 250e-6},
		{"250\xc2\xb5s", 250e-6}, {"250\xce\xbcs", 250e-6}, {"2h", 7200},
		{"-1s", -1}, {"1ns", 1e-9},
	};
	for (size_t i = 0; i < sizeof dur / sizeof *dur; i++) {
		double v = -99;
		int rc = parse_go_duration(dur[i].s, &v);
		double d = v - dur[i].secs;
		CHECK(rc == 0 && d < 1e-12 && d > -1e-12, "%s parsed as %g, want %g", dur[i].s, v,
		      dur[i].secs);
	}
	const char *not_dur[] = {"", "5", "5parsecs", ".", "s", "-", "1s2", "1 s", "+", "0x1s"};
	for (size_t i = 0; i < sizeof not_dur / sizeof *not_dur; i++) {
		double v;
		CHECK(parse_go_duration(not_dur[i], &v) != 0, "%s was taken as a duration",
		      not_dur[i]);
	}
}

/* test_wire_check pins the header checks to wire.ParseHeader's rules and
 * order, including which counter a packet that breaks two of them lands in. */
static void test_wire_check(void)
{
	printf("wire_check\n");
	uint8_t pkt[WIRE_MAX_PACKET + 1] = {0};
	pkt[WIRE_OFF_VERSION] = WIRE_VERSION;
	CHECK(wire_check(pkt, WIRE_HEADER_LEN) == WIRE_OK, "a bare header was refused");
	CHECK(wire_check(pkt, WIRE_MAX_PACKET) == WIRE_OK, "a MaxPacket packet was refused");
	CHECK(wire_check(pkt, WIRE_HEADER_LEN - 1) == WIRE_MALFORMED, "a short packet passed");
	CHECK(wire_check(pkt, WIRE_MAX_PACKET + 1) == WIRE_OVERSIZE, "a long packet passed");
	pkt[WIRE_OFF_VERSION] = WIRE_VERSION + 1;
	CHECK(wire_check(pkt, WIRE_HEADER_LEN) == WIRE_MALFORMED, "a bad version passed");
	CHECK(wire_check(pkt, WIRE_MAX_PACKET + 1) == WIRE_OVERSIZE,
	      "a long packet with a bad version is not counted as oversize, as in Go");
	pkt[WIRE_OFF_VERSION] = WIRE_VERSION;
	pkt[WIRE_OFF_RESERVED] = 1;
	CHECK(wire_check(pkt, WIRE_HEADER_LEN) == WIRE_MALFORMED, "a reserved byte of 1 passed");
}

/* test_verifier checks the MAC against a packet the Go signer produced,
 * so that a key absorbed differently here shows up as a mismatch rather than
 * as two relays that each believe themselves. */
static void test_verifier(void)
{
	printf("verifier\n");
	/* wire.NewSigner(key).Sign over the 24-byte header plus "hello", with
	 * the acceptance suite's key. */
	static const char key_hex[] =
		"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
	static const uint8_t pkt[] = {
		0x86, 0xb9, 0xa9, 0x7d, 0xb0, 0xbb, 0x6d, 0x21, 0xed, 0x75, 0x11, 0x0c,
		0x14, 0x8e, 0x87, 0x39, 0x0a, 0x00, 0x02, 0x02, 0x9c, 0x41, 0x01, 0x00,
		0x68, 0x65, 0x6c, 0x6c, 0x6f,
	};
	uint8_t *key = NULL;
	size_t keylen = 0;
	CHECK(hex_decode(key_hex, &key, &keylen) == 0, "the test key did not decode");
	struct verifier *v = verifier_new(key, keylen);
	CHECK(v != NULL, "verifier_new returned NULL");
	if (!v) {
		free(key);
		return;
	}
	CHECK(verifier_ok(v, pkt, sizeof pkt), "a packet Go signed did not verify");

	/* Every byte of the MAC, so a comparison that stops early is caught. */
	for (size_t i = 0; i < WIRE_MAC_LEN; i++) {
		uint8_t bad[sizeof pkt];
		memcpy(bad, pkt, sizeof pkt);
		bad[i] ^= 0x01;
		CHECK(!verifier_ok(v, bad, sizeof bad), "a MAC wrong in byte %zu verified", i);
	}
	/* And the body, at both ends. */
	for (size_t i = WIRE_MAC_LEN; i < sizeof pkt; i++) {
		uint8_t bad[sizeof pkt];
		memcpy(bad, pkt, sizeof pkt);
		bad[i] ^= 0x01;
		CHECK(!verifier_ok(v, bad, sizeof bad), "a body wrong in byte %zu verified", i);
	}
	free(v);
	free(key);
}

/* ARP is a neighbour table in /proc's format, the same fixture relay-rs uses
 * in its pick_neighbour tests. */
static char ARP[] =
	"IP address       HW type     Flags       HW address            Mask     Device\n"
	"10.0.2.2         0x1         0x2         58:a2:e1:04:a9:9b     *        bottom_2\n"
	"10.0.1.1         0x1         0x2         58:a2:e1:04:a9:da     *        bottom_1\n"
	"10.0.9.9         0x1         0x0         00:00:00:00:00:00     *        bottom_2\n";

/* arp_table turns a table into something next_hop_scan can read. The text is
 * a mutable array because fmemopen takes a void *, and a string literal is a
 * const char * under the lint build's -Wwrite-strings, which -Werror refuses
 * to pass there. Nothing writes to it. */
static FILE *arp_table(char *text)
{
	return fmemopen(text, strlen(text), "r");
}

static void test_next_hop(void)
{
	printf("next_hop\n");
	uint8_t mac[6];
	char ip[64];

	/* An incomplete entry, all-zero MAC, is not a neighbour: without that
	 * bottom_2 would look ambiguous. */
	FILE *f = arp_table(ARP);
	CHECK(next_hop_scan(f, "bottom_2", NULL, mac, ip) == 0,
	      "the one neighbour on bottom_2 was not found");
	fclose(f);
	const uint8_t want[6] = {0x58, 0xa2, 0xe1, 0x04, 0xa9, 0x9b};
	CHECK(memcmp(mac, want, 6) == 0, "the wrong MAC came back");
	CHECK(strcmp(ip, "10.0.2.2") == 0, "the wrong address came back: %s", ip);

	f = arp_table(ARP);
	CHECK(next_hop_scan(f, "bottom_1", "10.0.1.1", mac, ip) == 0,
	      "a named neighbour was not found");
	fclose(f);

	/* An empty -next-hop is no preference, as in ether.NextHop. */
	f = arp_table(ARP);
	CHECK(next_hop_scan(f, "bottom_1", "", mac, ip) == 0,
	      "an empty -next-hop was read as an address to look up");
	fclose(f);

	f = arp_table(ARP);
	CHECK(next_hop_scan(f, "bottom_3", NULL, mac, ip) != 0,
	      "an interface with no neighbours was accepted");
	fclose(f);

	f = arp_table(ARP);
	CHECK(next_hop_scan(f, "bottom_2", "10.0.2.7", mac, ip) != 0,
	      "a neighbour that is not in the table was accepted");
	fclose(f);

	static char two[] =
		"IP address       HW type     Flags       HW address            Mask     Device\n"
		"10.0.2.2         0x1         0x2         58:a2:e1:04:a9:9b     *        bottom_2\n"
		"10.0.2.3         0x1         0x2         58:a2:e1:04:a9:9b     *        bottom_2\n";
	f = arp_table(two);
	CHECK(next_hop_scan(f, "bottom_2", NULL, mac, ip) != 0,
	      "two neighbours were not reported as ambiguous");
	fclose(f);
	f = arp_table(two);
	CHECK(next_hop_scan(f, "bottom_2", "10.0.2.3", mac, ip) == 0,
	      "-next-hop did not resolve the ambiguity");
	fclose(f);
	CHECK(strcmp(ip, "10.0.2.3") == 0, "-next-hop chose %s", ip);
}

int main(void)
{
	test_checksum();
	test_builder_matches_go();
	test_builder_checksums();
	test_parse();
	test_hex_decode();
	test_parse_addr_port();
	test_flags();
	test_wire_check();
	test_verifier();
	test_next_hop();
	if (failures) {
		printf("%d failed\n", failures);
		return 1;
	}
	printf("ok\n");
	return 0;
}

/* die and warnf live in main.c, which this does not link: it has a main() of its own. */
void die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

void warnf(const char *fmt, ...)
{
	(void)fmt;
}
