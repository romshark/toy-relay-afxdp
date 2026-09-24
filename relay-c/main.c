#include "relay.h"

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

void die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "c_afxdp: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
	exit(1);
}

void warnf(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "c_afxdp: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
	va_end(ap);
}

/* The options: the same names and defaults as xdprelay.Flags, single-dash
 * long options in Go's style, "-flag=false" for the booleans. */
struct options {
	const char *in, *out, *listen, *egress, *next_hop;
	int queue, cpu, batch, frames, ttl;
	const char *mode;        /* -xdp-mode: auto, zerocopy or copy */
	bool rss, csum, csum_offload, shared_umem;
	double stats_s;
};

static int parse_int(const char *s, const char *flag)
{
	char *end;
	errno = 0;
	long v = strtol(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0' || v < INT_MIN || v > INT_MAX)
		die("%s: %s is not a number", flag, s);
	return (int)v;
}

/* parse_bool is a boolean flag's value: true when the flag stands alone, as
 * in Go, and otherwise parse_go_bool's. */
static bool parse_bool(const char *s, const char *flag)
{
	bool v;
	if (!s)
		return true;
	if (parse_go_bool(s, &v))
		die("%s: %s is not a boolean", flag, s);
	return v;
}

static double parse_duration(const char *s, const char *flag)
{
	double v;
	if (parse_go_duration(s, &v))
		die("%s: %s is not a duration", flag, s);
	return v;
}

static void parse_addr(const char *flag, const char *s, uint8_t ip[4], uint16_t *port)
{
	if (parse_addr_port(s, ip, port))
		die("%s: %s is not IPv4 ip:port", flag, s);
}

static void usage(void)
{
	fprintf(stderr,
		"usage: c_afxdp -in IFACE [-out IFACE] [-listen IP:PORT] [-egress IP:PORT]\n"
		"    [-next-hop IP] [-queue N] [-rss=false] [-xdp-mode auto|zerocopy|copy]\n"
		"    [-shared-umem] [-cpu N] [-batch N] [-frames N]\n"
		"    [-ttl N] [-csum=false] [-csum-offload=false] [-stats DURATION]\n");
	exit(2);
}

static void parse_options(int argc, char **argv, struct options *o)
{
	*o = (struct options){
		.listen = "10.0.1.2:40000", .egress = "10.0.2.1:0",
		.mode = "auto",
		.cpu = -1, .batch = 64, .frames = 8192, .ttl = 64,
		.rss = true, .csum = true, .csum_offload = true, .stats_s = 1,
	};
	enum { IN = 1, OUT, LISTEN, EGRESS, NEXTHOP, QUEUE, RSS, MODE, CPU, BATCH, FRAMES,
	       TTL, CSUM, CSUMOFF, SHAREDUMEM, STATS, CPUPROF, HELP };
	static const struct option longopts[] = {
		{"in", required_argument, 0, IN}, {"out", required_argument, 0, OUT},
		{"listen", required_argument, 0, LISTEN}, {"egress", required_argument, 0, EGRESS},
		{"next-hop", required_argument, 0, NEXTHOP}, {"queue", required_argument, 0, QUEUE},
		{"rss", optional_argument, 0, RSS}, {"xdp-mode", required_argument, 0, MODE},
		{"cpu", required_argument, 0, CPU}, {"batch", required_argument, 0, BATCH},
		{"frames", required_argument, 0, FRAMES}, {"ttl", required_argument, 0, TTL},
		{"csum", optional_argument, 0, CSUM}, {"csum-offload", optional_argument, 0, CSUMOFF},
		{"shared-umem", optional_argument, 0, SHAREDUMEM},
		{"stats", required_argument, 0, STATS}, {"cpuprofile", required_argument, 0, CPUPROF},
		{"help", no_argument, 0, HELP}, {0},
	};
	int c;
	while ((c = getopt_long_only(argc, argv, "", longopts, NULL)) != -1) {
		switch (c) {
		case IN: o->in = optarg; break;
		case OUT: o->out = optarg; break;
		case LISTEN: o->listen = optarg; break;
		case EGRESS: o->egress = optarg; break;
		case NEXTHOP: o->next_hop = optarg; break;
		case QUEUE: o->queue = parse_int(optarg, "-queue"); break;
		case RSS: o->rss = parse_bool(optarg, "-rss"); break;
		case MODE: o->mode = optarg; break;
		case CPU: o->cpu = parse_int(optarg, "-cpu"); break;
		case BATCH: o->batch = parse_int(optarg, "-batch"); break;
		case FRAMES: o->frames = parse_int(optarg, "-frames"); break;
		case TTL: o->ttl = parse_int(optarg, "-ttl"); break;
		case CSUM: o->csum = parse_bool(optarg, "-csum"); break;
		case CSUMOFF: o->csum_offload = parse_bool(optarg, "-csum-offload"); break;
		case SHAREDUMEM: o->shared_umem = parse_bool(optarg, "-shared-umem"); break;
		case STATS: o->stats_s = parse_duration(optarg, "-stats"); break;
		case CPUPROF: warnf("-cpuprofile: no profiler here; ignored"); break;
		default: usage();
		}
	}
	if (!o->in)
		die("-in is required");
	if (!o->out)
		o->out = o->in;
	if (o->frames < 4 || (o->frames & (o->frames - 1)))
		die("-frames must be a power of two, got %d", o->frames);
	if (o->batch < 1)
		die("-batch must be at least 1, got %d", o->batch);
	if (o->ttl < 0 || o->ttl > 255)
		die("-ttl must be between 0 and 255, got %d", o->ttl);
	if (strcmp(o->mode, "auto") != 0 && strcmp(o->mode, "zerocopy") != 0 &&
	    strcmp(o->mode, "copy") != 0)
		die("-xdp-mode: %s is not one of auto, zerocopy, copy", o->mode);
}

/* The counters, as relaystats keeps them. */
struct counters {
	uint64_t rx_packets, rx_bytes, tx_packets, tx_bytes;
	uint64_t filtered, malformed, oversize, bad_mac, tx_errors;
};

static volatile sig_atomic_t stopping;
static void on_signal(int sig) { (void)sig; stopping = 1; }

static double now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static double cpu_time(void)
{
	struct rusage ru;
	getrusage(RUSAGE_SELF, &ru);
	return ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6 +
	       ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6;
}

static const char *si(double v, char *buf, size_t n)
{
	if (v >= 1e6) snprintf(buf, n, "%.2f M", v / 1e6);
	else if (v >= 1e3) snprintf(buf, n, "%.2f k", v / 1e3);
	else snprintf(buf, n, "%.0f  ", v);
	return buf;
}

static void summary(const struct counters *c, double elapsed, struct xsk *rx, struct xsk *tx)
{
	char a[32], b[32];
	if (elapsed <= 0)
		return;
	printf("\n  received %llu, forwarded %llu in %.3fs\n",
	       (unsigned long long)c->rx_packets, (unsigned long long)c->tx_packets, elapsed);
	printf("  %s pps in, %s pps out, %.3f Gbit/s in\n",
	       si(c->rx_packets / elapsed, a, sizeof a), si(c->tx_packets / elapsed, b, sizeof b),
	       c->rx_bytes * 8 / elapsed / 1e9);
	double cpu = cpu_time();
	if (c->rx_packets)
		printf("  %.0f ns of CPU per packet (%.2fs CPU over %.3fs wall, %.0f%% of one core)\n",
		       cpu / c->rx_packets * 1e9, cpu, elapsed, cpu / elapsed * 100);
	struct {
		const char *label;
		uint64_t v;
	} errs[] = {
		{"not addressed to this relay", c->filtered}, {"malformed", c->malformed},
		{"oversized (could only have arrived fragmented)", c->oversize},
		{"MAC failures", c->bad_mac}, {"send errors", c->tx_errors},
	};
	for (size_t i = 0; i < sizeof errs / sizeof errs[0]; i++)
		if (errs[i].v)
			printf("  %s: %llu\n", errs[i].label, (unsigned long long)errs[i].v);
	struct xsk_stats st;
	if (!xsk_get_stats(rx, &st) &&
	    st.rx_dropped + st.rx_ring_full + st.rx_fill_ring_empty_descs + st.rx_invalid_descs)
		printf("  rx socket: %llu dropped, %llu ring full, %llu fill ring empty, %llu invalid descs\n",
		       (unsigned long long)st.rx_dropped, (unsigned long long)st.rx_ring_full,
		       (unsigned long long)st.rx_fill_ring_empty_descs, (unsigned long long)st.rx_invalid_descs);
	if (!xsk_get_stats(tx, &st) && st.tx_invalid_descs + st.tx_ring_empty_descs)
		printf("  tx socket: %llu invalid descs, %llu ring empty\n",
		       (unsigned long long)st.tx_invalid_descs, (unsigned long long)st.tx_ring_empty_descs);
}

/* failed formats what went wrong into a static buffer for a dataplane to
 * return. Only one message is ever in flight: main dies on it. */
static const char *failed(const char *what)
{
	static char msg[128];
	snprintf(msg, sizeof msg, "%s: %s", what, strerror(errno));
	return msg;
}

/* The dataplane, cmd/go_afxdp's forward. */
struct relay {
	struct xsk rx, tx;
	struct builder build;
	struct verifier *verifier;
	uint8_t listen_ip[4];
	uint16_t listen_port;
	bool offload;
	uint32_t batch;
	struct counters c;
};

/* forward returns NULL when a signal stopped it, or what went wrong. It does
 * not die: main prints the counters either way, and a run that failed is the
 * one whose counters are most wanted. cmd/go_afxdp does the same. */
static const char *forward(struct relay *r, double stats_every, double start)
{
	const char *err = NULL;
	struct xsk_desc *got = malloc(r->batch * sizeof *got);
	uint64_t *addrs = malloc(r->batch * sizeof *addrs);
	uint32_t *lens = malloc(r->batch * sizeof *lens);
	if (!got || !addrs || !lens) {
		err = "out of memory";
		goto out;
	}
	uint8_t *umem = r->rx.umem, *tx_umem = r->tx.umem;
	uint32_t tx_md = r->tx.tx_md_len;
	struct counters *c = &r->c;
	double last_report = start;
	uint64_t last_rx = 0, last_tx = 0, last_bytes = 0;
	unsigned rounds = 0;

	while (!stopping) {
		uint32_t n = xsk_recv(&r->rx, got, r->batch);
		if (n == 0) {
			/* Nothing in the ring. The only syscall on the receive path,
			 * and a relay that is keeping up never reaches it. */
			if (xsk_wait(&r->rx, 100) < 0) {
				err = failed("poll");
				break;
			}
			/* An idle round already cost 100 ms; the clock is free. */
			rounds = 255;
			goto report;
		}

		uint32_t ntx = 0;
		for (uint32_t i = 0; i < n; i++) {
			const uint8_t *frame = umem + got[i].addr;
			c->rx_packets++;
			c->rx_bytes += got[i].len;

			size_t pktlen;
			const uint8_t *pkt = ether_parse(frame, got[i].len, r->listen_ip, r->listen_port, &pktlen);
			if (!pkt) {
				c->filtered++;
				continue;
			}
			enum wire_check wc = wire_check(pkt, pktlen);
			if (wc != WIRE_OK) {
				if (wc == WIRE_OVERSIZE)
					c->oversize++;
				else
					c->malformed++;
				continue;
			}
			/* Before anything in the header is believed, including where
			 * it says to go. */
			if (!verifier_ok(r->verifier, pkt, pktlen)) {
				c->bad_mac++;
				continue;
			}

			uint64_t addr = xsk_next_frame(&r->tx);
			if (addr == UINT64_MAX) {
				c->tx_errors++;
				continue;
			}
			uint8_t *out = tx_umem + addr + tx_md;
			const uint8_t *payload = pkt + WIRE_HEADER_LEN;
			size_t paylen = pktlen - WIRE_HEADER_LEN;
			uint16_t dst_port = (uint16_t)(pkt[WIRE_OFF_DST_PORT] << 8 | pkt[WIRE_OFF_DST_PORT + 1]);
			size_t len = builder_layout(&r->build, out, pkt + WIRE_OFF_DST_IP, dst_port, paylen);
			/* The one walk over the payload that has to happen. With the
			 * checksum on the NIC it is a memcpy; otherwise the sum comes
			 * out of the same pass. */
			if (r->offload) {
				memcpy(out + ETHER_HEADER_LEN, payload, paylen);
				builder_finish_offload(&r->build, out, len);
			} else {
				builder_finish_sum(&r->build, out, len,
						   csum_copy(out + ETHER_HEADER_LEN, payload, paylen));
			}
			addrs[ntx] = addr;
			lens[ntx] = (uint32_t)len;
			ntx++;
			c->tx_bytes += len;
		}

		/* Back to the fill ring in one go. */
		xsk_release(&r->rx, got, n);

		if (ntx) {
			if (xsk_submit(&r->tx, addrs, lens, ntx, r->offload, CSUM_START, CSUM_OFFSET) < 0) {
				err = failed("submit");
				break;
			}
			if (xsk_flush_tx(&r->tx) < 0) {
				err = failed("flush");
				break;
			}
			c->tx_packets += ntx;
		}

report:
		/* The clock once every few hundred rounds, not every packet. */
		if (stats_every > 0 && (++rounds & 255) == 0) {
			double t = now();
			if (t - last_report >= stats_every) {
				char a[32], b[32];
				double dt = t - last_report;
				printf("[%6.1fs] in %s pps  out %s pps  %.3f Gbit/s in  %llu rx total\n",
				       t - start, si((c->rx_packets - last_rx) / dt, a, sizeof a),
				       si((c->tx_packets - last_tx) / dt, b, sizeof b),
				       (c->rx_bytes - last_bytes) * 8 / dt / 1e9,
				       (unsigned long long)c->rx_packets);
				fflush(stdout);
				last_report = t;
				last_rx = c->rx_packets;
				last_tx = c->tx_packets;
				last_bytes = c->rx_bytes;
			}
		}
	}
out:
	free(got);
	free(addrs);
	free(lens);
	return err;
}

/* Return completed TX frames to the ingress fill ring before RX can starve. */
static void recycle(struct relay *r, uint64_t *done, uint32_t max)
{
	for (;;) {
		uint32_t n = xsk_completed(&r->tx, done, max);
		if (n == 0)
			return;
		xsk_release_addrs(&r->rx, done, n);
		if (n < max)
			return;
	}
}

/* forward_zc relays batches through one UMEM. Rejected frames return directly
 * to the fill ring. Transmitted frames return after completion. */
static const char *forward_zc(struct relay *r, double stats_every, double start)
{
	const char *err = NULL;
	struct xsk_desc *got = malloc(r->batch * sizeof *got);
	uint64_t *addrs = malloc(r->batch * sizeof *addrs);
	uint32_t *lens = malloc(r->batch * sizeof *lens);
	uint64_t *back = malloc(r->batch * sizeof *back);
	/* Completions arrive in bursts that need not line up with batches. */
	uint32_t done_max = 4 * r->batch;
	uint64_t *done = malloc(done_max * sizeof *done);
	if (!got || !addrs || !lens || !back || !done) {
		err = "out of memory";
		goto out;
	}
	uint8_t *umem = r->rx.umem;
	uint32_t tx_md = r->tx.tx_md_len;
	struct counters *c = &r->c;
	double last_report = start;
	uint64_t last_rx = 0, last_tx = 0, last_bytes = 0;
	unsigned rounds = 0;

	while (!stopping) {
		uint32_t n = xsk_recv(&r->rx, got, r->batch);
		if (n == 0) {
			recycle(r, done, done_max);
			if (xsk_wait(&r->rx, 100) < 0) {
				err = failed("poll");
				break;
			}
			rounds = 255;
			goto report;
		}

		uint32_t ntx = 0, nback = 0;
		for (uint32_t i = 0; i < n; i++) {
			uint8_t *frame = umem + got[i].addr;
			c->rx_packets++;
			c->rx_bytes += got[i].len;

			size_t pktlen;
			const uint8_t *pkt = ether_parse(frame, got[i].len, r->listen_ip, r->listen_port, &pktlen);
			if (!pkt) {
				c->filtered++;
				back[nback++] = got[i].addr;
				continue;
			}
			enum wire_check wc = wire_check(pkt, pktlen);
			if (wc != WIRE_OK) {
				if (wc == WIRE_OVERSIZE)
					c->oversize++;
				else
					c->malformed++;
				back[nback++] = got[i].addr;
				continue;
			}
			if (!verifier_ok(r->verifier, pkt, pktlen)) {
				c->bad_mac++;
				back[nback++] = got[i].addr;
				continue;
			}

			/* Copy the destination before builder_layout overwrites its bytes. */
			uint8_t dst_ip[4];
			memcpy(dst_ip, pkt + WIRE_OFF_DST_IP, 4);
			uint16_t dst_port = (uint16_t)(pkt[WIRE_OFF_DST_PORT] << 8 |
						       pkt[WIRE_OFF_DST_PORT + 1]);

			const uint8_t *payload = pkt + WIRE_HEADER_LEN;
			size_t paylen = pktlen - WIRE_HEADER_LEN;
			size_t off = (size_t)(payload - frame) - ETHER_HEADER_LEN;
			uint8_t *out = frame + off;
			size_t len = builder_layout(&r->build, out, dst_ip, dst_port, paylen);
			/* The MAC check has read the payload once. With the checksum
			 * on the NIC it is not read again; otherwise once more, for
			 * the sum. It is never written. */
			if (r->offload)
				builder_finish_offload(&r->build, out, len);
			else
				builder_finish_sum(&r->build, out, len, csum_sum(payload, paylen));
			/* xsk_submit puts the packet tx_md bytes after the address
			 * it is given and the metadata at it, so the metadata lands
			 * in what was the old Ethernet header. */
			addrs[ntx] = got[i].addr + off - tx_md;
			lens[ntx] = (uint32_t)len;
			ntx++;
			c->tx_bytes += len;
		}

		/* What was not forwarded goes back now; what was goes back when
		 * the egress NIC is done with it. */
		if (nback)
			xsk_release_addrs(&r->rx, back, nback);
		if (ntx) {
			if (xsk_submit(&r->tx, addrs, lens, ntx, r->offload, CSUM_START, CSUM_OFFSET) < 0) {
				err = failed("submit");
				break;
			}
			if (xsk_flush_tx(&r->tx) < 0) {
				err = failed("flush");
				break;
			}
			c->tx_packets += ntx;
		}
		recycle(r, done, done_max);

report:
		if (stats_every > 0 && (++rounds & 255) == 0) {
			double t = now();
			if (t - last_report >= stats_every) {
				char a[32], b[32];
				double dt = t - last_report;
				printf("[%6.1fs] in %s pps  out %s pps  %.3f Gbit/s in  %llu rx total\n",
				       t - start, si((c->rx_packets - last_rx) / dt, a, sizeof a),
				       si((c->tx_packets - last_tx) / dt, b, sizeof b),
				       (c->rx_bytes - last_bytes) * 8 / dt / 1e9,
				       (unsigned long long)c->rx_packets);
				fflush(stdout);
				last_report = t;
				last_rx = c->rx_packets;
				last_tx = c->tx_packets;
				last_bytes = c->rx_bytes;
			}
		}
	}
out:
	free(got);
	free(addrs);
	free(lens);
	free(back);
	free(done);
	return err;
}

int main(int argc, char **argv)
{
	/* Before the RSS table is collapsed: a signal with its default action
	 * ends the process without the atexit handler that puts the table back.
	 * One that arrives during setup stops the dataplane before it starts,
	 * or fails a syscall with EINTR, which exits through die. */
	struct sigaction sa = {.sa_handler = on_signal};
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	struct options o;
	parse_options(argc, argv, &o);
	setvbuf(stdout, NULL, _IOLBF, 0);

	const char *keyhex = getenv("WIRE_KEY");
	if (!keyhex || !*keyhex)
		die("no MAC key: set WIRE_KEY");
	uint8_t *key;
	size_t keylen;
	if (hex_decode(keyhex, &key, &keylen))
		die("MAC key is not hex");
	if (keylen < 16)
		die("MAC key is %zu bytes, want at least 16", keylen);

	struct relay r = {0};
	uint8_t egress_ip[4];
	uint16_t egress_port;
	parse_addr("-listen", o.listen, r.listen_ip, &r.listen_port);
	parse_addr("-egress", o.egress, egress_ip, &egress_port);
	if (egress_port == 0)
		egress_port = r.listen_port;
	r.batch = (uint32_t)o.batch;
	r.verifier = verifier_new(key, keylen);
	if (!r.verifier)
		die("out of memory");

	uint8_t src_mac[6], peer_mac[6];
	char peer_ip[64];
	if (iface_mac(o.out, src_mac))
		die("interface %s: %s", o.out, strerror(errno));
	if (next_hop(o.out, o.next_hop, peer_mac, peer_ip))
		die("no next hop on %s", o.out);
	builder_init(&r.build, src_mac, peer_mac, egress_ip, egress_port, (uint8_t)o.ttl, o.csum);

	/* A clean exit closes these in reverse order. An error exits through
	 * die, which leaves the fds and links to the kernel and the RSS table to
	 * rss_collapse's atexit handler. */
	if (o.rss) {
		if (o.queue != 0)
			die("-rss can only steer onto queue 0, not %d; pass -rss=false and steer it yourself", o.queue);
		int rc = rss_collapse(o.in);
		if (rc)
			die("collapse the RSS table of %s: %s", o.in, strerror(-rc));
	}
	struct xdp_iface xin, xout;
	int rc;
	if ((rc = xdp_attach_filter(&xin, o.in)))
		die("attach the XDP program to %s: %s", o.in, strerror(-rc));
	if ((rc = xdp_add_addr_port(&xin, r.listen_ip, r.listen_port)))
		die("tell the XDP program about %s: %s", o.listen, strerror(-rc));
	uint32_t half = (uint32_t)o.frames / 2;
	struct xsk_config rxc = {
		.queue = (uint32_t)o.queue, .num_frames = (uint32_t)o.frames,
		.rx_size = half, .tx_size = half, .cq_size = half, .batch = r.batch,
		.prefer_zerocopy = strcmp(o.mode, "copy") != 0,
		.no_fallback = strcmp(o.mode, "zerocopy") == 0,
	};
	if ((rc = xsk_open(&r.rx, rxc, &xin)))
		die("open queue %d on %s: %s", o.queue, o.in, strerror(-rc));
	if ((rc = xdp_attach_pass(&xout, o.out)))
		die("prepare %s for AF_XDP TX: %s", o.out, strerror(-rc));
	struct xsk_config txc = {
		.queue = (uint32_t)o.queue, .num_frames = (uint32_t)o.frames,
		.tx_size = half, .cq_size = half, .batch = r.batch,
		.tx_only = true, .prefer_zerocopy = strcmp(o.mode, "copy") != 0,
		.no_fallback = strcmp(o.mode, "zerocopy") == 0,
	};
	if (o.shared_umem)
		rc = xsk_open_shared(&r.tx, txc, &xout, &r.rx);
	else
		rc = xsk_open(&r.tx, txc, &xout);
	if (rc)
		die("open TX queue %d on %s: %s", o.queue, o.out, strerror(-rc));

	r.offload = o.csum_offload && o.csum && r.tx.csum_offload;

	printf("c_afxdp: receiving on %s (%s queue %d), sending from %d.%d.%d.%d:%d (%s)\n",
	       o.listen, o.in, o.queue, egress_ip[0], egress_ip[1], egress_ip[2], egress_ip[3],
	       egress_port, o.out);
	printf("  AF_XDP in C, one thread%s; rx zerocopy=%s, tx zerocopy=%s, batch %d (-xdp-mode %s)\n",
	       o.shared_umem ? ", one UMEM shared by both sockets" : "",
	       r.rx.zerocopy ? "true" : "false", r.tx.zerocopy ? "true" : "false", o.batch, o.mode);
	printf("  %d UMEM frames%s; next hop %s is %02x:%02x:%02x:%02x:%02x:%02x; UDP checksums %s\n",
	       o.frames, o.shared_umem ? "" : " per socket", peer_ip, peer_mac[0], peer_mac[1], peer_mac[2], peer_mac[3], peer_mac[4],
	       peer_mac[5], o.csum ? "true" : "false");
	if (r.offload && o.shared_umem) {
		printf("  UDP checksum offloaded to the NIC: the payload is read once, for the MAC, and never copied\n");
	} else if (o.csum && o.shared_umem) {
		printf("  UDP checksum on the CPU: the payload is read twice, and never copied\n");
		if (o.csum_offload)
			printf("  note: the device does not offer checksum offload on this queue\n");
	} else if (r.offload) {
		printf("  UDP checksum offloaded to the NIC: the payload is walked once, for the MAC\n");
	} else if (o.csum) {
		printf("  UDP checksum folded into the copy: two walks over the payload, not three\n");
		if (o.csum_offload)
			printf("  note: the device does not offer checksum offload on this queue\n");
	}
	printf(o.rss ? "  RSS collapsed onto queue %d for the run\n\n"
		     : "  RSS left alone: this socket sees only its share of the hash\n\n", o.queue);
	if (!r.rx.zerocopy && strcmp(o.mode, "copy") != 0)
		printf("  note: the receive queue fell back to copy mode\n\n");

	if (o.cpu >= 0) {
		cpu_set_t set;
		CPU_ZERO(&set);
		CPU_SET(o.cpu, &set);
		if (sched_setaffinity(0, sizeof set, &set))
			die("pin to CPU %d: %s", o.cpu, strerror(errno));
	}

	double start = now();
	const char *err = o.shared_umem ? forward_zc(&r, o.stats_s, start)
					: forward(&r, o.stats_s, start);
	summary(&r.c, now() - start, &r.rx, &r.tx);
	if (err)
		die("%s", err);

	xsk_close(&r.tx);
	xdp_close(&xout);
	xsk_close(&r.rx);
	xdp_close(&xin);
	return 0;
}
