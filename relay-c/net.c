#include "relay.h"

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <linux/ethtool.h>
#include <linux/genetlink.h>
#include <linux/netdev.h>
#include <linux/netlink.h>
#include <linux/sockios.h>

int iface_index(const char *name)
{
	unsigned idx = if_nametoindex(name);
	return idx ? (int)idx : -errno;
}

int iface_mac(const char *name, uint8_t mac[6])
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	struct ifreq ifr = {0};
	snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
	int rc = ioctl(fd, SIOCGIFHWADDR, &ifr) < 0 ? -errno : 0;
	close(fd);
	if (rc == 0)
		memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
	return rc;
}

/* next_hop is ether.NextHop: /proc/net/arp, filtered to iface, insisting on
 * exactly one neighbour unless told which. */
int next_hop(const char *iface, const char *want, uint8_t mac[6], char ip_out[64])
{
	FILE *f = fopen("/proc/net/arp", "r");
	if (!f)
		return -errno;
	int rc = next_hop_scan(f, iface, want, mac, ip_out);
	fclose(f);
	return rc;
}

int next_hop_scan(FILE *f, const char *iface, const char *want, uint8_t mac[6],
		  char ip_out[64])
{
	/* An explicitly empty -next-hop "" is no preference, as in
	 * ether.NextHop, not a neighbour named "" that nothing matches. */
	if (want && !*want)
		want = NULL;
	char line[512];
	int found = 0;
	char found_ip[64] = "", found_mac[64] = "";
	/* The first line is the column names, not a neighbour. */
	if (!fgets(line, sizeof line, f))
		return -EINVAL;
	while (fgets(line, sizeof line, f)) {
		char ip[64], hw[64], dev[64], flags[16], type[16], mask[64];
		if (sscanf(line, "%63s %15s %15s %63s %63s %63s", ip, type, flags, hw, mask, dev) != 6)
			continue;
		if (strcmp(dev, iface) != 0 || strcmp(hw, "00:00:00:00:00:00") == 0)
			continue;
		if (want && strcmp(ip, want) != 0)
			continue;
		found++;
		snprintf(found_ip, sizeof found_ip, "%s", ip);
		snprintf(found_mac, sizeof found_mac, "%s", hw);
	}
	if (found == 0) {
		if (want)
			warnf("no neighbour entry for %s on %s; add one with "
			      "`ip neigh replace %s lladdr <mac> dev %s`", want, iface, want, iface);
		else
			warnf("no neighbours on %s to forward to; pass -next-hop", iface);
		return -ENOENT;
	}
	if (found > 1) {
		warnf("%s has %d neighbours; pass -next-hop to choose", iface, found);
		return -EINVAL;
	}
	unsigned m[6];
	/* sscanf's conversion count is checked, and each octet's range after it,
	 * which is the reporting cert-err34-c asks strtoul for. */
	/* NOLINTNEXTLINE(cert-err34-c) */
	if (sscanf(found_mac, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
		return -EINVAL;
	for (int i = 0; i < 6; i++) {
		if (m[i] > 0xff)
			return -EINVAL;
		mac[i] = (uint8_t)m[i];
	}
	snprintf(ip_out, 64, "%s", found_ip);
	return 0;
}

/* The RSS table, as internal/xdprelay/rss.go steers it. That shells out to
 * ethtool -X; this is the ioctl underneath it, and puts back the table it
 * saved. */
struct rss_saved {
	char iface[IFNAMSIZ];
	struct ethtool_rxfh_indir *table; /* as found */
};

static int rss_ioctl(const char *iface, void *data)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	struct ifreq ifr = {0};
	snprintf(ifr.ifr_name, IFNAMSIZ, "%s", iface);
	ifr.ifr_data = data;
	int rc = ioctl(fd, SIOCETHTOOL, &ifr) < 0 ? -errno : 0;
	close(fd);
	return rc;
}

static struct rss_saved *rss_collapsed;

static void rss_restore(void)
{
	struct rss_saved *s = rss_collapsed;
	if (!s)
		return;
	rss_collapsed = NULL;
	int rc = rss_ioctl(s->iface, s->table);
	if (rc)
		warnf("restore the RSS table of %s: %s", s->iface, strerror(-rc));
	free(s->table);
	free(s);
}

int rss_collapse(const char *iface)
{
	struct ethtool_rxnfc rings = {.cmd = ETHTOOL_GRXRINGS};
	int rc = rss_ioctl(iface, &rings);
	if (rc)
		return rc;
	struct ethtool_rxfh_indir probe = {.cmd = ETHTOOL_GRXFHINDIR, .size = 0};
	if ((rc = rss_ioctl(iface, &probe)))
		return rc;
	size_t bytes = sizeof(struct ethtool_rxfh_indir) + probe.size * sizeof(uint32_t);
	struct ethtool_rxfh_indir *found = calloc(1, bytes), *zero = calloc(1, bytes);
	struct rss_saved *s = calloc(1, sizeof *s);
	if (!found || !zero || !s) {
		free(found); free(zero); free(s);
		return -ENOMEM;
	}
	found->cmd = ETHTOOL_GRXFHINDIR;
	found->size = probe.size;
	if ((rc = rss_ioctl(iface, found)))
		goto fail;
	for (uint32_t i = 0; i < found->size; i++) {
		if (rings.data == 0 || found->ring_index[i] != i % rings.data) {
			warnf("the RSS table of %s is not the even spread over its %llu receive rings, "
			      "which is the one table the Go and Rust relays can put back; "
			      "pass -rss=false and steer it yourself", iface, (unsigned long long)rings.data);
			rc = -EINVAL;
			goto fail;
		}
	}
	snprintf(s->iface, IFNAMSIZ, "%s", iface);
	found->cmd = ETHTOOL_SRXFHINDIR;
	s->table = found;
	/* Registered before the table is narrowed: the handler has nothing to
	 * put back until rss_collapsed is set, and setting it after a
	 * successful atexit leaves no window where the table is collapsed and
	 * unregistered. */
	if (atexit(rss_restore)) {
		rc = -ENOMEM;
		goto fail;
	}
	zero->cmd = ETHTOOL_SRXFHINDIR;
	/* calloc left every entry 0, which is queue 0. */
	zero->size = probe.size;
	if ((rc = rss_ioctl(iface, zero)))
		goto fail;
	free(zero);
	rss_collapsed = s;
	return 0;
fail:
	free(found); free(zero); free(s);
	return rc;
}

/* The AF_XDP TX checksum capability, as underlay/afxdp/netdev.go reads it:
 * two generic-netlink round trips, one to resolve the "netdev" family's id and
 * one for NETDEV_CMD_DEV_GET on the interface, whose reply carries
 * NETDEV_A_DEV_XSK_FEATURES. */
struct genl_req {
	struct nlmsghdr nh;
	struct genlmsghdr gh;
	char attrs[256];
};

/* The caller reads buf only when genl_talk returns >= 0, so a failure has to
 * be negative for certain: -errno is not, unless errno is known positive. */
static int genl_fail(void)
{
	int e = errno;
	return e > 0 ? -e : -EIO;
}

/* nl_reply holds one netlink reply. A union, so the reply is aligned for the
 * struct nlmsghdr it starts with. */
union nl_reply {
	struct nlmsghdr nh;
	char b[4096];
};

/* genl_talk sends one request and reads its one reply. NLM_F_ACK is omitted:
 * a GET returns data followed by an ACK, which would remain unread and be
 * mistaken for the next request's response. */
static int genl_talk(int fd, struct genl_req *req, union nl_reply *buf)
{
	if (send(fd, req, req->nh.nlmsg_len, 0) < 0)
		return genl_fail();
	ssize_t n = recv(fd, buf->b, sizeof buf->b, 0);
	if (n < 0)
		return genl_fail();
	struct nlmsghdr *nh = &buf->nh;
	if (!NLMSG_OK(nh, (size_t)n))
		return -EBADMSG;
	if (nh->nlmsg_type == NLMSG_ERROR) {
		struct nlmsgerr *e = NLMSG_DATA(nh);
		return e->error ? e->error : -EBADMSG;
	}
	return (int)n;
}

static void put_attr(struct genl_req *req, uint16_t type, const void *data, uint16_t len)
{
	struct nlattr *a = (struct nlattr *)((char *)req + NLMSG_ALIGN(req->nh.nlmsg_len));
	a->nla_type = type;
	a->nla_len = NLA_HDRLEN + len;
	memcpy((char *)a + NLA_HDRLEN, data, len);
	req->nh.nlmsg_len = NLMSG_ALIGN(req->nh.nlmsg_len) + NLA_ALIGN(a->nla_len);
}

/* find_attr walks the attributes after the genl header of one message and
 * returns the first of type whose payload holds at least min bytes. */
static const struct nlattr *find_attr(const struct nlmsghdr *nh, uint16_t type, size_t min)
{
	const char *p = (const char *)nh + NLMSG_HDRLEN + GENL_HDRLEN;
	const char *end = (const char *)nh + nh->nlmsg_len;
	while (p + NLA_HDRLEN <= end) {
		const struct nlattr *a = (const struct nlattr *)p;
		if (a->nla_len < NLA_HDRLEN || p + a->nla_len > end)
			return NULL;
		if ((a->nla_type & NLA_TYPE_MASK) == type)
			return a->nla_len >= NLA_HDRLEN + min ? a : NULL;
		p += NLA_ALIGN(a->nla_len);
	}
	return NULL;
}

int netdev_tx_checksum(int ifindex, bool *supported)
{
	*supported = false;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	if (fd < 0)
		return -errno;
	union nl_reply buf;
	int rc;

	struct genl_req req = {
		.nh = {.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN), .nlmsg_type = GENL_ID_CTRL,
		       .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1},
		.gh = {.cmd = CTRL_CMD_GETFAMILY, .version = 1},
	};
	const char *name = "netdev";
	put_attr(&req, CTRL_ATTR_FAMILY_NAME, name, (uint16_t)strlen(name) + 1);
	if ((rc = genl_talk(fd, &req, &buf)) < 0)
		goto out;
	uint16_t family;
	const struct nlattr *a = find_attr(&buf.nh, CTRL_ATTR_FAMILY_ID, sizeof family);
	if (!a) {
		rc = -ENOENT;
		goto out;
	}
	memcpy(&family, (const char *)a + NLA_HDRLEN, sizeof family);

	struct genl_req dev = {
		.nh = {.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN), .nlmsg_type = family,
		       .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 2},
		.gh = {.cmd = NETDEV_CMD_DEV_GET, .version = 1},
	};
	uint32_t idx = (uint32_t)ifindex;
	put_attr(&dev, NETDEV_A_DEV_IFINDEX, &idx, sizeof idx);
	if ((rc = genl_talk(fd, &dev, &buf)) < 0)
		goto out;
	uint64_t feats;
	a = find_attr(&buf.nh, NETDEV_A_DEV_XSK_FEATURES, sizeof feats);
	if (a) {
		memcpy(&feats, (const char *)a + NLA_HDRLEN, sizeof feats);
		*supported = (feats & NETDEV_XSK_FLAGS_TX_CHECKSUM) != 0;
	}
	rc = 0;
out:
	close(fd);
	return rc;
}
