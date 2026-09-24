/* The option values the C relay parses the way Go's flag package does, so a
 * command line one relay accepts is one the other two accept: strconv.ParseBool
 * for booleans, time.ParseDuration for -stats, netip.ParseAddrPort for
 * -listen and -egress. Each returns 0 or -EINVAL and leaves the message to
 * main.c, so test.c can pin them without dying. */
#include "relay.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

int parse_go_bool(const char *s, bool *out)
{
	static const char *const yes[] = {"1", "t", "T", "TRUE", "true", "True"};
	static const char *const no[] = {"0", "f", "F", "FALSE", "false", "False"};
	for (size_t i = 0; i < sizeof yes / sizeof *yes; i++) {
		if (!strcmp(s, yes[i])) {
			*out = true;
			return 0;
		}
		if (!strcmp(s, no[i])) {
			*out = false;
			return 0;
		}
	}
	return -EINVAL;
}

static bool is_digit(char c) { return c >= '0' && c <= '9'; }

int parse_go_duration(const char *s, double *secs)
{
	/* Units as time.ParseDuration names them. The two spellings of micro
	 * are U+00B5 and U+03BC, written as their UTF-8 bytes. */
	static const struct {
		const char *name;
		double secs;
	} units[] = {
		{"ns", 1e-9}, {"us", 1e-6}, {"\xc2\xb5s", 1e-6}, {"\xce\xbcs", 1e-6},
		{"ms", 1e-3}, {"s", 1},     {"m", 60},           {"h", 3600},
	};
	const char *p = s;
	bool neg = false;
	if (*p == '-' || *p == '+') {
		neg = *p == '-';
		p++;
	}
	if (!strcmp(p, "0")) {
		*secs = 0;
		return 0;
	}
	if (!*p)
		return -EINVAL;
	double total = 0;
	while (*p) {
		double v = 0, scale = 1;
		bool digits = false;
		for (; is_digit(*p); p++, digits = true)
			v = v * 10 + (*p - '0');
		if (*p == '.')
			for (p++; is_digit(*p); p++, digits = true)
				v += (*p - '0') * (scale /= 10);
		if (!digits)
			return -EINVAL;
		size_t n = 0;
		while (p[n] && p[n] != '.' && !is_digit(p[n]))
			n++;
		size_t u = 0;
		while (u < sizeof units / sizeof *units &&
		       (strlen(units[u].name) != n || strncmp(p, units[u].name, n) != 0))
			u++;
		if (u == sizeof units / sizeof *units)
			return -EINVAL;
		total += v * units[u].secs;
		p += n;
	}
	*secs = neg ? -total : total;
	return 0;
}

int parse_addr_port(const char *s, uint8_t ip[4], uint16_t *port)
{
	char host[INET_ADDRSTRLEN];
	const char *colon = strrchr(s, ':');
	if (!colon || (size_t)(colon - s) >= sizeof host)
		return -EINVAL;
	memcpy(host, s, (size_t)(colon - s));
	host[colon - s] = 0;
	if (inet_pton(AF_INET, host, ip) != 1)
		return -EINVAL;
	const char *p = colon + 1;
	if (!*p)
		return -EINVAL;
	unsigned long v = 0;
	for (; *p; p++) {
		if (!is_digit(*p))
			return -EINVAL;
		v = v * 10 + (unsigned long)(*p - '0');
		if (v > 65535)
			return -EINVAL;
	}
	*port = (uint16_t)v;
	return 0;
}
