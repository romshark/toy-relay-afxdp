#include "relay.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/crypto.h>
#include <openssl/sha.h>

/* HMAC-SHA256 with the key absorbed once. SHA256_CTX is 112 bytes; copying two
 * of them per packet is what makes this cheaper than the one-shot HMAC(): that
 * allocates a context, hashes the key into the pads, and frees it, per call. */
struct verifier {
	SHA256_CTX inner, outer;
};

struct verifier *verifier_new(const uint8_t *key, size_t keylen)
{
	struct verifier *v = calloc(1, sizeof *v);
	if (!v)
		return NULL;
	uint8_t k[SHA256_CBLOCK] = {0};
	if (keylen > SHA256_CBLOCK) {
		SHA256(key, keylen, k);
	} else {
		memcpy(k, key, keylen);
	}
	uint8_t pad[SHA256_CBLOCK];
	for (int i = 0; i < SHA256_CBLOCK; i++)
		pad[i] = k[i] ^ 0x36;
	SHA256_Init(&v->inner);
	SHA256_Update(&v->inner, pad, sizeof pad);
	for (int i = 0; i < SHA256_CBLOCK; i++)
		pad[i] = k[i] ^ 0x5c;
	SHA256_Init(&v->outer);
	SHA256_Update(&v->outer, pad, sizeof pad);
	OPENSSL_cleanse(k, sizeof k);
	OPENSSL_cleanse(pad, sizeof pad);
	return v;
}

bool verifier_ok(struct verifier *v, const uint8_t *pkt, size_t len)
{
	SHA256_CTX c = v->inner;
	uint8_t sum[SHA256_DIGEST_LENGTH];
	SHA256_Update(&c, pkt + WIRE_MAC_LEN, len - WIRE_MAC_LEN);
	SHA256_Final(sum, &c);
	c = v->outer;
	SHA256_Update(&c, sum, sizeof sum);
	SHA256_Final(sum, &c);
	return CRYPTO_memcmp(sum, pkt, WIRE_MAC_LEN) == 0;
}

/* nibble decodes one hex digit without accepting whitespace or signs. */
static int nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

int hex_decode(const char *hex, uint8_t **out, size_t *outlen)
{
	size_t n = strlen(hex);
	if (n % 2)
		return -EINVAL;
	uint8_t *b = malloc(n / 2 + 1);
	if (!b)
		return -ENOMEM;
	for (size_t i = 0; i < n; i += 2) {
		int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
		if (hi < 0 || lo < 0) {
			free(b);
			return -EINVAL;
		}
		b[i / 2] = (uint8_t)(hi << 4 | lo);
	}
	*out = b;
	*outlen = n / 2;
	return 0;
}
