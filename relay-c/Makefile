# c_afxdp: the AF_XDP relay in C. One compiler invocation, no
# intermediates, so `make clean` at the top has nothing here to clean.
#
#   make                         -> ../bin/c_afxdp
#   make OUT=/somewhere/c_afxdp  -> there (what cmd/run and the
#                                   acceptance suite do)
#   make test                    -> unit tests, then again under ASan and
#                                   UBSan with clang and gcc
#   make lint                    -> clang and gcc at -Werror, gcc -fanalyzer,
#                                   clang-tidy, cppcheck; see the lint target
#
# Needs libbpf (to load the XDP object), libcrypto (SHA-256 with SHA-NI), and
# kernel headers new enough to know struct xsk_tx_metadata (6.8).
# clang when it's there, gcc otherwise, at -O2 -march=native: the fastest of
# the builds measured on the rig at 66-byte frames. The table is in README.md
# ("Build"). The
# HMAC is OpenSSL's and memcpy is glibc's, so these flags reach only the rings,
# the parsing and the frame building.
#
# make predefines CC, so `CC ?=` would never take: the test is whether the
# value is make's own default or something the user set.
ifeq ($(origin CC),default)
CC := $(shell command -v clang >/dev/null 2>&1 && echo clang || echo gcc)
endif
OUT ?= ../bin/c_afxdp
# Split so that a CFLAGS from the environment cannot take the warnings and
# -D_GNU_SOURCE with it. -march=native is in the overridable half on purpose: a
# distribution building for another machine has to be able to drop it, and the
# README says it's one of the things being compared. A build that silently
# lost its optimisation flags would report the wrong number.
CFLAGS ?= -O2 -march=native
BASE_CFLAGS := -Wall -Wextra -Wno-unused-parameter -D_GNU_SOURCE
ALL_CFLAGS := $(CFLAGS) $(BASE_CFLAGS)
CPPFLAGS := $(shell pkg-config --cflags libbpf libcrypto)
LIBS := $(shell pkg-config --libs libbpf libcrypto)

SRCS := main.c xsk.c xdp.c net.c wire.c ether.c flags.c sockfilter.S
# The C sources the static analysers read: every .c, the tests included, since
# a test that does not compile clean is a test nobody will keep clean.
LINT_SRCS := main.c xsk.c xdp.c net.c wire.c ether.c flags.c test.c
BPF := ../underlay/ebpf/sockfilter_bpfel.o

$(OUT): $(SRCS) relay.h $(BPF)
	@mkdir -p $(dir $(OUT))
	$(CC) $(CPPFLAGS) $(ALL_CFLAGS) $(LDFLAGS) -o $@ $(SRCS) $(LIBS)

.PHONY: all
all: $(OUT)

# The unit tests, over the parts that have to agree byte for byte with the Go
# and Rust relays: the checksums, the frame builder and parser, the key
# decoder, the MAC and the neighbour-table parser. They link the relay's own
# sources, minus main.c, and need no NIC and no root, so they run in the same
# loop as `go test` and `cargo test`. The forwarding loop is not here; the
# acceptance suite tests that against the same sink as every other
# implementation.
#
#   make -C relay-c test
TEST_SRCS := test.c wire.c ether.c net.c flags.c
TEST_BIN := ../bin/c_afxdp_test

# The same tests again under AddressSanitizer and UndefinedBehaviorSanitizer,
# once per compiler. The Go and Rust relays bounds-check this parsing and
# checksum code at run time; C does not, and an out-of-bounds read or a
# misaligned load would otherwise pass the tests. -fno-sanitize-recover makes
# the first finding fail the run. A sanitized run prints its output only when
# it fails.
SAN_CFLAGS := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
	-fno-sanitize-recover=all

.PHONY: test
test:
	@mkdir -p $(dir $(TEST_BIN))
	@$(CC) $(CPPFLAGS) $(ALL_CFLAGS) $(LDFLAGS) -o $(TEST_BIN) $(TEST_SRCS) $(LIBS)
	@$(TEST_BIN)
	@for cc in clang gcc; do \
		command -v $$cc >/dev/null 2>&1 || { echo "test: no $$cc, sanitizers skipped"; continue; }; \
		echo "  $$cc -fsanitize=address,undefined"; \
		bin=$(TEST_BIN)_san_$$cc; \
		$$cc $(CPPFLAGS) $(SAN_CFLAGS) $(BASE_CFLAGS) $(LDFLAGS) -o $$bin $(TEST_SRCS) $(LIBS) || exit 1; \
		out=$$(UBSAN_OPTIONS=print_stacktrace=1 $$bin 2>&1) || { echo "$$out"; exit 1; }; \
	done

# Static analysis with several tools, because they find different things: the
# compilers' own warnings, clang and gcc each seeing things the other does not,
# two path-sensitive analyzers (clang's through clang-tidy, and gcc's
# -fanalyzer), and cppcheck for a second opinion from a different engine.
# Checks are configured in .clang-tidy; see the comment there for which are off
# and why.
#
# -fanalyzer runs only when gcc generates code. With -fsyntax-only it is
# skipped without a word, which is why that step compiles to /dev/null.
#
#   make lint          -> all of them, first failure stops it
#
# -Wformat-nonliteral is off because quiet_libbpf is a vprintf forwarder, which
# is what a non-literal format string is for. -Wconversion is off because it
# fires 17 times on the printf arithmetic in summary(), all benign.
LINT_CFLAGS := -Wall -Wextra -Wno-unused-parameter -Werror \
	-Wformat=2 -Wno-format-nonliteral -Wshadow -Wstrict-prototypes \
	-Wmissing-prototypes -Wpointer-arith -Wwrite-strings -Wundef -Wvla
TIDY ?= clang-tidy
CPPCHECK ?= cppcheck

.PHONY: lint
lint:
	@for cc in clang gcc; do \
		command -v $$cc >/dev/null 2>&1 || { echo "lint: no $$cc, skipped"; continue; }; \
		echo "  $$cc -Werror"; \
		$$cc -fsyntax-only $(CPPFLAGS) -D_GNU_SOURCE $(LINT_CFLAGS) $(LINT_SRCS) || exit 1; \
	done
	@command -v gcc >/dev/null 2>&1 || { echo "lint: no gcc, -fanalyzer skipped"; exit 0; }; \
		echo "  gcc -fanalyzer"; \
		for f in $(LINT_SRCS); do \
			gcc -fanalyzer -c -o /dev/null $(CPPFLAGS) -D_GNU_SOURCE $(LINT_CFLAGS) $$f || exit 1; \
		done
	@command -v $(TIDY) >/dev/null 2>&1 || { echo "lint: no $(TIDY), skipped"; exit 0; }; \
		echo "  clang-tidy"; \
		log=$$(mktemp); rc=0; \
		for f in $(LINT_SRCS); do \
			$(TIDY) --quiet $$f -- $(CPPFLAGS) -D_GNU_SOURCE -std=gnu11 -O2 \
				-Wno-everything >$$log 2>&1 || rc=1; \
			grep -v 'warnings generated\.$$' $$log || true; \
		done; \
		rm -f $$log; exit $$rc
	@command -v $(CPPCHECK) >/dev/null 2>&1 || { echo "lint: no $(CPPCHECK), skipped"; exit 0; }; \
		echo "  cppcheck"; \
		$(CPPCHECK) --enable=warning,performance,portability \
			--inline-suppr --std=c11 --quiet --error-exitcode=1 \
			$(CPPFLAGS) -D_GNU_SOURCE $(LINT_SRCS)
