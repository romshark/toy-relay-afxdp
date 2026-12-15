GO ?= go
BIN := bin

COMMANDS := loadgen go_udp go_udp_o go_afpacket go_afxdp go_afxdp_o run perfstat

.PHONY: all
all: $(COMMANDS:%=$(BIN)/%) $(BIN)/c_afxdp $(BIN)/rs_afxdp $(BIN)/zig_afxdp

$(BIN)/%: FORCE
	@mkdir -p $(BIN)
	$(GO) build -o $@ ./cmd/$*

# The C relay has its own Makefile; see relay-c/. This builds the one binary.
# The deployments that are it with different flags, c_afxdp_cp, c_afxdp_zc
# and c_afxdp_su, are built into bin/ by cmd/run, from the same source.
$(BIN)/c_afxdp: FORCE
	@$(MAKE) -s -C relay-c OUT=$(abspath $@)

# So does the Rust relay; see relay-rs/. It needs cargo, which rustup puts in
# ~/.cargo/bin and nowhere on PATH; the Makefile there looks for it.
$(BIN)/rs_afxdp: FORCE
	@$(MAKE) -s -C relay-rs OUT=$(abspath $@)

# And the Zig relay; see relay-zig/. It needs Zig 0.17.1, which the Makefile
# there looks for in ~/.local/opt/zig-0.17.1 before PATH, and libbpf.
$(BIN)/zig_afxdp: FORCE
	@$(MAKE) -s -C relay-zig OUT=$(abspath $@)

# Benchmark relay implementations on the rig. With no IMPL it sweeps every
# implementation the rig can host, in registry order. Needs root for
# `ip netns exec`, so build as the invoking user and run only the binary under
# sudo, keeping the module and build caches out of root's ownership.
#   make bench
#   make bench IMPL=go_udp
#   make bench IMPL="c_afxdp_cp c_afxdp_zc c_afxdp_su"
#   make bench IMPL="go_udp go_afxdp_zc"
#   make bench IMPL=go_udp ARGS="-rates 1000,0 -profile profiles/mtu.json"
IMPL ?=
ARGS ?=
.PHONY: bench
bench: $(BIN)/run $(BIN)/loadgen
	sudo $(BIN)/run $(ARGS) $(IMPL)

# Regenerate the CPU profiles that profile-guided optimisation builds from.
# Needs the rig and root, like bench; the binaries are built as the invoking
# user first so the caches stay out of root's ownership. With no IMPL it does
# all five Go relays, baselines included; scripts/pgo.sh says why.
#   make pgo
#   make pgo IMPL=go_udp_o
.PHONY: pgo
pgo: all
	sudo GO=$$(command -v $(GO)) ./scripts/pgo.sh $(IMPL)
	$(MAKE) all

.PHONY: test
test:
	$(GO) test ./...
	@$(MAKE) -s -C relay-c test
	@$(MAKE) -s -C relay-rs test
	@$(MAKE) -s -C relay-zig test

# The rig half of the acceptance suite needs root, for setns and for
# `ip netns exec`. Build the test binary as the invoking user and run only that
# under sudo. The suite then builds each relay itself, as root, into a
# temporary directory; sudo sets HOME to root's, so those builds use root's
# module and build caches and the invoking user's stay theirs.
.PHONY: acceptance
acceptance:
	$(GO) test -c -o $(BIN)/acceptance.test ./acceptance
	cd acceptance && sudo ../$(BIN)/acceptance.test -test.v

# Static analysis, one language at a time, each gated: a finding fails the build.
# What runs where:
#
#   Go    gofmt, go vet, golangci-lint (errcheck, staticcheck, ineffassign,
#         unused, errorlint and the rest; see .golangci.yml), staticcheck on
#         its own because it moves faster than golangci-lint vendors it
#   C     clang and gcc at -Werror, clang-tidy, cppcheck; see relay-c/.clang-tidy
#   Rust  cargo fmt --check and clippy -D warnings
#   Zig   zig fmt --check --ast-check; the compiler itself refuses unused
#         locals, shadowing and discarded errors
#
# The two Go tools are installed with `go install`, so they are built against
# whichever toolchain is on PATH; a golangci-lint built by an older Go refuses
# to run at all. `make lint-tools` reinstalls both. Every tool here is skipped
# with a note if it's missing, so the target is useful on a machine that has
# only some of them, but nothing is skipped silently. Each test is an `if`,
# not `command -v X && X || echo skipped`: that form reports a finding as a
# missing tool and exits 0, which is a lint gate that does not gate.
GOLANGCI ?= golangci-lint
STATICCHECK ?= staticcheck

.PHONY: lint
lint: lint-go lint-c lint-rust lint-zig

.PHONY: lint-go
lint-go:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	$(GO) vet ./...
	@if command -v $(GOLANGCI) >/dev/null 2>&1; then $(GOLANGCI) run ./...; \
	else echo "lint: no $(GOLANGCI), skipped (make lint-tools)"; fi
	@if command -v $(STATICCHECK) >/dev/null 2>&1; then $(STATICCHECK) ./...; \
	else echo "lint: no $(STATICCHECK), skipped (make lint-tools)"; fi

.PHONY: lint-c
lint-c:
	@$(MAKE) -s -C relay-c lint

.PHONY: lint-rust
lint-rust:
	@$(MAKE) -s -C relay-rs lint

.PHONY: lint-zig
lint-zig:
	@$(MAKE) -s -C relay-zig lint

# The Go linters, built against the toolchain in $(GO). clang-tidy and cppcheck
# are distribution packages: apt install clang-tidy cppcheck.
.PHONY: lint-tools
lint-tools:
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
	$(GO) install honnef.co/go/tools/cmd/staticcheck@latest

.PHONY: clean
clean:
	$(GO) clean
	rm -rf $(BIN)
	@$(MAKE) -s -C relay-rs clean

.PHONY: FORCE
FORCE:
