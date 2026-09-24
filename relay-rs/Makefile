# rs_afxdp: the AF_XDP relay in Rust.
#
#   make                          -> ../bin/rs_afxdp
#   make OUT=/somewhere/rs_afxdp  -> there (what cmd/run and the
#                                    acceptance suite do)
#   make test                     -> cargo test
#   make lint                     -> rustfmt and clippy, warnings denied
#
# Needs a Rust toolchain (rustup.rs; 1.88 or later) and nothing else: the XDP
# object is loaded by aya, which speaks the bpf syscall itself, and the HMAC is
# RustCrypto's, so there is no libbpf and no libcrypto to find. The two
# committed BPF objects it embeds are built elsewhere: bpf/xdp_pass.o from
# bpf/xdp_pass.c, and ../underlay/ebpf/sockfilter_bpfel.o, whose rebuild
# underlay/README.md describes.
#
# cmd/run and the acceptance suite build under sudo, and rustup installs per
# user, so root usually has no cargo. Under sudo the build therefore runs as
# the user who invoked it, with their toolchain, their registry cache and their
# target/, and only the copy into OUT runs as root. Cargo's own defaults do
# the rest: .cargo/config.toml here sets -C target-cpu=native, and the
# release profile in Cargo.toml is the build.
OUT ?= ../bin/rs_afxdp

ifeq ($(shell id -u),0)
ifneq ($(SUDO_USER),)
BUILD_USER := $(SUDO_USER)
endif
endif
BUILD_USER ?= $(shell id -un)
BUILD_HOME := $(shell getent passwd $(BUILD_USER) | cut -d: -f6)
ifneq ($(BUILD_USER),$(shell id -un))
AS_USER := runuser -u $(BUILD_USER) -- env HOME=$(BUILD_HOME)
endif
# rustup's default install does not put cargo on PATH until the shell is
# restarted, and sudo's secure_path never has it; look where rustup puts it.
CARGO ?= $(shell command -v cargo 2>/dev/null || echo $(BUILD_HOME)/.cargo/bin/cargo)

$(OUT): FORCE
	$(AS_USER) $(CARGO) build --release --quiet
	@mkdir -p $(dir $(OUT))
	install -m 0755 target/release/rs_afxdp $(OUT)

.PHONY: all
all: $(OUT)

.PHONY: test
test:
	$(AS_USER) $(CARGO) test --quiet

.PHONY: lint
lint:
	$(AS_USER) $(CARGO) fmt --check
	$(AS_USER) $(CARGO) clippy --all-targets --quiet -- -D warnings

.PHONY: clean
clean:
	$(AS_USER) $(CARGO) clean

.PHONY: FORCE
FORCE:
