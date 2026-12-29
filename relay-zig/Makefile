# zig_afxdp: the AF_XDP relay in Zig.
#
#   make                          -> ../bin/zig_afxdp
#   make OUT=/somewhere/zig_afxdp -> there (what cmd/run and the
#                                    acceptance suite do)
#   make test                     -> zig build test
#   make lint                     -> zig fmt --check and zig ast-check
#
# Needs Zig 0.17.1 and libbpf. cmd/run and the acceptance suite build under
# sudo; zig then runs as the invoking user, so its caches stay theirs, and
# only the copy into OUT runs as root.
OUT ?= ../bin/zig_afxdp
OPTIMIZE ?= ReleaseFast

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
ZIG ?= $(firstword $(wildcard $(BUILD_HOME)/.local/opt/zig-0.17.1/zig) zig)

$(OUT): FORCE
	$(AS_USER) $(ZIG) build -Doptimize=$(OPTIMIZE) -Dcpu=native
	@mkdir -p $(dir $(OUT))
	install -m 0755 zig-out/bin/zig_afxdp $(OUT)

.PHONY: all
all: $(OUT)

.PHONY: test
test:
	$(AS_USER) $(ZIG) build test

.PHONY: lint
lint:
	$(AS_USER) $(ZIG) fmt --check --ast-check build.zig build.zig.zon src

.PHONY: FORCE
FORCE:
