# The egress device's XDP_PASS program. The object is committed; this rebuilds
# it from source, which only matters if xdp_pass.c changes. Needs clang with
# the bpf target, which any clang has.
xdp_pass.o: xdp_pass.c
	clang -target bpf -O2 -Wall -c $< -o $@

.PHONY: clean
clean:
	rm -f xdp_pass.o
