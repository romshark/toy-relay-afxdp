/* The XDP program, embedded so the binary is one file, the way the Go relay's
 * bpf2go embedding makes it. It is the same object the Go relay loads. */
	.section .rodata
	.balign 8
	.globl sockfilter_bpfel_o
	.globl sockfilter_bpfel_o_end
sockfilter_bpfel_o:
	.incbin "../underlay/ebpf/sockfilter_bpfel.o"
sockfilter_bpfel_o_end:
	.section .note.GNU-stack,"",@progbits
