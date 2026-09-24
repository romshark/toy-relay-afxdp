//go:build !purego

package fastsigner

import "golang.org/x/sys/cpu"

// The two assembly routines in sha256block_amd64.s, Go's own. Each consumes
// whole 64-byte blocks of p, as many as it holds, and updates st in place.
//
//go:noescape
func blockAVX2(dig *shaState, p []byte)

//go:noescape
func blockSHANI(dig *shaState, p []byte)

// cpuid is in cpuid_amd64.s. golang.org/x/sys/cpu reports every feature the
// routines need except the SHA extensions, so that one bit is read directly.
func cpuid(eaxArg, ecxArg uint32) (eax, ebx, ecx, edx uint32)

// The same selection crypto/internal/fips140/sha256 makes. Variables rather
// than constants so the tests can force the generic path on a machine that
// has the instructions.
var (
	useSHANI = cpu.X86.HasAVX && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3 && hasSHA()
	useAVX2  = cpu.X86.HasAVX && cpu.X86.HasAVX2 && cpu.X86.HasBMI2
)

// hasSHA reports CPUID.(EAX=7,ECX=0):EBX[29], the SHA extensions.
func hasSHA() bool {
	maxLeaf, _, _, _ := cpuid(0, 0)
	if maxLeaf < 7 {
		return false
	}
	_, ebx, _, _ := cpuid(7, 0)
	return ebx&(1<<29) != 0
}

// block runs the compression function over the whole blocks of p.
func block(st *shaState, p []byte) {
	switch {
	case useSHANI:
		blockSHANI(st, p)
	case useAVX2:
		blockAVX2(st, p)
	default:
		blockGeneric(st, p)
	}
}
