//go:build !amd64 || purego

package fastsigner

// Only amd64 has the assembly; everywhere else Signer is correct and slow,
// and the relays that use it say so in their banner through [Backend].
const useSHANI, useAVX2 = false, false

// block runs the compression function over the whole blocks of p.
func block(st *shaState, p []byte) { blockGeneric(st, p) }
