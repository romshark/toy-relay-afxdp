package main

import "testing"

func TestDemangleV0(t *testing.T) {
	for in, want := range map[string]string{
		"_RNvNtCsenWHR0qH71h_4sha26sha25611compress256":   "sha2::sha256::compress256",
		"_RNvCsf6ukdftT25q_8rs_afxdp7forward":             "rs_afxdp::forward",
		"_RNvMCsggH8meXY1JQ_6rshmacNtB2_8Verifier6verify": "rshmac::Verifier::verify",
		"__memmove_avx512_unaligned_erms":                 "__memmove_avx512_unaligned_erms",
	} {
		if got := demangleV0(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}
