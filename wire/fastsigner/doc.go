// Package fastsigner provides the experimental
// HMAC-SHA256 implementation measured by cmd/go_afxdp_o.
// Other relays use [github.com/romshark/toy-relay-afxdp/wire.Signer].
//
// It reimplements HMAC and copies Go's SHA-256 assembly because crypto/internal cannot
// be imported or linked. Tests compare every supported packet length with
// crypto/hmac. The API serves cmd/go_afxdp_o and may change with that command.
//
// Use [github.com/romshark/toy-relay-afxdp/wire.Signer] outside measurements of HMAC
// implementation overhead.
package fastsigner
