// Package acceptance tests every registered relay implementation against the
// same forwarding rules.
//
// Cases run against [github.com/romshark/toy-relay-afxdp/internal/impls.All] on
// loopback or the rig. Assertions use packets observed at the sink, not relay
// counters.
package acceptance
