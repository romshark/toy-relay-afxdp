// Package main provides perfstat, a hardware-counter report for relay
// deployments.
//
// It runs pinned deployments under identical traffic, reads per-CPU counters
// over fixed windows, and divides them by egress NIC packets from the same
// windows. The Markdown report includes counters per packet, topdown metrics,
// perf symbols, and Go pprof output.
//
//	sudo ./bin/perfstat > perfstat.md
//	sudo ./bin/perfstat -profile profiles/min.json -rates 3400,0 go_afxdp_zc go_afxdp_ozc rs_afxdp_zc
//
// The report goes to stdout, progress to stderr, and raw perf output to
// -out-dir. With no names, perfstat measures every deployment pinned to a CPU.
//
// # What is counted
//
// Per-CPU counting includes kernel work for the relay. Each counter window
// holds at most eight events, grouped by counter constraint so that perf
// multiplexes none of them; the run fails if a counter was not enabled for
// the whole window. The topdown levels are perf's own metric groups and do
// multiplex; the report says by how much. -tsc-ghz overrides the TSC
// frequency read from sysfs. Symbol percentages include perf's instruction
// skid.
package main
