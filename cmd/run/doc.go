// Package main provides the relay benchmark driver.
//
// The command starts each selected deployment, runs the generator at each
// offered rate, and reports NIC and process counters.
//
//	make && sudo ./bin/run go_udp
//
// Build as yourself and run only the binary under sudo: root's PATH usually
// has no go, and a build as root leaves the module cache owned by root.
//
// Named deployments run in argument order. With no names, the command runs
// every deployment supported by the rig.
package main
