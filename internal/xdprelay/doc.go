// Package xdprelay configures the AF_XDP relays.
//
// It parses flags, opens sockets, attaches XDP, steers RSS, and reports
// counters. The forwarding loops remain in their commands because they are
// the code being measured.
package xdprelay
