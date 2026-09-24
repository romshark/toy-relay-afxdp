// Package ether parses and builds Ethernet, IPv4,
// and UDP frames for relays below the socket API.
//
// Lower-level Go relays use the same validation and checksum code from this
// package. The frame relays reject what the kernel would not deliver to a
// socket, fragments among them, so that every relay forwards the same checked
// datagrams. The one exception is the IP and UDP checksums, which [Parse]
// does not verify; it says why.
package ether
