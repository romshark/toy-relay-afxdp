// Package wire defines the checked-datagram format.
//
// The packet carries its authenticator and forwarding destination.
// A relay needs no routing table or per-flow state.
//
// The MAC comes first and covers every byte after it.
// The format sits inside a UDP datagram:
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                                                               |
//	+                                                               +
//	|                                                               |
//	+                          MAC (16 bytes)                       +
//	|                                                               |
//	+                                                               +
//	|                                                               |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                  Destination IPv4 address                     |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|      Destination UDP port     |    Version    |   Reserved    |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                          Payload ...                          |
//
//	MAC = HMAC-SHA256(key, packet[MACLen:])[:MACLen]
//
// A relay runs [ParseHeader], checks the MAC, and forwards the payload to the
// header's destination. It drops packets that fail either check and removes
// the checked-datagram header before forwarding.
package wire
