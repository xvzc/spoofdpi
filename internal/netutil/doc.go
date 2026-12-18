// Package netutil holds the socket and connection helpers that the proxies
// and the desyncers share. Its files fall into these groups:
//
//   - Address families and addresses: family.go and ip.go name the IP
//     families and normalize addresses, and key.go builds the fixed-size
//     keys of caches and NAT tables.
//   - Dialing: dial.go dials the addresses of a host with Happy Eyeballs.
//   - Socket options: sockopt.go and its OS files set and read the TTL and
//     the segment size, flowlabel.go and its OS files zero the IPv6 flow
//     label, and errno.go and its OS files classify socket errors by errno.
//   - Relaying: relay.go copies a connection or a UDP flow in both
//     directions, and error.go tells a reset by the peer, which is how a
//     DPI blocks a connection, from other errors.
//   - Connection wrappers: conn.go peeks and times out idle connections,
//     and udp_icmp.go keeps a connected UDP socket going after an ICMP
//     error.
package netutil
