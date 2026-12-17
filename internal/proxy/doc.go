// Package proxy holds what the HTTP, SOCKS5 and TUN proxies share: the TCP
// accept loop with its connection tracking and shutdown, the policy that
// selects the connection settings of a destination from the rules, the
// resolution of a destination host to the addresses to dial, the assembly of
// a QUIC ClientHello from datagrams, and the logging of TLS alerts. The
// proxies themselves are in its subpackages.
package proxy
