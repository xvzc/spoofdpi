// Package desync desyncs DPI from the real flow: it sends fake packets that
// DPI takes for part of the flow but the server never accepts, and,
// for TLS, splits the Client Hello. It also learns, from the packets it
// captures, the hop counts that set the TTL of the fakes and the TCP
// sequence numbers that place them in the flow.
package desync

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// FakeCapability says which destinations fake packets can be sent to. A
// desyncer with a nil FakeCapability sends them to every destination.
type FakeCapability interface {
	// Check returns nil when fake packets can be sent to dst, and why not
	// otherwise.
	Check(dst net.IP) error
}

// tcpEndpoints returns the endpoints of a TCP packet from src to dst, which
// must be *net.TCPAddr. IPv4-mapped addresses are unmapped.
func tcpEndpoints(src, dst net.Addr) (netip.AddrPort, netip.AddrPort, error) {
	srcTCP, ok := src.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("src is not *net.TCPAddr")
	}
	dstTCP, ok := dst.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("dst is not *net.TCPAddr")
	}
	return endpoints(srcTCP.IP, srcTCP.Port, dstTCP.IP, dstTCP.Port)
}

// udpEndpoints returns the endpoints of a UDP packet from src to dst, which
// must be *net.UDPAddr. IPv4-mapped addresses are unmapped.
func udpEndpoints(src, dst net.Addr) (netip.AddrPort, netip.AddrPort, error) {
	srcUDP, ok := src.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("src is not *net.UDPAddr")
	}
	dstUDP, ok := dst.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("dst is not *net.UDPAddr")
	}
	return endpoints(srcUDP.IP, srcUDP.Port, dstUDP.IP, dstUDP.Port)
}

// endpoints returns the unmapped endpoints of a packet from srcIP:srcPort
// to dstIP:dstPort.
func endpoints(
	srcIP net.IP,
	srcPort int,
	dstIP net.IP,
	dstPort int,
) (netip.AddrPort, netip.AddrPort, error) {
	srcAddr, srcOK := netip.AddrFromSlice(srcIP)
	dstAddr, dstOK := netip.AddrFromSlice(dstIP)
	if !srcOK || !dstOK {
		return netip.AddrPort{}, netip.AddrPort{},
			fmt.Errorf("invalid addresses %v -> %v", srcIP, dstIP)
	}
	return netip.AddrPortFrom(srcAddr.Unmap(), uint16(srcPort)),
		netip.AddrPortFrom(dstAddr.Unmap(), uint16(dstPort)),
		nil
}
