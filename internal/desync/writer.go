package desync

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

// TCPFakeWriter sends the fake TCP segments desyncers build.
type TCPFakeWriter interface {
	WriteTCP(seg inject.TCPSegment) error
}

// UDPFakeWriter sends the fake UDP datagrams desyncers build.
type UDPFakeWriter interface {
	WriteUDP(d inject.UDPDatagram) error
}

// errHopLimitZero refuses a packet with hop limit 0, as inject.Packet
// requires.
var errHopLimitZero = errors.New("hop limit 0")

// Senders are the senders that crafted packets leave through, one per
// address family. A nil one means packets of its family cannot be sent.
type Senders struct {
	V4, V6 inject.Sender
}

var (
	_ TCPFakeWriter = Senders{}
	_ UDPFakeWriter = Senders{}
)

// WriteTCP builds seg and sends it through the sender of its destination's
// family. A HopLimit of 0 is refused.
func (s Senders) WriteTCP(seg inject.TCPSegment) error {
	sender, err := s.senderFor(seg.HopLimit, seg.Src.Addr(), seg.Dst.Addr())
	if err != nil {
		return err
	}
	p, err := inject.TCPPacket(seg)
	if err != nil {
		return err
	}
	return sender.Send(p)
}

// WriteUDP builds d and sends it through the sender of its destination's
// family. A HopLimit of 0 is refused.
func (s Senders) WriteUDP(d inject.UDPDatagram) error {
	sender, err := s.senderFor(d.HopLimit, d.Src.Addr(), d.Dst.Addr())
	if err != nil {
		return err
	}
	p, err := inject.UDPPacket(d)
	if err != nil {
		return err
	}
	return sender.Send(p)
}

// senderFor returns the sender that a packet from src to dst with hop
// limit ttl leaves through: the one of dst's family.
func (s Senders) senderFor(ttl uint8, src, dst netip.Addr) (inject.Sender, error) {
	if ttl == 0 {
		return nil, errHopLimitZero
	}
	if src.Is4() != dst.Is4() {
		return nil, fmt.Errorf("addresses %v -> %v differ in family", src, dst)
	}

	sender, fam := s.V4, netutil.FamilyV4
	if !dst.Is4() {
		sender, fam = s.V6, netutil.FamilyV6
	}
	if sender == nil {
		return nil, fmt.Errorf("no %v sender for %v", fam, dst)
	}
	return sender, nil
}

// tcpEndpoints returns the endpoints of a TCP packet with hop limit ttl
// from src to dst, which must be *net.TCPAddr. IPv4-mapped addresses are
// unmapped.
func tcpEndpoints(
	src, dst net.Addr,
	ttl uint8,
) (netip.AddrPort, netip.AddrPort, error) {
	srcTCP, ok := src.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("src is not *net.TCPAddr")
	}
	dstTCP, ok := dst.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("dst is not *net.TCPAddr")
	}
	return endpoints(srcTCP.IP, srcTCP.Port, dstTCP.IP, dstTCP.Port, ttl)
}

// udpEndpoints returns the endpoints of a UDP packet with hop limit ttl
// from src to dst, which must be *net.UDPAddr. IPv4-mapped addresses are
// unmapped.
func udpEndpoints(
	src, dst net.Addr,
	ttl uint8,
) (netip.AddrPort, netip.AddrPort, error) {
	srcUDP, ok := src.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("src is not *net.UDPAddr")
	}
	dstUDP, ok := dst.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("dst is not *net.UDPAddr")
	}
	return endpoints(srcUDP.IP, srcUDP.Port, dstUDP.IP, dstUDP.Port, ttl)
}

// endpoints returns the unmapped endpoints of a packet with hop limit ttl
// from srcIP:srcPort to dstIP:dstPort. A ttl of 0 is refused.
func endpoints(
	srcIP net.IP,
	srcPort int,
	dstIP net.IP,
	dstPort int,
	ttl uint8,
) (netip.AddrPort, netip.AddrPort, error) {
	if ttl == 0 {
		return netip.AddrPort{}, netip.AddrPort{}, errHopLimitZero
	}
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
