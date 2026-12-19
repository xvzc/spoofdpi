package inject

import (
	"fmt"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// Senders are the senders that crafted packets leave through, one per
// address family. A nil one means packets of its family cannot be sent.
// A packet with a HopLimit of 0 is refused by its sender, as Packet says.
type Senders struct {
	V4, V6 Sender
}

// WriteTCP builds seg and sends it through the sender of its destination's
// family.
func (s Senders) WriteTCP(seg TCPSegment) error {
	sender, err := s.senderFor(seg.Src.Addr(), seg.Dst.Addr())
	if err != nil {
		return err
	}
	p, err := TCPPacket(seg)
	if err != nil {
		return err
	}
	return sender.Send(p)
}

// Send sends the already built p through the sender of its destination's
// family.
func (s Senders) Send(p Packet) error {
	sender, err := s.senderFor(p.Src, p.Dst)
	if err != nil {
		return err
	}
	return sender.Send(p)
}

// WriteUDP builds d and sends it through the sender of its destination's
// family.
func (s Senders) WriteUDP(d UDPDatagram) error {
	sender, err := s.senderFor(d.Src.Addr(), d.Dst.Addr())
	if err != nil {
		return err
	}
	p, err := UDPPacket(d)
	if err != nil {
		return err
	}
	return sender.Send(p)
}

// senderFor returns the sender that a packet from src to dst leaves
// through: the one of dst's family.
func (s Senders) senderFor(src, dst netip.Addr) (Sender, error) {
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
