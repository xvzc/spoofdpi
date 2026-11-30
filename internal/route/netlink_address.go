package route

import (
	"fmt"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/route/netlink"
)

// InterfaceAddr is an address of a Linux link, as `ip addr add Local/PrefixLen
// peer Peer dev <Index>` sets it.
type InterfaceAddr struct {
	// Index is the interface index of the link.
	Index int
	// Local is the address of the link (IFA_LOCAL).
	Local netip.Addr
	// Peer is the address of the other end of a point-to-point link
	// (IFA_ADDRESS). The zero Addr means none: IFA_ADDRESS is then Local.
	Peer netip.Addr
	// PrefixLen is the prefix length of Peer, or of Local without a peer.
	// ip uses the full address length when none is given.
	PrefixLen int
}

func (a InterfaceAddr) String() string {
	s := fmt.Sprintf("%s/%d", a.Local, a.PrefixLen)
	if a.Peer.IsValid() {
		s = fmt.Sprintf("%s peer %s/%d", a.Local, a.Peer, a.PrefixLen)
	}
	return fmt.Sprintf("%s dev %d", s, a.Index)
}

// netlinkAddressMessage returns a as netlink sends it.
func netlinkAddressMessage(a InterfaceAddr) netlink.AddressMessage {
	return netlink.AddressMessage{
		Index:        a.Index,
		Local:        a.Local,
		Peer:         a.Peer,
		PrefixLength: a.PrefixLen,
	}
}
