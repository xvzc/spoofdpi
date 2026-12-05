package netif

import (
	"fmt"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// The functions below change the kernel's addresses and links over
// netlink, which needs CAP_NET_ADMIN. A failure the kernel reports wraps
// its syscall.Errno, so that callers can test it with errors.Is:
// syscall.EEXIST for an add of an existing address,
// syscall.EADDRNOTAVAIL for a delete of a missing one and syscall.ENODEV
// for a missing link.

// Address is an address of a Linux link, as `ip addr add
// Local/PrefixLength peer Peer dev <Index>` sets it.
type Address struct {
	// Index is the interface index of the link.
	Index int
	// Local is the address of the link (IFA_LOCAL).
	Local netip.Addr
	// Peer is the address of the other end of a point-to-point link
	// (IFA_ADDRESS). The zero Addr means none: IFA_ADDRESS is then Local.
	Peer netip.Addr
	// PrefixLength is the prefix length of Peer, or of Local without a
	// peer. ip uses the full address length when none is given.
	PrefixLength int
}

func (a Address) String() string {
	s := fmt.Sprintf("%s/%d", a.Local, a.PrefixLength)
	if a.Peer.IsValid() {
		s = fmt.Sprintf("%s peer %s/%d", a.Local, a.Peer, a.PrefixLength)
	}
	return fmt.Sprintf("%s dev %d", s, a.Index)
}

// netlinkAddressMessage returns a as netlink sends it.
func netlinkAddressMessage(a Address) netlink.AddressMessage {
	return netlink.AddressMessage{
		Index:        a.Index,
		Local:        a.Local,
		Peer:         a.Peer,
		PrefixLength: a.PrefixLength,
	}
}

// AddAddress adds a to its link, like `ip addr add`.
func AddAddress(a Address) error {
	if err := netlink.AddAddress(netlinkAddressMessage(a)); err != nil {
		return fmt.Errorf("add address %s: %w", a, err)
	}
	return nil
}

// DeleteAddress deletes a from its link, like `ip addr del`.
func DeleteAddress(a Address) error {
	if err := netlink.DeleteAddress(netlinkAddressMessage(a)); err != nil {
		return fmt.Errorf("delete address %s: %w", a, err)
	}
	return nil
}

// SetUp sets the link with index up, like `ip link set up`.
func SetUp(index int) error {
	if err := netlink.SetLinkState(index, true); err != nil {
		return fmt.Errorf("set link %d up: %w", index, err)
	}
	return nil
}

// SetDown sets the link with index down, like `ip link set down`.
func SetDown(index int) error {
	if err := netlink.SetLinkState(index, false); err != nil {
		return fmt.Errorf("set link %d down: %w", index, err)
	}
	return nil
}

// SetIPv6AddressGenerationNone stops the kernel from making IPv6 addresses
// on the link with index, like `ip link set dev <dev> addrgenmode none`.
// It must be called before the link is set up: an address that the kernel
// already made stays.
func SetIPv6AddressGenerationNone(index int) error {
	if err := netlink.SetLinkIPv6AddressGenerationNone(index); err != nil {
		return fmt.Errorf("set link %d addrgenmode none: %w", index, err)
	}
	return nil
}
