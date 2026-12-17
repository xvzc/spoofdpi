package ifinfo

import (
	"fmt"
	"slices"

	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// Lookup returns the link of the interface with index, read with
// RTM_GETLINK.
func Lookup(index int) (Interface, error) {
	l, err := netlink.GetLink(index)
	if err != nil {
		return Interface{}, fmt.Errorf("link %d: %w", index, err)
	}
	return linuxLinkInfo(l), nil
}

// Link kinds (IFLA_INFO_KIND) by Kind.
var (
	physicalLinkKinds = []string{
		"bond", "team", "bridge", "vlan", "macvlan", "macvtap", "ipvlan", "ipvtap",
		"veth", "wwan", "rmnet",
	}
)

// linuxLinkInfo returns the Interface of l. A link without a kind is
// physical, unless it is PPP or loopback.
//
// The tun driver serves both TUN and TAP links under the kind "tun"; a TAP
// link is the one with an Ethernet link type. Both stay Other, not physical, since a
// TAP that carries the default route is almost always an L2 VPN (OpenVPN in
// TAP mode, ZeroTier, tinc), while a VM's TAP sits in a bridge. The detail
// says "tap" so that a misclassification is visible in the logs.
func linuxLinkInfo(l netlink.LinkMessage) Interface {
	detail := "kind=" + l.Kind
	if l.Kind == "" {
		detail = netlink.LinkTypeName(l.Type)
	}
	if l.Kind == "tun" && l.Type == netlink.LinkTypeEthernet {
		detail += " (tap)"
	}
	if l.Flags&netlink.LinkFlagPointToPoint != 0 {
		detail += " p2p"
	}
	return Interface{
		Index:  l.Index,
		Name:   l.Name,
		Kind:   linuxLinkKind(l),
		Detail: detail,
	}
}

func linuxLinkKind(l netlink.LinkMessage) Kind {
	switch {
	case l.Flags&netlink.LinkFlagLoopback != 0 || l.Type == netlink.LinkTypeLoopback:
		return Loopback
	case l.Kind == "ppp" || l.Type == netlink.LinkTypePPP:
		return Other
	case l.Kind == "":
		return Physical
	case slices.Contains(physicalLinkKinds, l.Kind):
		return Physical
	default:
		return Other
	}
}
