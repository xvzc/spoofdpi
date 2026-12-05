package netif

import (
	"slices"

	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// Link kinds (IFLA_INFO_KIND) by LinkKind.
var (
	physicalLinkKinds = []string{
		"bond", "team", "bridge", "vlan", "macvlan", "macvtap", "ipvlan", "ipvtap",
		"veth", "wwan", "rmnet",
	}
)

// linuxLinkInfo returns the LinkInfo of l. A link without a kind is
// physical, unless it is PPP or loopback.
//
// The tun driver serves both TUN and TAP links under the kind "tun"; a TAP
// link is the one with an Ethernet link type. Both stay LinkOther, not physical, since a
// TAP that carries the default route is almost always an L2 VPN (OpenVPN in
// TAP mode, ZeroTier, tinc), while a VM's TAP sits in a bridge. The detail
// says "tap" so that a misclassification is visible in the logs.
func linuxLinkInfo(l netlink.LinkMessage) LinkInfo {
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
	return LinkInfo{
		Index:  l.Index,
		Name:   l.Name,
		Kind:   linuxLinkKind(l),
		Detail: detail,
	}
}

func linuxLinkKind(l netlink.LinkMessage) LinkKind {
	switch {
	case l.Flags&netlink.LinkFlagLoopback != 0 || l.Type == netlink.LinkTypeLoopback:
		return LinkLoopback
	case l.Kind == "ppp" || l.Type == netlink.LinkTypePPP:
		return LinkOther
	case l.Kind == "":
		return LinkPhysical
	case slices.Contains(physicalLinkKinds, l.Kind):
		return LinkPhysical
	default:
		return LinkOther
	}
}
