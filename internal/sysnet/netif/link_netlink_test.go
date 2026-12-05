package netif

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// Link types (ARPHRD_*) of the test links that netlink does not export.
const (
	linkTypeRawIP = 519
	linkTypeSit   = 776
	linkTypeIPGRE = 778
	linkTypeNone  = 0xfffe
)

// linkMessage returns the link of linkType, index, flags, name and kind.
func linkMessage(
	linkType uint16,
	index int,
	flags uint32,
	name, kind string,
) netlink.LinkMessage {
	return netlink.LinkMessage{
		Index: index,
		Name:  name,
		Type:  linkType,
		Flags: flags,
		Kind:  kind,
	}
}

func TestLinuxLinkInfo(t *testing.T) {
	const up = 0x1
	tcs := []struct {
		name string
		link netlink.LinkMessage
		want LinkInfo
	}{
		{
			name: "ethernet without kind is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 2, up, "eth0", ""),
			want: LinkInfo{
				Index:  2,
				Name:   "eth0",
				Kind:   LinkPhysical,
				Detail: "ARPHRD_ETHER",
			},
		},
		{
			name: "raw-ip modem without kind is physical",
			link: linkMessage(linkTypeNone, 3, up|netlink.LinkFlagPointToPoint, "wwan0", ""),
			want: LinkInfo{
				Index: 3, Name: "wwan0", Kind: LinkPhysical, Detail: "ARPHRD_NONE p2p",
			},
		},
		{
			name: "rmnet is physical",
			link: linkMessage(linkTypeRawIP, 4, up, "rmnet_data0", "rmnet"),
			want: LinkInfo{
				Index:  4,
				Name:   "rmnet_data0",
				Kind:   LinkPhysical,
				Detail: "kind=rmnet",
			},
		},
		{
			name: "team is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 15, up, "team0", "team"),
			want: LinkInfo{
				Index:  15,
				Name:   "team0",
				Kind:   LinkPhysical,
				Detail: "kind=team",
			},
		},
		{
			name: "macvtap is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 16, up, "macvtap0", "macvtap"),
			want: LinkInfo{
				Index: 16, Name: "macvtap0", Kind: LinkPhysical, Detail: "kind=macvtap",
			},
		},
		{
			name: "ipvtap is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 17, up, "ipvtap0", "ipvtap"),
			want: LinkInfo{
				Index: 17, Name: "ipvtap0", Kind: LinkPhysical, Detail: "kind=ipvtap",
			},
		},
		{
			name: "ovpn-dco is vpn",
			link: linkMessage(
				linkTypeNone,
				18,
				up|netlink.LinkFlagPointToPoint,
				"tun1",
				"ovpn-dco",
			),
			want: LinkInfo{
				Index: 18, Name: "tun1", Kind: LinkOther, Detail: "kind=ovpn-dco p2p",
			},
		},
		{
			name: "bridge is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 5, up, "br0", "bridge"),
			want: LinkInfo{
				Index:  5,
				Name:   "br0",
				Kind:   LinkPhysical,
				Detail: "kind=bridge",
			},
		},
		{
			name: "wireguard is vpn",
			link: linkMessage(
				linkTypeNone,
				7,
				up|netlink.LinkFlagPointToPoint,
				"wg0",
				"wireguard",
			),
			want: LinkInfo{
				Index: 7, Name: "wg0", Kind: LinkOther, Detail: "kind=wireguard p2p",
			},
		},
		{
			name: "tun is vpn",
			link: linkMessage(
				linkTypeNone,
				8,
				up|netlink.LinkFlagPointToPoint,
				"tun0",
				"tun",
			),
			want: LinkInfo{
				Index:  8,
				Name:   "tun0",
				Kind:   LinkOther,
				Detail: "kind=tun p2p",
			},
		},
		{
			name: "tap is vpn",
			link: linkMessage(netlink.LinkTypeEthernet, 19, up, "tap0", "tun"),
			want: LinkInfo{
				Index:  19,
				Name:   "tap0",
				Kind:   LinkOther,
				Detail: "kind=tun (tap)",
			},
		},
		{
			name: "ppp kind",
			link: linkMessage(
				netlink.LinkTypePPP,
				9,
				up|netlink.LinkFlagPointToPoint,
				"ppp0",
				"ppp",
			),
			want: LinkInfo{
				Index:  9,
				Name:   "ppp0",
				Kind:   LinkOther,
				Detail: "kind=ppp p2p",
			},
		},
		{
			name: "ppp link type without kind",
			link: linkMessage(
				netlink.LinkTypePPP,
				10,
				up|netlink.LinkFlagPointToPoint,
				"ppp1",
				"",
			),
			want: LinkInfo{
				Index:  10,
				Name:   "ppp1",
				Kind:   LinkOther,
				Detail: "ARPHRD_PPP p2p",
			},
		},
		{
			name: "sit is an ip tunnel",
			link: linkMessage(linkTypeSit, 11, up, "sit1", "sit"),
			want: LinkInfo{
				Index:  11,
				Name:   "sit1",
				Kind:   LinkOther,
				Detail: "kind=sit",
			},
		},
		{
			name: "gre is an ip tunnel",
			link: linkMessage(linkTypeIPGRE, 12, up, "gre1", "gre"),
			want: LinkInfo{
				Index:  12,
				Name:   "gre1",
				Kind:   LinkOther,
				Detail: "kind=gre",
			},
		},
		{
			name: "unlisted kind is unknown",
			link: linkMessage(netlink.LinkTypeEthernet, 13, up, "dummy0", "dummy"),
			want: LinkInfo{
				Index:  13,
				Name:   "dummy0",
				Kind:   LinkOther,
				Detail: "kind=dummy",
			},
		},
		{
			name: "loopback",
			link: linkMessage(
				netlink.LinkTypeLoopback,
				1,
				up|netlink.LinkFlagLoopback,
				"lo",
				"",
			),
			want: LinkInfo{
				Index:  1,
				Name:   "lo",
				Kind:   LinkLoopback,
				Detail: "ARPHRD_LOOPBACK",
			},
		},
		{
			name: "unnamed link type",
			link: linkMessage(32, 14, up, "ib0", ""),
			want: LinkInfo{
				Index:  14,
				Name:   "ib0",
				Kind:   LinkPhysical,
				Detail: "ARPHRD_32",
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, linuxLinkInfo(tc.link))
		})
	}
}
