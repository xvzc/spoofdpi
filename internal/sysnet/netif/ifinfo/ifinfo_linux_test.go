package ifinfo

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// TestLookup_Loopback asks the real kernel over netlink, which needs no
// privileges.
func TestLookup_Loopback(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no lo interface")
	}

	link, err := Lookup(lo.Index)
	require.NoError(t, err)
	assert.Equal(t, Interface{
		Index: lo.Index, Name: "lo", Kind: Loopback, Detail: "ARPHRD_LOOPBACK",
	}, link)

	_, err = Lookup(1 << 30)
	assert.Error(t, err)
}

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
		want Interface
	}{
		{
			name: "ethernet without kind is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 2, up, "eth0", ""),
			want: Interface{
				Index:  2,
				Name:   "eth0",
				Kind:   Physical,
				Detail: "ARPHRD_ETHER",
			},
		},
		{
			name: "raw-ip modem without kind is physical",
			link: linkMessage(linkTypeNone, 3, up|netlink.LinkFlagPointToPoint, "wwan0", ""),
			want: Interface{
				Index: 3, Name: "wwan0", Kind: Physical, Detail: "ARPHRD_NONE p2p",
			},
		},
		{
			name: "rmnet is physical",
			link: linkMessage(linkTypeRawIP, 4, up, "rmnet_data0", "rmnet"),
			want: Interface{
				Index:  4,
				Name:   "rmnet_data0",
				Kind:   Physical,
				Detail: "kind=rmnet",
			},
		},
		{
			name: "team is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 15, up, "team0", "team"),
			want: Interface{
				Index:  15,
				Name:   "team0",
				Kind:   Physical,
				Detail: "kind=team",
			},
		},
		{
			name: "macvtap is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 16, up, "macvtap0", "macvtap"),
			want: Interface{
				Index: 16, Name: "macvtap0", Kind: Physical, Detail: "kind=macvtap",
			},
		},
		{
			name: "ipvtap is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 17, up, "ipvtap0", "ipvtap"),
			want: Interface{
				Index: 17, Name: "ipvtap0", Kind: Physical, Detail: "kind=ipvtap",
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
			want: Interface{
				Index: 18, Name: "tun1", Kind: Other, Detail: "kind=ovpn-dco p2p",
			},
		},
		{
			name: "bridge is physical",
			link: linkMessage(netlink.LinkTypeEthernet, 5, up, "br0", "bridge"),
			want: Interface{
				Index:  5,
				Name:   "br0",
				Kind:   Physical,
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
			want: Interface{
				Index: 7, Name: "wg0", Kind: Other, Detail: "kind=wireguard p2p",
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
			want: Interface{
				Index:  8,
				Name:   "tun0",
				Kind:   Other,
				Detail: "kind=tun p2p",
			},
		},
		{
			name: "tap is vpn",
			link: linkMessage(netlink.LinkTypeEthernet, 19, up, "tap0", "tun"),
			want: Interface{
				Index:  19,
				Name:   "tap0",
				Kind:   Other,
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
			want: Interface{
				Index:  9,
				Name:   "ppp0",
				Kind:   Other,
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
			want: Interface{
				Index:  10,
				Name:   "ppp1",
				Kind:   Other,
				Detail: "ARPHRD_PPP p2p",
			},
		},
		{
			name: "sit is an ip tunnel",
			link: linkMessage(linkTypeSit, 11, up, "sit1", "sit"),
			want: Interface{
				Index:  11,
				Name:   "sit1",
				Kind:   Other,
				Detail: "kind=sit",
			},
		},
		{
			name: "gre is an ip tunnel",
			link: linkMessage(linkTypeIPGRE, 12, up, "gre1", "gre"),
			want: Interface{
				Index:  12,
				Name:   "gre1",
				Kind:   Other,
				Detail: "kind=gre",
			},
		},
		{
			name: "unlisted kind is unknown",
			link: linkMessage(netlink.LinkTypeEthernet, 13, up, "dummy0", "dummy"),
			want: Interface{
				Index:  13,
				Name:   "dummy0",
				Kind:   Other,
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
			want: Interface{
				Index:  1,
				Name:   "lo",
				Kind:   Loopback,
				Detail: "ARPHRD_LOOPBACK",
			},
		},
		{
			name: "unnamed link type",
			link: linkMessage(32, 14, up, "ib0", ""),
			want: Interface{
				Index:  14,
				Name:   "ib0",
				Kind:   Physical,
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
