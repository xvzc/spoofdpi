package route

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestBSDLinkKind_Darwin(t *testing.T) {
	tcs := []struct {
		name   string
		ifType int
		want   LinkKind
	}{
		{name: "ethernet", ifType: unix.IFT_ETHER, want: LinkPhysical},
		{name: "cellular", ifType: unix.IFT_CELLULAR, want: LinkPhysical},
		{name: "bridge", ifType: unix.IFT_BRIDGE, want: LinkPhysical},
		{name: "vlan", ifType: unix.IFT_L2VLAN, want: LinkPhysical},
		{name: "lacp bond", ifType: unix.IFT_IEEE8023ADLAG, want: LinkPhysical},
		{name: "utun or ipsec", ifType: unix.IFT_OTHER, want: LinkOther},
		{name: "ppp", ifType: unix.IFT_PPP, want: LinkOther},
		{name: "gif", ifType: unix.IFT_GIF, want: LinkOther},
		{name: "stf", ifType: unix.IFT_STF, want: LinkOther},
		{name: "loopback", ifType: unix.IFT_LOOP, want: LinkLoopback},
		{name: "unlisted type", ifType: unix.IFT_PROPVIRTUAL, want: LinkOther},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, bsdLinkKind(tc.ifType))
		})
	}
}

// TestLinkInfo_Loopback reads the real interface list, which needs no
// privileges.
func TestLinkInfo_Loopback(t *testing.T) {
	ifaces, err := net.Interfaces()
	require.NoError(t, err)
	var lo *net.Interface
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagLoopback != 0 {
			lo = &ifaces[i]
			break
		}
	}
	if lo == nil {
		t.Skip("no loopback interface")
	}

	link, err := linkInfo(lo.Index)
	require.NoError(t, err)
	assert.Equal(t, LinkInfo{
		Index: lo.Index, Name: lo.Name, Kind: LinkLoopback, Detail: "IFT_LOOP",
	}, link)

	_, err = linkInfo(1 << 15)
	assert.Error(t, err)
}
