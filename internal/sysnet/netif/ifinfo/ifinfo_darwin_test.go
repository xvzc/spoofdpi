package ifinfo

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
		want   Kind
	}{
		{name: "ethernet", ifType: unix.IFT_ETHER, want: Physical},
		{name: "cellular", ifType: unix.IFT_CELLULAR, want: Physical},
		{name: "bridge", ifType: unix.IFT_BRIDGE, want: Physical},
		{name: "vlan", ifType: unix.IFT_L2VLAN, want: Physical},
		{name: "lacp bond", ifType: unix.IFT_IEEE8023ADLAG, want: Physical},
		{name: "utun or ipsec", ifType: unix.IFT_OTHER, want: Other},
		{name: "ppp", ifType: unix.IFT_PPP, want: Other},
		{name: "gif", ifType: unix.IFT_GIF, want: Other},
		{name: "stf", ifType: unix.IFT_STF, want: Other},
		{name: "loopback", ifType: unix.IFT_LOOP, want: Loopback},
		{name: "unlisted type", ifType: unix.IFT_PROPVIRTUAL, want: Other},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, bsdLinkKind(tc.ifType))
		})
	}
}

// TestLookup_Loopback reads the real interface list, which needs no
// privileges.
func TestLookup_Loopback(t *testing.T) {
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

	link, err := Lookup(lo.Index)
	require.NoError(t, err)
	assert.Equal(t, Interface{
		Index: lo.Index, Name: lo.Name, Kind: Loopback, Detail: "IFT_LOOP",
	}, link)

	_, err = Lookup(1 << 15)
	assert.Error(t, err)
}
