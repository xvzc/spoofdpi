package ifinfo

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBSDLinkKind_FreeBSD(t *testing.T) {
	tcs := []struct {
		name   string
		ifType int
		want   Kind
	}{
		{name: "ethernet", ifType: syscall.IFT_ETHER, want: Physical},
		{name: "tap is ethernet", ifType: syscall.IFT_ETHER, want: Physical},
		{name: "bridge", ifType: syscall.IFT_BRIDGE, want: Physical},
		{name: "vlan", ifType: syscall.IFT_L2VLAN, want: Physical},
		{name: "lacp", ifType: syscall.IFT_IEEE8023ADLAG, want: Physical},
		{name: "mbim modem", ifType: ifTypeMBIM, want: Physical},
		{name: "wireguard", ifType: ifTypeWireGuard, want: Other},
		{
			name:   "tun is ppp and ambiguous",
			ifType: syscall.IFT_PPP,
			want:   Other,
		},
		{name: "gif", ifType: syscall.IFT_GIF, want: Other},
		{name: "gre or ovpn", ifType: syscall.IFT_TUNNEL, want: Other},
		{name: "stf", ifType: syscall.IFT_STF, want: Other},
		{name: "loopback", ifType: syscall.IFT_LOOP, want: Loopback},
		{
			name:   "propvirtual is unknown",
			ifType: syscall.IFT_PROPVIRTUAL,
			want:   Other,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, bsdLinkKind(tc.ifType))
		})
	}
}
