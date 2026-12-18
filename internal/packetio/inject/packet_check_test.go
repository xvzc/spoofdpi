//go:build darwin || freebsd || linux || (windows && amd64)

package inject

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

func TestCheckPacket(t *testing.T) {
	v4 := Packet{
		Src:      netip.MustParseAddr("192.0.2.1"),
		Dst:      netip.MustParseAddr("192.0.2.2"),
		Proto:    protoTCP,
		HopLimit: 1,
	}
	v6 := Packet{
		Src:      netip.MustParseAddr("2001:db8::1"),
		Dst:      netip.MustParseAddr("2001:db8::2"),
		Proto:    protoUDP,
		HopLimit: 1,
	}
	assert.NoError(t, checkPacket(v4, netutil.FamilyV4))
	assert.NoError(t, checkPacket(v6, netutil.FamilyV6))
	assert.Error(t, checkPacket(v4, netutil.FamilyV6))
	assert.Error(t, checkPacket(v6, netutil.FamilyV4))

	mixed := v4
	mixed.Dst = v6.Dst
	assert.Error(t, checkPacket(mixed, netutil.FamilyV4))

	mapped := v4
	mapped.Dst = netip.MustParseAddr("::ffff:192.0.2.2")
	assert.Error(t, checkPacket(mapped, netutil.FamilyV4))

	noSrc := v4
	noSrc.Src = netip.Addr{}
	assert.Error(t, checkPacket(noSrc, netutil.FamilyV4))

	icmp := v4
	icmp.Proto = 1
	assert.Error(t, checkPacket(icmp, netutil.FamilyV4))

	for _, p := range []Packet{v4, v6} {
		zeroHops := p
		zeroHops.HopLimit = 0
		fam := netutil.FamilyV4
		if p.Dst.Is6() {
			fam = netutil.FamilyV6
		}
		assert.ErrorContains(t, checkPacket(zeroHops, fam), "hop limit 0")
	}
}
