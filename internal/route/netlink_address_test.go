package route

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/route/netlink"
)

func TestInterfaceAddrString(t *testing.T) {
	assert.Equal(t, "10.200.0.1 peer 10.200.0.2/32 dev 7", InterfaceAddr{
		Index:     7,
		Local:     netip.MustParseAddr("10.200.0.1"),
		Peer:      netip.MustParseAddr("10.200.0.2"),
		PrefixLen: 32,
	}.String())
	assert.Equal(t, "192.0.2.1/24 dev 3", InterfaceAddr{
		Index:     3,
		Local:     netip.MustParseAddr("192.0.2.1"),
		PrefixLen: 24,
	}.String())
}

func TestNetlinkAddressMessage(t *testing.T) {
	assert.Equal(t, netlink.AddressMessage{
		Index:        7,
		Local:        netip.MustParseAddr("10.200.0.1"),
		Peer:         netip.MustParseAddr("10.200.0.2"),
		PrefixLength: 32,
	}, netlinkAddressMessage(InterfaceAddr{
		Index:     7,
		Local:     netip.MustParseAddr("10.200.0.1"),
		Peer:      netip.MustParseAddr("10.200.0.2"),
		PrefixLen: 32,
	}))
}
