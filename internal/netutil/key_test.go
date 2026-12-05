package netutil

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIPKeyFromAddr(t *testing.T) {
	for _, s := range []string{
		"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1", "fe80::1%en0", "::",
	} {
		t.Run(s, func(t *testing.T) {
			a := netip.MustParseAddr(s)
			assert.Equal(t, NewIPKey(net.IP(a.AsSlice())), IPKeyFromAddr(a))
		})
	}

	assert.Equal(t, IPKey{}, IPKeyFromAddr(netip.Addr{}))
}
