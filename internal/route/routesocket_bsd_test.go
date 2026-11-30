//go:build darwin || freebsd

package route

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRouteAddr(t *testing.T) {
	assert.Equal(t, inet4("192.0.2.1"), routeAddr(netip.MustParseAddr("192.0.2.1")))
	assert.Equal(t, inet6("2001:db8::1"), routeAddr(netip.MustParseAddr("2001:db8::1")))
}
