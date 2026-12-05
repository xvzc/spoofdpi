package main

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

func TestNoRouteError(t *testing.T) {
	err4 := fmt.Errorf("discover egress: %w", route.ErrNoIPv4)
	err6 := fmt.Errorf("discover egress: %w", route.ErrNoIPv6)

	err := noRouteError(err4, err6)

	assert.ErrorIs(t, err, route.ErrNoIPv4)
	assert.ErrorIs(t, err, route.ErrNoIPv6)
	assert.Equal(t,
		"no IPv4 or IPv6 route to the internet; fake packets and TUN mode need one: "+
			"discover egress: no IPv4 default route; "+
			"discover egress: "+route.ErrNoIPv6.Error()+
			"; disable fake packets and use HTTP or SOCKS5 mode to run without it",
		err.Error())
	assert.NotContains(
		t,
		err.Error(),
		"gateway",
		"no hint at the removed --gateway option",
	)
}
