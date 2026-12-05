//go:build darwin || freebsd

package netconfig

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

func TestGatewayIP(t *testing.T) {
	assert.Equal(t, "192.168.1.1", gatewayIP(&route.Egress{
		Gateway: net.ParseIP("192.168.1.1"),
	}))
	assert.Equal(t, "", gatewayIP(&route.Egress{}))
}
