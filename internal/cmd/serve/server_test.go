package serve

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestNetworkConfigFatal(t *testing.T) {
	assert.True(t, networkConfigFatal(config.AppModeTUN),
		"the TUN server has no traffic without its routes")
	assert.False(t, networkConfigFatal(config.AppModeHTTP),
		"the HTTP proxy works without the system proxy")
	assert.False(t, networkConfigFatal(config.AppModeSOCKS5),
		"the SOCKS5 proxy works without the system proxy")
}
