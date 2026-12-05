package netconfig

import (
	"net"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
)

func TestNewSystemProxy_PACTarget(t *testing.T) {
	addr := net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}

	assert.Equal(t, "PROXY "+pacProxyHostPort(addr),
		NewSystemProxy(zerolog.Nop(), "PROXY", addr).pacTarget)
	assert.Equal(t, "SOCKS5 "+pacProxyHostPort(addr),
		NewSystemProxy(zerolog.Nop(), "SOCKS5", addr).pacTarget)
	assert.Equal(t, "SOCKS5 127.0.0.1:8080",
		NewSystemProxy(zerolog.Nop(), "SOCKS5", addr).pacTarget)
}
