package main

import (
	"context"
	"net"
	"reflect"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/server"
	"github.com/xvzc/spoofdpi/internal/server/tun"
)

// samePointer reports whether a and b are the same func.
func samePointer(a, b func(zerolog.Logger)) bool {
	return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}

func TestSystemProxyTarget(t *testing.T) {
	addr := net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}

	assert.Equal(t, "PROXY "+server.PACProxyHostPort(addr),
		systemProxyTarget(config.AppModeHTTP, addr))
	assert.Equal(t, "SOCKS5 "+server.PACProxyHostPort(addr),
		systemProxyTarget(config.AppModeSOCKS5, addr))
}

func TestSystemProxySetup(t *testing.T) {
	for _, mode := range []config.AppModeType{config.AppModeHTTP, config.AppModeSOCKS5} {
		setup := systemProxySetup(zerolog.Nop(), mode, net.TCPAddr{})

		assert.False(t, setup.fatal, mode.String())
		assert.NotNil(t, setup.jobs, mode.String())
		assert.True(t, samePointer(
			setup.checkLeftovers, server.CheckSystemProxyLeftoversAfterReset,
		), mode.String())
	}
}

func TestTUNSetup_Fatal(t *testing.T) {
	setup := tunSetup(tun.NewTUNServer(zerolog.Nop(), nil, nil, nil), nil)

	assert.True(t, setup.fatal)
	assert.True(t, samePointer(setup.checkLeftovers, tun.CheckLeftoversAfterReset))
}

func TestTUNSetup_JobsNeedStartedDevice(t *testing.T) {
	setup := tunSetup(tun.NewTUNServer(zerolog.Nop(), nil, nil, nil), nil)

	_, err := setup.jobs(context.Background())

	require.EqualError(t, err, "tun device not created")
}
