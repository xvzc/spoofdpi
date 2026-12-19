package serve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	pktintercept "github.com/xvzc/spoofdpi/internal/packetio/intercept"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
)

func TestSetupInterceptStack(t *testing.T) {
	en0 := net.Interface{Index: 4, Name: "en0"}
	dual, _ := withSenders(startupNet{
		V4: &egress.Egress{Iface: en0},
		V6: &egress.Egress{Family: netutil.FamilyV6, Iface: en0},
	})
	withFakes := func() *config.Config {
		cfg := config.DefaultConfig()
		cfg.App.Mode = config.AppModeIntercept
		cfg.Desync.TLSFakePreflight = 1
		return cfg
	}
	both := netutil.NewFamilySet(netutil.FamilyV4, netutil.FamilyV6)
	v4Only := netutil.NewFamilySet(netutil.FamilyV4)

	t.Run("without fake packets nothing is captured", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.App.Mode = config.AppModeIntercept
		q := &fakeCapture{}

		stack, fakesV4, fakesV6 := setupInterceptStack(
			context.Background(), zerolog.Nop(), dual, q, cfg)

		require.NotNil(t, stack, "the desyncer sends the pieces through the stack")
		assert.Equal(t, dual.Senders, stack.Writer)
		assert.NotNil(t, stack.Hops)
		assert.Empty(t, stack.Sniffers)
		assert.Empty(t, q.starts)
		assert.NoError(t, fakesV4)
		assert.NoError(t, fakesV6)
	})

	t.Run("captures the families with a sender on the interceptor", func(t *testing.T) {
		q := &fakeCapture{}

		stack, fakesV4, fakesV6 := setupInterceptStack(
			context.Background(), zerolog.Nop(), dual, q, withFakes())

		assert.Equal(t, []netutil.FamilySet{both}, q.starts)
		assert.Len(t, stack.Sniffers, 1)
		assert.False(t, q.closed)
		assert.NoError(t, fakesV4)
		assert.NoError(t, fakesV6)
	})

	t.Run("a family without a sender is not captured", func(t *testing.T) {
		offV6 := errors.New("no usable IPv6 route was found")
		startup, _ := withSenders(startupNet{V4: &egress.Egress{Iface: en0}})
		startup.FakesOffV6 = offV6
		q := &fakeCapture{}

		_, fakesV4, fakesV6 := setupInterceptStack(
			context.Background(), zerolog.Nop(), startup, q, withFakes())

		assert.Equal(t, []netutil.FamilySet{v4Only}, q.starts)
		assert.NoError(t, fakesV4)
		assert.ErrorIs(t, fakesV6, offV6)
	})

	t.Run("a failed capture turns fake packets off", func(t *testing.T) {
		q := &fakeCapture{startErrs: []error{errRejected, errRejected}}

		stack, fakesV4, fakesV6 := setupInterceptStack(
			context.Background(), zerolog.Nop(), dual, q, withFakes())

		assert.Empty(t, stack.Sniffers)
		assert.ErrorIs(t, fakesV4, errRejected)
		assert.ErrorIs(t, fakesV6, errRejected)
	})
}

func TestInterceptStartError(t *testing.T) {
	tcs := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "needs root",
			err:  fmt.Errorf("open nfqueue 12501: %w", pktintercept.ErrNeedsRoot),
			want: "open nfqueue 12501: packet interception needs root; " + runAsPrivileged,
		},
		{
			name: "busy",
			err:  fmt.Errorf("bind nfqueue 12501: %w", pktintercept.ErrBusy),
			want: "bind nfqueue 12501: packet interception is in use by another " +
				"process; stop the other process that intercepts packets, such as " +
				"another spoofdpi in intercept mode",
		},
		{
			name: "unsupported",
			err:  pktintercept.ErrUnsupported,
			want: "packet interception is not supported; use http, socks5 or tun " +
				"mode (--app-mode, or 'mode' in [app])",
		},
		{
			name: "other errors as they are",
			err:  errors.New("listen tcp 127.0.0.1:8080: address already in use"),
			want: "listen tcp 127.0.0.1:8080: address already in use",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := interceptStartError(tc.err)
			assert.ErrorIs(t, err, tc.err)
			assert.EqualError(t, err, tc.want)
		})
	}
}
