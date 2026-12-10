//go:build darwin || linux || freebsd

package netconfig

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/sysnet/route"
)

// BuildJobs asks the TUN server for its device name first, and returns its
// error as it is, as before the server's Start.
func TestTUN_BuildJobsDeviceNameError(t *testing.T) {
	errNoDevice := errors.New("tun device not created")
	dev := &fakeTUNDevice{nameErr: errNoDevice}
	n := &TUN{dev: dev, ipv6: ipv6Switch{dev: dev}}

	jobs, err := n.BuildJobs(context.Background())

	assert.Same(t, errNoDevice, err)
	assert.Nil(t, jobs)
	assert.Empty(t, dev.forwarding)
}

// The IPv6 forward job of the TUN network config turns forwarding of its
// TUN server on, and its reset turns it off again.
func TestNewTUN_IPv6ForwardingOfDevice(t *testing.T) {
	dev := &fakeTUNDevice{}
	n, err := NewTUN(
		zerolog.Nop(),
		dev,
		TUNOptions{Egress4: &route.Egress{}, FreeBSDFIB: 1},
	)
	if err != nil {
		// FreeBSD checks that the kernel has FIB 1.
		t.Skipf("NewTUN: %v", err)
	}
	require.Same(t, dev, n.dev)

	job := ipv6ForwardJob(&n.ipv6)
	require.NoError(t, job.Apply.Run())
	assert.Equal(t, []bool{true}, dev.forwarding)
	require.NoError(t, job.Reset.Run())
	assert.Equal(t, []bool{true, false}, dev.forwarding)
}

// TUN mode routes IPv4 into the TUN only with an IPv4 egress. Otherwise the
// cause heads the errors that refuse its IPv6: the user's ip-families, which
// leaves out the IPv4 egress of the host, with a hint to add ipv4 back, or
// the network without IPv4.
func TestTUNOptions_IPv6OnlyCause(t *testing.T) {
	egress := &route.Egress{}
	errRefused := errors.New("refused")
	tcs := []struct {
		name      string
		opts      TUNOptions
		wantCause string
		wantErr   string
	}{
		{
			name:      "ipv4 egress",
			opts:      TUNOptions{Egress4: egress, Egress6: egress},
			wantCause: "",
		},
		{
			name:      "ipv4 not in ip-families",
			opts:      TUNOptions{Egress6: egress, IPv4Excluded: true},
			wantCause: "TUN mode captures IPv6 only (ip-families has no ipv4)",
			wantErr: "TUN mode captures IPv6 only (ip-families has no ipv4): refused; " +
				"add ipv4 to ip-families (--conn-ip-families ipv4,ipv6)",
		},
		{
			name:      "ipv6-only network",
			opts:      TUNOptions{Egress6: egress},
			wantCause: "IPv6-only network",
			wantErr:   "IPv6-only network: refused",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.wantCause, tc.opts.ipv6OnlyCause())
			if tc.wantErr == "" {
				return
			}
			err := tc.opts.ipv6OnlyError(errRefused)
			require.ErrorIs(t, err, errRefused)
			assert.EqualError(t, err, tc.wantErr)
		})
	}
}

// TUN mode fails when it would route no family into the TUN, before it
// creates anything.
func TestTUNOptions_CheckCapture(t *testing.T) {
	egress := &route.Egress{}
	nat64 := []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
	tcs := []struct {
		name    string
		opts    TUNOptions
		wantErr error
	}{
		{name: "ipv4", opts: TUNOptions{Egress4: egress}},
		{name: "ipv6", opts: TUNOptions{Egress6: egress}},
		{
			name: "ipv6 with nat64 prefixes",
			opts: TUNOptions{Egress6: egress, NAT64Prefixes: nat64},
		},
		{name: "both", opts: TUNOptions{Egress4: egress, Egress6: egress}},
		{name: "none", opts: TUNOptions{}, wantErr: errNoCapture},
		{
			name:    "ipv4 excluded, no ipv6",
			opts:    TUNOptions{IPv4Excluded: true},
			wantErr: errNoCapture,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.wantErr, tc.opts.checkCapture())
		})
	}

	t.Run("NewTUN refuses it", func(t *testing.T) {
		n, err := NewTUN(zerolog.Nop(), &fakeTUNDevice{}, TUNOptions{FreeBSDFIB: 1})
		assert.Same(t, errNoCapture, err)
		assert.Nil(t, n)
	})
}
