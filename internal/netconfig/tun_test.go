//go:build darwin || linux || freebsd

package netconfig

import (
	"context"
	"errors"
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
