package desync

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
)

func TestNewUDPStack(t *testing.T) {
	senders := inject.Senders{V4: &injecttest.Sender{}}
	hops := NewHopEstimator()

	stack := NewUDPStack("", zerolog.Nop(), senders, hops)

	assert.Empty(t, stack.Sniffers)
	assert.Equal(
		t,
		senders,
		stack.Writer,
		"the stack sends through the senders it is given",
	)
	assert.Same(t, hops, stack.Hops, "the sniffers learn into the hops it is given")
}

func TestUDPStack_Capture(t *testing.T) {
	iface := egress("test0", ipv4Only)

	t.Run("a supported link type starts the sniffer", func(t *testing.T) {
		l := &fakeLive{}
		var logs bytes.Buffer
		hops := NewHopEstimator()
		stack := NewUDPStack("", zerolog.New(&logs), inject.Senders{}, hops)

		captured, err := stack.Capture(iface, ipv4Required, l)

		require.NoError(t, err)
		assert.Equal(t, ipv4Only, captured)
		require.Len(t, stack.Sniffers, 1)
		assert.Same(t, hops, stack.Sniffers[0].hops)
		assert.Equal(t, []netutil.FamilySet{ipv4Only}, l.starts)
		assert.Equal(t, []string{"udp"}, l.kinds)
		assert.True(t, l.started())
		assert.False(t, l.closed)
		assert.Empty(t, logs.String())
	})

	t.Run("an unsupported link type leaves nothing to learn", func(t *testing.T) {
		l := &fakeLive{startErrs: []error{errUnsupportedLink}}
		var logs bytes.Buffer
		stack := NewUDPStack(
			"", zerolog.New(&logs), inject.Senders{}, NewHopEstimator(),
		)

		captured, err := stack.Capture(iface, ipv4Required, l)

		require.ErrorIs(t, err, errUnsupportedLink)
		assert.Zero(t, captured)
		assert.Empty(t, stack.Sniffers)
		assert.False(t, l.started())
		assert.True(t, l.closed, "the capture is closed")
		assert.Empty(t, logs.String(), "the caller logs the failure")
	})

	t.Run("another sniffer error is returned", func(t *testing.T) {
		l := &fakeLive{startErrs: []error{errRejected}}
		stack := NewUDPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		captured, err := stack.Capture(iface, ipv4Required, l)

		assert.Same(t, errRejected, err)
		assert.Zero(t, captured)
		assert.Empty(t, stack.Sniffers)
		assert.True(t, l.closed, "the capture is closed")
	})

	t.Run("two interfaces get a sniffer each", func(t *testing.T) {
		eth, gif := &fakeLive{}, &fakeLive{}
		stack := NewUDPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		capturedEth, err := stack.Capture(egress("en0", ipv4Only), ipv4Required, eth)
		require.NoError(t, err)
		capturedGif, err := stack.Capture(egress("gif0", ipv6Only), ipv4Required, gif)
		require.NoError(t, err)

		assert.Equal(t, ipv4Only, capturedEth)
		assert.Equal(t, ipv6Only, capturedGif)
		assert.Len(t, stack.Sniffers, 2)
		assert.Equal(t, []netutil.FamilySet{ipv4Only}, eth.starts)
		assert.Equal(t, []netutil.FamilySet{ipv6Only}, gif.starts)
		assert.Equal(t, []string{"udp"}, eth.kinds)
		assert.Equal(t, []string{"udp"}, gif.kinds)
	})

	t.Run("one interface of both families gets one sniffer", func(t *testing.T) {
		eth := &fakeLive{}
		stack := NewUDPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		captured, err := stack.Capture(egress("en0", bothFams), ipv4Required, eth)

		require.NoError(t, err)
		assert.Equal(t, bothFams, captured)
		assert.Len(t, stack.Sniffers, 1)
		assert.Equal(t, []netutil.FamilySet{bothFams}, eth.starts)
		assert.Equal(t, []string{"udp"}, eth.kinds)
	})

	t.Run("an unsupported link keeps the other captures", func(t *testing.T) {
		eth := &fakeLive{}
		sll := &fakeLive{startErrs: []error{errUnsupportedLink}}
		stack := NewUDPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		_, err := stack.Capture(egress("en0", ipv4Only), ipv4Required, eth)
		require.NoError(t, err)
		_, err = stack.Capture(egress("sll0", ipv6Only), ipv4Required, sll)
		require.ErrorIs(t, err, errUnsupportedLink)

		assert.Len(t, stack.Sniffers, 1)
		assert.True(t, eth.started())
		assert.False(t, eth.closed)
		assert.True(t, sll.closed, "the unsupported capture is closed")
	})
}
