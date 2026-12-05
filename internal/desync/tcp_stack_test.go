package desync

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
)

func TestNewTCPStack(t *testing.T) {
	senders := inject.Senders{V4: &injecttest.Sender{}}
	hops := NewHopEstimator()

	stack := NewTCPStack("", zerolog.Nop(), senders, hops)

	assert.Empty(t, stack.Sniffers)
	assert.NotNil(t, stack.Cursors)
	assert.Equal(
		t,
		senders,
		stack.Writer,
		"the stack sends through the senders it is given",
	)
	assert.Same(t, hops, stack.Hops, "the sniffers learn into the hops it is given")
}

func TestTCPStack_Capture(t *testing.T) {
	iface := egress("test0", ipv4Only)
	v4 := net.ParseIP("203.0.113.1")
	v6 := net.ParseIP("2001:db8::1")

	t.Run("a supported link type starts the sniffer", func(t *testing.T) {
		l := &fakeLive{}
		var logs bytes.Buffer
		hops := NewHopEstimator()
		stack := NewTCPStack("", zerolog.New(&logs), inject.Senders{}, hops)

		captured, err := stack.Capture(iface, ipv4Required, l)

		require.NoError(t, err)
		assert.Equal(t, ipv4Only, captured)
		require.Len(t, stack.Sniffers, 1)
		assert.Same(t, hops, stack.Sniffers[0].hops)
		assert.Same(t, stack.Cursors, stack.Sniffers[0].cursors,
			"the sniffer learns into Cursors")
		assert.Equal(t, []netutil.FamilySet{ipv4Only}, l.starts)
		assert.Equal(t, []string{"tcp"}, l.kinds)
		assert.True(t, l.started())
		assert.False(t, l.closed)
		assert.Empty(t, logs.String())
	})

	t.Run("an unsupported link type leaves nothing to learn", func(t *testing.T) {
		l := &fakeLive{startErrs: []error{errUnsupportedLink}}
		var logs bytes.Buffer
		stack := NewTCPStack(
			"", zerolog.New(&logs), inject.Senders{}, NewHopEstimator(),
		)

		captured, err := stack.Capture(iface, ipv4Required, l)

		require.ErrorIs(t, err, errUnsupportedLink)
		assert.Zero(t, captured)
		assert.Empty(t, stack.Sniffers)
		assert.False(t, captures(stack, v4))
		assert.False(t, l.started())
		assert.True(t, l.closed, "the capture is closed")
		assert.Empty(t, logs.String(), "the caller logs the failure")
	})

	t.Run("another sniffer error is returned", func(t *testing.T) {
		l := &fakeLive{startErrs: []error{errRejected}}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		captured, err := stack.Capture(iface, ipv4Required, l)

		assert.Same(t, errRejected, err)
		assert.Zero(t, captured)
		assert.Empty(t, stack.Sniffers)
		assert.True(t, l.closed, "the capture is closed")
	})

	t.Run("two interfaces get a sniffer each", func(t *testing.T) {
		eth, gif := &fakeLive{}, &fakeLive{}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		capturedEth, err := stack.Capture(egress("en0", ipv4Only), ipv4Required, eth)
		require.NoError(t, err)
		capturedGif, err := stack.Capture(egress("gif0", ipv6Only), ipv4Required, gif)
		require.NoError(t, err)

		assert.Equal(t, ipv4Only, capturedEth)
		assert.Equal(t, ipv6Only, capturedGif)
		require.Len(t, stack.Sniffers, 2)
		assert.Same(t, stack.Sniffers[0].cursors, stack.Sniffers[1].cursors,
			"the sniffers share one store")
		assert.Equal(t, []netutil.FamilySet{ipv4Only}, eth.starts)
		assert.Equal(t, []netutil.FamilySet{ipv6Only}, gif.starts)
		assert.Equal(t, []string{"tcp"}, eth.kinds)
		assert.Equal(t, []string{"tcp"}, gif.kinds)
		assert.True(t, captures(stack, v4))
		assert.True(t, captures(stack, v6))
	})

	t.Run("one interface of both families gets one sniffer", func(t *testing.T) {
		eth := &fakeLive{}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		captured, err := stack.Capture(egress("en0", bothFams), ipv4Required, eth)

		require.NoError(t, err)
		assert.Equal(t, bothFams, captured)
		assert.Len(t, stack.Sniffers, 1)
		assert.Equal(t, []netutil.FamilySet{bothFams}, eth.starts)
		assert.Equal(t, []string{"tcp"}, eth.kinds)
		assert.True(t, captures(stack, v4))
		assert.True(t, captures(stack, v6))
	})

	t.Run("an unsupported link drops only its families", func(t *testing.T) {
		eth := &fakeLive{}
		sll := &fakeLive{startErrs: []error{errUnsupportedLink}}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		_, err := stack.Capture(egress("en0", ipv4Only), ipv4Required, eth)
		require.NoError(t, err)
		_, err = stack.Capture(egress("sll0", ipv6Only), ipv4Required, sll)
		require.ErrorIs(t, err, errUnsupportedLink)

		assert.Len(t, stack.Sniffers, 1)
		assert.True(t, eth.started())
		assert.False(t, eth.closed)
		assert.True(t, sll.closed, "the unsupported capture is closed")
		assert.True(t, captures(stack, v4))
		assert.False(t, captures(stack, v6))
	})
}

func TestTCPStack_Wait(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 50000}
	v4 := &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443}
	v6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 443}
	cursor := TCPFlowCursor{Seq: 1001, Ack: 7001}

	t.Run("a learned family gets the cursor", func(t *testing.T) {
		cursors := NewTCPFlowCursorStore(time.Minute)
		cursors.Put(TCPFlowCursorKey(local, v4), cursor)
		s := cursorSource(cursors, ipv4Only)

		got, ok := s.Wait(context.Background(), TCPFlowCursorKey(local, v4), time.Second)

		require.True(t, ok)
		assert.Equal(t, cursor, got)
	})

	t.Run("another family fails at once", func(t *testing.T) {
		cursors := NewTCPFlowCursorStore(time.Minute)
		cursors.Put(TCPFlowCursorKey(local, v6), cursor)
		s := cursorSource(cursors, ipv4Only)

		start := time.Now()
		_, ok := s.Wait(context.Background(), TCPFlowCursorKey(local, v6), time.Minute)

		assert.False(t, ok)
		assert.Less(t, time.Since(start), time.Second, "it does not wait")
	})

	t.Run("any sniffer's family is learned", func(t *testing.T) {
		cursors := NewTCPFlowCursorStore(time.Minute)
		cursors.Put(TCPFlowCursorKey(local, v6), cursor)
		s := &TCPStack{
			Cursors:  cursors,
			Sniffers: []*TCPSniffer{{fams: ipv4Only}, {fams: ipv6Only}},
		}

		got, ok := s.Wait(context.Background(), TCPFlowCursorKey(local, v6), time.Second)

		require.True(t, ok)
		assert.Equal(t, cursor, got)
	})

	t.Run("a stack without sniffers fails at once", func(t *testing.T) {
		s := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())
		s.Cursors.Put(TCPFlowCursorKey(local, v4), cursor)

		_, ok := s.Wait(context.Background(), TCPFlowCursorKey(local, v4), time.Minute)

		assert.False(t, ok)
	})
}
