package desync

import (
	"bytes"
	"context"
	"errors"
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
	assert.Nil(t, stack.SeqAcks, "no sniffer runs yet")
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
	rejected := errors.New("program rejected")
	v4 := net.ParseIP("203.0.113.1")
	v6 := net.ParseIP("2001:db8::1")

	t.Run("a supported link type starts the sniffer", func(t *testing.T) {
		l := &fakeLive{}
		var logs bytes.Buffer
		hops := NewHopEstimator()
		stack := NewTCPStack("", zerolog.New(&logs), inject.Senders{}, hops)

		err := stack.Capture(iface, ipv4Required, l)

		require.NoError(t, err)
		require.Len(t, stack.Sniffers, 1)
		assert.NotNil(t, stack.SeqAcks)
		assert.Same(t, hops, stack.Sniffers[0].hops)
		assert.Same(t, stack.SeqAcks, stack.Sniffers[0].seqAcks,
			"the sniffer learns into SeqAcks")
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

		err := stack.Capture(iface, ipv4Required, l)

		require.NoError(t, err)
		assert.Empty(t, stack.Sniffers)
		assert.Nil(t, stack.SeqAcks)
		assert.False(t, captures(stack, v4))
		assert.False(t, l.started())
		assert.True(t, l.closed, "the capture is closed")
		assert.Contains(t, logs.String(), `"level":"warn"`)
		assert.Contains(t, logs.String(), `"interface":"test0"`)
		assert.Contains(t, logs.String(), "unsupported link type: 113")
		assert.Contains(t, logs.String(),
			"hop counts and sequence numbers are not learned on this interface; "+
				"fake packets use hop-count-default and random sequence numbers")
	})

	t.Run("another sniffer error is fatal", func(t *testing.T) {
		l := &fakeLive{startErrs: []error{rejected}}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		err := stack.Capture(iface, ipv4Required, l)

		require.ErrorIs(t, err, rejected)
		assert.EqualError(t, err, "on test0: program rejected")
		assert.Empty(t, stack.Sniffers)
		assert.True(t, l.closed, "the capture is closed")
	})

	t.Run("two interfaces get a sniffer each", func(t *testing.T) {
		eth, tun := &fakeLive{}, &fakeLive{}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		require.NoError(t, stack.Capture(egress("en0", ipv4Only), ipv4Required, eth))
		require.NoError(t, stack.Capture(egress("gif0", ipv6Only), ipv4Required, tun))

		require.Len(t, stack.Sniffers, 2)
		assert.Same(t, stack.Sniffers[0].seqAcks, stack.Sniffers[1].seqAcks,
			"the sniffers share one store")
		assert.Equal(t, []netutil.FamilySet{ipv4Only}, eth.starts)
		assert.Equal(t, []netutil.FamilySet{ipv6Only}, tun.starts)
		assert.Equal(t, []string{"tcp"}, eth.kinds)
		assert.Equal(t, []string{"tcp"}, tun.kinds)
		assert.True(t, captures(stack, v4))
		assert.True(t, captures(stack, v6))
	})

	t.Run("one interface of both families gets one sniffer", func(t *testing.T) {
		eth := &fakeLive{}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		err := stack.Capture(egress("en0", bothFams), ipv4Required, eth)

		require.NoError(t, err)
		assert.Len(t, stack.Sniffers, 1)
		assert.Equal(t, []netutil.FamilySet{bothFams}, eth.starts)
		assert.Equal(t, []string{"tcp"}, eth.kinds)
		assert.True(t, captures(stack, v4))
		assert.True(t, captures(stack, v6))
	})

	t.Run("an unsupported link drops only its families", func(t *testing.T) {
		eth := &fakeLive{}
		sll := &fakeLive{startErrs: []error{errUnsupportedLink}}
		var logs bytes.Buffer
		stack := NewTCPStack(
			"", zerolog.New(&logs), inject.Senders{}, NewHopEstimator(),
		)

		require.NoError(t, stack.Capture(egress("en0", ipv4Only), ipv4Required, eth))
		require.NoError(t, stack.Capture(egress("sll0", ipv6Only), ipv4Required, sll))

		assert.Len(t, stack.Sniffers, 1)
		assert.NotNil(t, stack.SeqAcks)
		assert.True(t, eth.started())
		assert.False(t, eth.closed)
		assert.True(t, sll.closed, "the unsupported capture is closed")
		assert.Contains(t, logs.String(), `"level":"warn"`)
		assert.Contains(t, logs.String(), `"interface":"sll0"`)
		assert.True(t, captures(stack, v4))
		assert.False(t, captures(stack, v6))
	})

	t.Run("sequence numbers are learned once a later sniffer starts", func(t *testing.T) {
		sll := &fakeLive{startErrs: []error{errUnsupportedLink}}
		eth := &fakeLive{}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		require.NoError(t, stack.Capture(egress("sll0", ipv6Only), ipv4Required, sll))
		assert.Nil(t, stack.SeqAcks)
		require.NoError(t, stack.Capture(egress("en0", ipv4Only), ipv4Required, eth))

		assert.NotNil(t, stack.SeqAcks)
		assert.Len(t, stack.Sniffers, 1)
	})
}

func TestTCPStack_Wait(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 50000}
	v4 := &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443}
	v6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 443}
	want := SeqAck{Seq: 1001, Ack: 7001}

	t.Run("a learned family gets the sequence numbers", func(t *testing.T) {
		seqAcks := NewTCPSeqAckStore(time.Minute)
		seqAcks.Put(SeqAckKey(local, v4), want)
		s := seqAckSource(seqAcks, ipv4Only)

		got, ok := s.Wait(context.Background(), SeqAckKey(local, v4), time.Second)

		require.True(t, ok)
		assert.Equal(t, want, got)
	})

	t.Run("another family fails at once", func(t *testing.T) {
		seqAcks := NewTCPSeqAckStore(time.Minute)
		seqAcks.Put(SeqAckKey(local, v6), want)
		s := seqAckSource(seqAcks, ipv4Only)

		start := time.Now()
		_, ok := s.Wait(context.Background(), SeqAckKey(local, v6), time.Minute)

		assert.False(t, ok)
		assert.Less(t, time.Since(start), time.Second, "it does not wait")
	})

	t.Run("any sniffer's family is learned", func(t *testing.T) {
		seqAcks := NewTCPSeqAckStore(time.Minute)
		seqAcks.Put(SeqAckKey(local, v6), want)
		s := &TCPStack{
			SeqAcks:  seqAcks,
			Sniffers: []*TCPSniffer{{fams: ipv4Only}, {fams: ipv6Only}},
		}

		got, ok := s.Wait(context.Background(), SeqAckKey(local, v6), time.Second)

		require.True(t, ok)
		assert.Equal(t, want, got)
	})

	t.Run("no store fails at once", func(t *testing.T) {
		s := &TCPStack{Sniffers: []*TCPSniffer{{fams: bothFams}}}

		_, ok := s.Wait(context.Background(), SeqAckKey(local, v4), time.Minute)

		assert.False(t, ok)
	})
}
