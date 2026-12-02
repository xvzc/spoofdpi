package desync

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
)

func TestOpenTCPStack(t *testing.T) {
	iface := egress("test0", ipv4Only)
	rejected := errors.New("program rejected")

	t.Run("a supported link type starts the sniffer", func(t *testing.T) {
		h := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
		useCaptureHandle(t, h, nil)
		var logs bytes.Buffer
		senders := Senders{V4: &injecttest.Sender{}}
		hops := NewHopEstimator()

		stack, err := OpenTCPStack(
			"", zerolog.New(&logs), iface, ipv4Required, senders, hops,
		)

		require.NoError(t, err)
		assert.Len(t, stack.Sniffers, 1)
		assert.NotNil(t, stack.SeqAcks)
		assert.Equal(
			t,
			senders,
			stack.Writer,
			"the stack sends through the senders it is given",
		)
		assert.Same(t, hops, stack.Hops, "the sniffers learn into the hops it is given")
		assert.Equal(t,
			filterOf(t, capture.SynAckFilter, layers.LinkTypeEthernet, ipv4Only),
			h.filter)
		assert.False(t, h.closed)
		assert.Empty(t, logs.String())
	})

	t.Run("an unsupported link type leaves nothing to learn", func(t *testing.T) {
		h := &linkHandle{&filterHandle{}, layers.LinkTypeLinuxSLL}
		useCaptureHandle(t, h, nil)
		var logs bytes.Buffer
		senders := Senders{V4: &injecttest.Sender{}}

		stack, err := OpenTCPStack(
			"", zerolog.New(&logs), iface, ipv4Required, senders, NewHopEstimator(),
		)

		require.NoError(t, err)
		assert.Empty(t, stack.Sniffers)
		assert.Nil(t, stack.SeqAcks)
		assert.Equal(
			t,
			senders,
			stack.Writer,
			"the stack sends through the senders it is given",
		)
		assert.False(t, stack.LearnsSeqAck(net.ParseIP("203.0.113.1")))
		assert.Empty(t, h.filter)
		assert.True(t, h.closed, "the handle is closed")
		assert.Zero(t, h.reads.Load())
		assert.Contains(t, logs.String(), `"level":"warn"`)
		assert.Contains(t, logs.String(), `"interface":"test0"`)
		assert.Contains(t, logs.String(), "unsupported link type: 113")
		assert.Contains(t, logs.String(),
			"hop counts and sequence numbers are not learned on this interface; "+
				"fake packets use hop-count-default and random sequence numbers")
	})

	t.Run("another sniffer error is fatal", func(t *testing.T) {
		h := &linkHandle{&filterHandle{setErr: rejected}, layers.LinkTypeEthernet}
		useCaptureHandle(t, h, nil)

		stack, err := OpenTCPStack(
			"",
			zerolog.Nop(),
			iface,
			ipv4Required,
			Senders{},
			NewHopEstimator(),
		)

		require.ErrorIs(t, err, rejected)
		assert.EqualError(t, err,
			"on test0: set SYN/ACK capture filter: program rejected")
		assert.Nil(t, stack)
		assert.True(t, h.closed, "the handle is closed")
	})

	t.Run("an open error is fatal", func(t *testing.T) {
		useCaptureHandle(t, nil, rejected)

		stack, err := OpenTCPStack(
			"",
			zerolog.Nop(),
			iface,
			ipv4Required,
			Senders{},
			NewHopEstimator(),
		)

		require.ErrorIs(t, err, rejected)
		assert.EqualError(t, err, "on test0: program rejected")
		assert.Nil(t, stack)
	})
}

func TestOpenTCPStack_Interfaces(t *testing.T) {
	v4 := net.ParseIP("203.0.113.1")
	v6 := net.ParseIP("2001:db8::1")

	t.Run("two interfaces get a handle each", func(t *testing.T) {
		eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
		tun := &linkHandle{&filterHandle{}, layers.LinkTypeRaw}
		opened := useCaptureHandles(
			t,
			map[string]capture.Handle{"en0": eth, "gif0": tun},
			nil,
		)

		stack, err := OpenTCPStack(
			"",
			zerolog.Nop(),
			append(egress("en0", ipv4Only), egress("gif0", ipv6Only)...),
			ipv4Required, Senders{},
			NewHopEstimator(),
		)

		require.NoError(t, err)
		assert.Equal(t, []string{"en0", "gif0"}, *opened)
		assert.Len(t, stack.Sniffers, 2)
		assert.Equal(t,
			filterOf(t, capture.SynAckFilter, layers.LinkTypeEthernet, ipv4Only),
			eth.filter)
		assert.Equal(t,
			filterOf(t, capture.SynAckFilter, layers.LinkTypeRaw, ipv6Only),
			tun.filter)
		assert.True(t, stack.LearnsSeqAck(v4))
		assert.True(t, stack.LearnsSeqAck(v6))
	})

	t.Run("one interface of both families gets one handle", func(t *testing.T) {
		eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
		opened := useCaptureHandles(t, map[string]capture.Handle{"en0": eth}, nil)

		stack, err := OpenTCPStack(
			"",
			zerolog.Nop(),
			egress("en0", bothFams),
			ipv4Required,
			Senders{},
			NewHopEstimator(),
		)

		require.NoError(t, err)
		assert.Equal(t, []string{"en0"}, *opened)
		assert.Len(t, stack.Sniffers, 1)
		assert.Equal(t,
			filterOf(t, capture.SynAckFilter, layers.LinkTypeEthernet, bothFams),
			eth.filter)
		assert.True(t, stack.LearnsSeqAck(v4))
		assert.True(t, stack.LearnsSeqAck(v6))
	})

	t.Run("an unsupported link drops only its families", func(t *testing.T) {
		eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
		sll := &linkHandle{&filterHandle{}, layers.LinkTypeLinuxSLL}
		useCaptureHandles(t, map[string]capture.Handle{"en0": eth, "sll0": sll}, nil)
		var logs bytes.Buffer

		stack, err := OpenTCPStack(
			"",
			zerolog.New(&logs),
			append(egress("en0", ipv4Only), egress("sll0", ipv6Only)...),
			ipv4Required, Senders{},
			NewHopEstimator(),
		)

		require.NoError(t, err)
		assert.Len(t, stack.Sniffers, 1)
		assert.NotNil(t, stack.SeqAcks)
		assert.NotEmpty(t, eth.filter)
		assert.False(t, eth.closed)
		assert.True(t, sll.closed, "the unsupported handle is closed")
		assert.Contains(t, logs.String(), `"level":"warn"`)
		assert.Contains(t, logs.String(), `"interface":"sll0"`)
		assert.True(t, stack.LearnsSeqAck(v4))
		assert.False(t, stack.LearnsSeqAck(v6))
	})
}

func TestTCPStack_LearnsSeqAck(t *testing.T) {
	tcs := []struct {
		name   string
		learns netutil.FamilySet
		ip     net.IP
		want   bool
	}{
		{"ipv4 learned", ipv4Only, net.ParseIP("203.0.113.1"), true},
		{"ipv4-mapped is ipv4", ipv4Only, net.ParseIP("::ffff:203.0.113.1"), true},
		{"ipv6 not learned", ipv4Only, net.ParseIP("2001:db8::1"), false},
		{"ipv6 learned", ipv6Only, net.ParseIP("2001:db8::1"), true},
		{"ipv4 not learned", ipv6Only, net.ParseIP("203.0.113.1"), false},
		{"both", bothFams, net.ParseIP("2001:db8::1"), true},
		{"none", 0, net.ParseIP("203.0.113.1"), false},
		{"invalid address", bothFams, net.IP{1, 2, 3}, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			s := &TCPStack{learns: tc.learns}
			assert.Equal(t, tc.want, s.LearnsSeqAck(tc.ip))
		})
	}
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

	t.Run("no sniffer fails at once", func(t *testing.T) {
		s := &TCPStack{learns: bothFams}

		_, ok := s.Wait(context.Background(), SeqAckKey(local, v4), time.Minute)

		assert.False(t, ok)
	})
}
