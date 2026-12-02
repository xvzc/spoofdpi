package desync

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
)

func TestOpenUDPStack(t *testing.T) {
	iface := egress("test0", ipv4Only)
	rejected := errors.New("program rejected")

	t.Run("a supported link type starts the sniffer", func(t *testing.T) {
		h := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
		useCaptureHandle(t, h, nil)
		var logs bytes.Buffer
		senders := inject.Senders{V4: &injecttest.Sender{}}
		hops := NewHopEstimator()

		stack, err := OpenUDPStack(
			"", zerolog.New(&logs), iface, ipv4Required, senders, hops,
		)

		require.NoError(t, err)
		assert.Len(t, stack.Sniffers, 1)
		assert.Equal(
			t,
			senders,
			stack.Writer,
			"the stack sends through the senders it is given",
		)
		assert.Same(t, hops, stack.Hops, "the sniffers learn into the hops it is given")
		assert.Equal(t,
			filterOf(t, capture.UDPFilter, layers.LinkTypeEthernet, ipv4Only),
			h.filter)
		assert.False(t, h.closed)
		assert.Empty(t, logs.String())
	})

	t.Run("an unsupported link type leaves nothing to learn", func(t *testing.T) {
		h := &linkHandle{&filterHandle{}, layers.LinkTypeLinuxSLL}
		useCaptureHandle(t, h, nil)
		var logs bytes.Buffer
		senders := inject.Senders{V4: &injecttest.Sender{}}

		stack, err := OpenUDPStack(
			"", zerolog.New(&logs), iface, ipv4Required, senders, NewHopEstimator(),
		)

		require.NoError(t, err)
		assert.Empty(t, stack.Sniffers)
		assert.Equal(
			t,
			senders,
			stack.Writer,
			"the stack sends through the senders it is given",
		)
		assert.Empty(t, h.filter)
		assert.True(t, h.closed, "the handle is closed")
		assert.Zero(t, h.reads.Load())
		assert.Contains(t, logs.String(), `"level":"warn"`)
		assert.Contains(t, logs.String(), `"interface":"test0"`)
		assert.Contains(t, logs.String(), "unsupported link type: 113")
		assert.Contains(t, logs.String(),
			"hop counts are not learned on this interface; "+
				"fake packets use hop-count-default")
	})

	t.Run("another sniffer error is fatal", func(t *testing.T) {
		h := &linkHandle{&filterHandle{setErr: rejected}, layers.LinkTypeEthernet}
		useCaptureHandle(t, h, nil)

		stack, err := OpenUDPStack(
			"",
			zerolog.Nop(),
			iface,
			ipv4Required,
			inject.Senders{},
			NewHopEstimator(),
		)

		require.ErrorIs(t, err, rejected)
		assert.EqualError(t, err,
			"on test0: set UDP capture filter: program rejected")
		assert.Nil(t, stack)
		assert.True(t, h.closed, "the handle is closed")
	})

	t.Run("an open error is fatal", func(t *testing.T) {
		useCaptureHandle(t, nil, rejected)

		stack, err := OpenUDPStack(
			"",
			zerolog.Nop(),
			iface,
			ipv4Required,
			inject.Senders{},
			NewHopEstimator(),
		)

		require.ErrorIs(t, err, rejected)
		assert.EqualError(t, err, "on test0: program rejected")
		assert.Nil(t, stack)
	})
}

func TestOpenUDPStack_Interfaces(t *testing.T) {
	t.Run("two interfaces get a handle each", func(t *testing.T) {
		eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
		tun := &linkHandle{&filterHandle{}, layers.LinkTypeRaw}
		opened := useCaptureHandles(
			t,
			map[string]capture.Handle{"en0": eth, "gif0": tun},
			nil,
		)

		stack, err := OpenUDPStack(
			"",
			zerolog.Nop(),
			append(egress("en0", ipv4Only), egress("gif0", ipv6Only)...),
			ipv4Required, inject.Senders{},
			NewHopEstimator(),
		)

		require.NoError(t, err)
		assert.Equal(t, []string{"en0", "gif0"}, *opened)
		assert.Len(t, stack.Sniffers, 2)
		assert.Equal(t,
			filterOf(t, capture.UDPFilter, layers.LinkTypeEthernet, ipv4Only),
			eth.filter)
		assert.Equal(t,
			filterOf(t, capture.UDPFilter, layers.LinkTypeRaw, ipv6Only),
			tun.filter)
	})

	t.Run("one interface of both families gets one handle", func(t *testing.T) {
		eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
		opened := useCaptureHandles(t, map[string]capture.Handle{"en0": eth}, nil)

		stack, err := OpenUDPStack(
			"",
			zerolog.Nop(),
			egress("en0", bothFams),
			ipv4Required,
			inject.Senders{},
			NewHopEstimator(),
		)

		require.NoError(t, err)
		assert.Equal(t, []string{"en0"}, *opened)
		assert.Len(t, stack.Sniffers, 1)
		assert.Equal(t,
			filterOf(t, capture.UDPFilter, layers.LinkTypeEthernet, bothFams),
			eth.filter)
	})

	t.Run("an unsupported link keeps the other handles", func(t *testing.T) {
		eth := &linkHandle{&filterHandle{}, layers.LinkTypeEthernet}
		sll := &linkHandle{&filterHandle{}, layers.LinkTypeLinuxSLL}
		useCaptureHandles(t, map[string]capture.Handle{"en0": eth, "sll0": sll}, nil)
		var logs bytes.Buffer

		stack, err := OpenUDPStack(
			"",
			zerolog.New(&logs),
			append(egress("en0", ipv4Only), egress("sll0", ipv6Only)...),
			ipv4Required, inject.Senders{},
			NewHopEstimator(),
		)

		require.NoError(t, err)
		assert.Len(t, stack.Sniffers, 1)
		assert.NotEmpty(t, eth.filter)
		assert.False(t, eth.closed)
		assert.True(t, sll.closed, "the unsupported handle is closed")
		assert.Contains(t, logs.String(), `"interface":"sll0"`)
	})
}
