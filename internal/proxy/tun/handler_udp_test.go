package tun

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// dialCounter counts dial attempts and fails each one, so a flow that
// gets as far as dialing ends without touching the network.
type dialCounter struct {
	dials atomic.Int32
}

func (s *dialCounter) BindDialer(*net.Dialer, string, net.IP) error {
	s.dials.Add(1)
	return errors.New("dial disabled in test")
}

// Handle selects the rule of the destination's address, which the trace
// "match" summary names, and dials the destination.
func TestUDPHandler_Handle_RuleSelection(t *testing.T) {
	tcs := []struct {
		name      string
		dstIP     string
		wantRules []string
	}{
		{"destination in the rule's range", "203.0.113.7", []string{"udp"}},
		{"destination outside the rule's range", "198.51.100.7", nil},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rs := rule.NewRuleSet()
			require.NoError(t, rs.Add(&config.Rule{
				Name:     "udp",
				Priority: 10,
				Match:    &config.MatchAttrs{CIDRs: []string{"203.0.113.0/24"}},
			}))

			var logs bytes.Buffer
			dialer := &dialCounter{}
			h := NewUDPHandler(
				zerolog.New(&logs).Level(zerolog.TraceLevel),
				desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
				&proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
				dialer.BindDialer,
			)

			lConn, peer := net.Pipe()
			defer func() { _ = peer.Close() }()

			dst := netip.AddrPortFrom(netip.MustParseAddr(tc.dstIP), 443)

			done := make(chan struct{})
			go func() {
				h.Handle(context.Background(), lConn, dst)
				close(done)
			}()

			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Handle did not return")
			}

			assert.Equal(t, int32(1), dialer.dials.Load())
			assert.Equal(t, tc.wantRules, matchedRules(t, logs.String()))

			// The flow is closed: the client side sees the end of the pipe.
			_, err := peer.Read(make([]byte, 1))
			assert.ErrorIs(t, err, io.EOF)
		})
	}
}

// A UDP flow to a server of either family gets its fake packets through
// the sender of that family, on the flow of the upstream socket: from its
// local address and port, to the server.
func TestUDPHandler_Handle_FakesPerFamily(t *testing.T) {
	for name, listenAddr := range map[string]string{
		"ipv4": "127.0.0.1:0",
		"ipv6": "[::1]:0",
	} {
		t.Run(name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp", listenAddr)
			if err != nil {
				t.Skipf("listen udp %s: %v", listenAddr, err)
			}
			t.Cleanup(func() { _ = pc.Close() })
			srvAddr := pc.LocalAddr().(*net.UDPAddr)

			v4, v6 := &injecttest.Sender{}, &injecttest.Sender{}
			cfg := config.DefaultConfig().RuntimeConfig
			cfg.Desync.UDP.FakePreflight = 2
			h := NewUDPHandler(
				zerolog.Nop(),
				desync.NewUDPDesyncer(
					zerolog.Nop(),
					inject.Senders{V4: v4, V6: v6},
					desync.NewHopEstimator(),
					nil,
				),
				&proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: &cfg},
				noBind,
			)
			lConn, peer := net.Pipe()
			t.Cleanup(func() { _ = peer.Close() })
			dst := netip.AddrPortFrom(srvAddr.AddrPort().Addr().Unmap(), uint16(srvAddr.Port))

			done := make(chan struct{})
			go func() {
				h.Handle(context.Background(), lConn, dst)
				close(done)
			}()
			go func() { _, _ = peer.Write([]byte("ping")) }()

			// The fakes are sent before the flow is relayed.
			require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
			_, from, err := pc.ReadFrom(make([]byte, 16))
			require.NoError(t, err, "the handler must relay the datagram")
			upstream := from.(*net.UDPAddr)

			used, unused := v4, v6
			if srvAddr.IP.To4() == nil {
				used, unused = v6, v4
			}
			assert.Empty(t, unused.Packets())
			sent := used.Packets()
			require.Len(t, sent, 2)
			for _, p := range sent {
				assert.Equal(t, upstream.AddrPort().Addr().Unmap(), p.Src,
					"the source is the upstream socket's local address")
				assert.Equal(t, srvAddr.AddrPort().Addr().Unmap(), p.Dst)
				pkt := gopacket.NewPacket(p.L4, layers.LayerTypeUDP, gopacket.Default)
				udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
				require.True(t, ok)
				assert.Equal(t, layers.UDPPort(upstream.Port), udp.SrcPort)
				assert.Equal(t, layers.UDPPort(srvAddr.Port), udp.DstPort)
			}

			_ = peer.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Handle did not return")
			}
		})
	}
}

// The UDP handler dials an IPv6 destination with the automatic flow label
// off, set after the control of Bind. flowLabelBinder is declared in
// handler_tcp_test.go.
func TestUDPHandler_Handle_NoAutoFlowLabel(t *testing.T) {
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("listen udp6 [::1]: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	binder := &flowLabelBinder{}
	h := NewUDPHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
		&proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: &config.RuntimeConfig{}},
		binder.BindDialer,
	)
	lConn, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	addr := pc.LocalAddr().(*net.UDPAddr)
	dst := netip.AddrPortFrom(addr.AddrPort().Addr().Unmap(), uint16(addr.Port))

	done := make(chan struct{})
	go func() {
		h.Handle(context.Background(), lConn, dst)
		close(done)
	}()
	go func() { _, _ = peer.Write([]byte("ping")) }()

	require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, _, err = pc.ReadFrom(make([]byte, 16))
	require.NoError(t, err, "the handler must relay the datagram")
	assert.Equal(t, 0, binder.autoFlowLabel(t))

	_ = peer.Close()
	<-done
}
