package tun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proto/quictest"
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

// Handle selects the rule of the destination's address for a flow that is
// not QUIC, which the trace "match" summary names, and dials the
// destination.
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
			go func() { _, _ = peer.Write([]byte("ping")) }()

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

// quicTestSNI is the SNI of the QUIC flights of the tests, which the
// domain rule of newQUICTestHandler matches.
const quicTestSNI = "quic.example.test"

// testSafeSNI is the safe-sni of the tests that send fakes carrying it.
const testSafeSNI = "safe.example.test"

// newQUICTestHandler returns a UDP handler whose fakes go to the returned
// sender, with base as the config of no rule and these rules: "addr", for
// a range no loopback address is in, and "domain", for quicTestSNI, which
// sends 2 fake QUIC Initials. Every config carries testSafeSNI. It logs at
// trace level to logs.
func newQUICTestHandler(
	t *testing.T,
	logs io.Writer,
	base config.RuntimeConfig,
) (*UDPHandler, *injecttest.Sender) {
	t.Helper()
	base.Desync.SafeSNI = testSafeSNI
	domainCfg := base
	domainCfg.Desync.QUIC = config.QUICOptions{
		Mode:          config.QUICModeFake,
		FakePreflight: 2,
	}

	rs := rule.NewRuleSet()
	require.NoError(t, rs.Add(&config.Rule{
		Name:     "addr",
		Priority: 10,
		Match:    &config.MatchAttrs{CIDRs: []string{"203.0.113.0/24"}},
		Config:   base,
	}))
	require.NoError(t, rs.Add(&config.Rule{
		Name:     "domain",
		Priority: 10,
		Match:    &config.MatchAttrs{Domains: []string{quicTestSNI}},
		Config:   domainCfg,
	}))

	sender := &injecttest.Sender{}
	h := NewUDPHandler(
		zerolog.New(logs).Level(zerolog.TraceLevel),
		desync.NewUDPDesyncer(
			zerolog.Nop(),
			inject.Senders{V4: sender, V6: &injecttest.Sender{}},
			desync.NewHopEstimator(),
			nil,
		),
		&proxy.RuleSelector{Rules: rs, Base: &base},
		noBind,
	)
	return h, sender
}

// listenUDPUpstream returns a loopback UDP server and its address.
func listenUDPUpstream(t *testing.T) (net.PacketConn, netip.AddrPort) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
	return pc, pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

// startUDPHandle runs h.Handle for a flow to dst on a pipe, and returns the
// client's end of the pipe and a function that waits for Handle to return.
func startUDPHandle(
	t *testing.T,
	h *UDPHandler,
	dst netip.AddrPort,
) (net.Conn, func()) {
	t.Helper()
	lConn, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	require.NoError(t, peer.SetDeadline(time.Now().Add(5*time.Second)))

	done := make(chan struct{})
	go func() {
		h.Handle(context.Background(), lConn, dst)
		close(done)
	}()
	return peer, func() {
		t.Helper()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Handle did not return")
		}
	}
}

// readUpstream reads a datagram from pc, failing t when none arrives.
func readUpstream(t *testing.T, pc net.PacketConn) ([]byte, net.Addr) {
	t.Helper()
	buf := make([]byte, maxUDPDatagram)
	n, from, err := pc.ReadFrom(buf)
	require.NoError(t, err, "a datagram must reach the upstream")
	return buf[:n], from
}

// fakePayloads returns the UDP payloads of the fakes sender got.
func fakePayloads(t *testing.T, sender *injecttest.Sender) [][]byte {
	t.Helper()
	var payloads [][]byte
	for _, p := range sender.Packets() {
		pkt := gopacket.NewPacket(p.L4, layers.LayerTypeUDP, gopacket.Default)
		udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
		require.True(t, ok)
		payloads = append(payloads, udp.Payload)
	}
	return payloads
}

// A QUIC flow whose ClientHello spans shuffled datagrams, to an address no
// CIDR rule matches, is held until the ClientHello is complete and gets the
// rule of its SNI. The fake Initials of that rule go first, then the held
// datagrams in arrival order, then the later datagrams; replies reach the
// client.
func TestUDPHandler_Handle_QUICReselectBySNI(t *testing.T) {
	for _, n := range []int{2, 3} {
		t.Run(fmt.Sprintf("%d datagrams", n), func(t *testing.T) {
			pc, dst := listenUDPUpstream(t)
			var logs bytes.Buffer
			h, sender := newQUICTestHandler(t, &logs, config.DefaultConfig().RuntimeConfig)
			flight := quictest.NewFlight(t, quictest.FlightOptions{
				SNI: quicTestSNI, Datagrams: n, Shuffle: true, Seed: int64(n),
			})

			peer, wait := startUDPHandle(t, h, dst)
			later := []byte("later datagram")
			go func() {
				for _, d := range flight.Datagrams {
					if _, err := peer.Write(d); err != nil {
						return
					}
				}
				_, _ = peer.Write(later)
			}()

			first, from := readUpstream(t, pc)
			fakes := fakePayloads(t, sender)
			require.Len(t, fakes, 2, "the fakes go before the first held datagram")
			for _, fake := range fakes {
				_, ok := proto.IsQUICClientInitial(fake)
				assert.True(t, ok, "the fakes are QUIC Initials")
			}

			got := [][]byte{first}
			for range len(flight.Datagrams) {
				d, _ := readUpstream(t, pc)
				got = append(got, d)
			}
			assert.Equal(t, append(flight.Datagrams, later), got)

			_, err := pc.WriteTo([]byte("pong"), from)
			require.NoError(t, err)
			reply := make([]byte, 16)
			rn, err := peer.Read(reply)
			require.NoError(t, err)
			assert.Equal(t, "pong", string(reply[:rn]))

			_ = peer.Close()
			wait()
			assert.Equal(t, []string{"domain"}, matchedRules(t, logs.String()))
		})
	}
}

// A QUIC flow whose ClientHello is not complete when the hold ends gets the
// rule of its address, and its held datagrams are forwarded in order.
func TestUDPHandler_Handle_QUICHoldTimeout(t *testing.T) {
	pc, dst := listenUDPUpstream(t)
	var logs bytes.Buffer
	h, sender := newQUICTestHandler(t, &logs, config.DefaultConfig().RuntimeConfig)
	h.helloWait = 100 * time.Millisecond
	flight := quictest.NewFlight(
		t,
		quictest.FlightOptions{SNI: quicTestSNI, Datagrams: 3},
	)

	peer, wait := startUDPHandle(t, h, dst)
	partial := flight.Datagrams[:2]
	for _, d := range partial {
		_, err := peer.Write(d)
		require.NoError(t, err)
	}

	var got [][]byte
	for range partial {
		d, _ := readUpstream(t, pc)
		got = append(got, d)
	}
	assert.Equal(t, partial, got)

	// The datagram that came after the hold is relayed.
	_, err := peer.Write(flight.Datagrams[2])
	require.NoError(t, err)
	d, _ := readUpstream(t, pc)
	assert.Equal(t, flight.Datagrams[2], d)

	_ = peer.Close()
	wait()
	assert.Empty(t, sender.Packets(), "the address rule sends no fakes")
	assert.Empty(t, matchedRules(t, logs.String()))
}

// A QUIC flow whose rule drops QUIC is never dialed, and its later
// datagrams are read and discarded, unless the rule skips QUIC: then it is
// relayed without fakes.
func TestUDPHandler_Handle_QUICDrop(t *testing.T) {
	tcs := []struct {
		name      string
		skip      bool
		wantDials int32
	}{
		{"drop mode", false, 0},
		{"skip wins over drop mode", true, 1},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig().RuntimeConfig
			cfg.Desync.QUIC = config.QUICOptions{
				Skip: tc.skip, Mode: config.QUICModeDrop, FakePreflight: 2,
			}
			sender := &injecttest.Sender{}
			dialer := &dialCounter{}
			h := NewUDPHandler(
				zerolog.Nop(),
				desync.NewUDPDesyncer(
					zerolog.Nop(),
					inject.Senders{V4: sender, V6: sender},
					desync.NewHopEstimator(),
					nil,
				),
				&proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: &cfg},
				dialer.BindDialer,
			)
			flight := quictest.NewFlight(
				t,
				quictest.FlightOptions{SNI: quicTestSNI, Datagrams: 2},
			)

			dst := netip.MustParseAddrPort("198.51.100.7:443")
			peer, wait := startUDPHandle(t, h, dst)
			if tc.skip {
				// The dial fails in the test, so the flow ends after the hold.
				for _, d := range flight.Datagrams {
					_, err := peer.Write(d)
					require.NoError(t, err)
				}
			} else {
				for _, d := range append(flight.Datagrams, flight.Datagrams...) {
					_, err := peer.Write(d)
					require.NoError(t, err, "the handler reads every datagram")
				}
				_ = peer.Close()
			}
			wait()

			assert.Equal(t, tc.wantDials, dialer.dials.Load())
			assert.Empty(t, sender.Packets())
		})
	}
}

// A skipped QUIC flow is relayed without fakes, even when its options set
// fake-preflight.
func TestUDPHandler_Handle_QUICSkip(t *testing.T) {
	pc, dst := listenUDPUpstream(t)
	cfg := config.DefaultConfig().RuntimeConfig
	cfg.Desync.QUIC = config.QUICOptions{Skip: true, FakePreflight: 2}
	h, sender := newQUICTestHandler(t, io.Discard, cfg)
	// No domain rule matches, so the base config with skip applies.
	flight := quictest.NewFlight(
		t,
		quictest.FlightOptions{SNI: "other.test", Datagrams: 2},
	)

	peer, wait := startUDPHandle(t, h, dst)
	go func() {
		for _, d := range flight.Datagrams {
			if _, err := peer.Write(d); err != nil {
				return
			}
		}
	}()

	var got [][]byte
	for range flight.Datagrams {
		d, _ := readUpstream(t, pc)
		got = append(got, d)
	}
	assert.Equal(t, flight.Datagrams, got)

	_ = peer.Close()
	wait()
	assert.Empty(t, sender.Packets())
}

// A flow that is not QUIC gets the fakes of [desync.udp], and a QUIC flow
// those of [desync.quic] only.
func TestUDPHandler_Handle_UDPOrQUICOptions(t *testing.T) {
	udpFake := []byte("udp fake")
	tcs := []struct {
		name      string
		datagrams func(t *testing.T) [][]byte
		assert    func(t *testing.T, fakes [][]byte)
	}{
		{
			name:      "not quic: udp options",
			datagrams: func(*testing.T) [][]byte { return [][]byte{[]byte("ping")} },
			assert: func(t *testing.T, fakes [][]byte) {
				assert.Equal(t, [][]byte{udpFake}, fakes)
			},
		},
		{
			name: "quic: quic options",
			datagrams: func(t *testing.T) [][]byte {
				return quictest.NewFlight(t, quictest.FlightOptions{
					SNI: "other.test", Datagrams: 1,
				}).Datagrams
			},
			assert: func(t *testing.T, fakes [][]byte) {
				require.Len(t, fakes, 3)
				for _, fake := range fakes {
					_, ok := proto.IsQUICClientInitial(fake)
					assert.True(t, ok, "the fakes are QUIC Initials")
				}
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			pc, dst := listenUDPUpstream(t)
			cfg := config.DefaultConfig().RuntimeConfig
			cfg.Desync.UDP.FakePreflight = 1
			cfg.Desync.UDP.FakePreflightData = udpFake
			cfg.Desync.QUIC = config.QUICOptions{Mode: config.QUICModeFake, FakePreflight: 3}
			h, sender := newQUICTestHandler(t, io.Discard, cfg)
			datagrams := tc.datagrams(t)

			peer, wait := startUDPHandle(t, h, dst)
			go func() {
				for _, d := range datagrams {
					if _, err := peer.Write(d); err != nil {
						return
					}
				}
			}()

			var got [][]byte
			for range datagrams {
				d, _ := readUpstream(t, pc)
				got = append(got, d)
			}
			assert.Equal(t, datagrams, got)
			tc.assert(t, fakePayloads(t, sender))

			_ = peer.Close()
			wait()
		})
	}
}

// A flow that sends nothing within the wait ends without a dial.
func TestUDPHandler_Handle_NoFirstDatagram(t *testing.T) {
	dialer := &dialCounter{}
	h := NewUDPHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
		&proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: &config.RuntimeConfig{}},
		dialer.BindDialer,
	)
	h.helloWait = 50 * time.Millisecond

	peer, wait := startUDPHandle(t, h, netip.MustParseAddrPort("198.51.100.7:443"))
	wait()

	assert.Equal(t, int32(0), dialer.dials.Load())
	_, err := peer.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
}
