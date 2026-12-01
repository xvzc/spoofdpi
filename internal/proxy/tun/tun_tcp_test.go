package tun

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// tcpFamily is an IP family a forwarder test runs over.
type tcpFamily struct {
	name string
	// header returns the IP header of a packet from the client to the
	// destination.
	header func() gopacket.NetworkLayer
	// dial is the dial the forwarder makes for the destination, port 443.
	dial string
}

var tcpFamilies = []tcpFamily{
	{
		name:   "ipv4",
		header: func() gopacket.NetworkLayer { return ipv4Header(layers.IPProtocolTCP) },
		dial:   "tcp 203.0.113.1:443",
	},
	{
		name: "ipv6",
		header: func() gopacket.NetworkLayer {
			return ipv6HeaderTo(layers.IPProtocolTCP, testDst6)
		},
		dial: "tcp [2001:db8::1]:443",
	},
}

// listenTCPForwarder starts a Proxy that forwards IPv6, with a TCP
// handler that applies rs and dials with the returned fakeDialer.
func listenTCPForwarder(t *testing.T, rs *rule.RuleSet) (*Proxy, *fakeDialer) {
	t.Helper()
	h := NewTCPHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		&proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
		noBind,
	)
	dialer := newFakeDialer(t)
	h.dial = dialer.dial
	s := stackOnlyProxy(t, h, nil, nil)
	s.SetIPv6Forwarding(true)
	return s, dialer
}

// injectTCP feeds a TCP segment from the client of family f to the stack.
func injectTCP(t *testing.T, s *Proxy, f tcpFamily, seg *layers.TCP) {
	t.Helper()
	injectPackets(t, s, serializeIP(t, f.header(), seg, nil))
}

func clientSYN() *layers.TCP {
	return &layers.TCP{SrcPort: 40000, DstPort: 443, Seq: 1000, SYN: true, Window: 65535}
}

// readTCP returns the next TCP segment the stack writes towards the TUN,
// or nil if none arrives within timeout.
func readTCP(t *testing.T, s *Proxy, timeout time.Duration) *layers.TCP {
	t.Helper()
	pkt := readPacket(t, s, timeout)
	if pkt == nil {
		return nil
	}
	seg, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	require.True(t, ok, "the answer must be TCP: %v", pkt)
	return seg
}

// The forwarder accepts a connection only once its dial succeeds: the
// client gets no SYN/ACK while the dial is pending, a SYN it retransmits
// then makes no second dial, and the handshake completes once, after the
// dial, handing the connection to the handler.
func TestProxy_TCPDialsBeforeHandshake(t *testing.T) {
	for _, f := range tcpFamilies {
		t.Run(f.name, func(t *testing.T) {
			s, dialer := listenTCPForwarder(t, rule.NewRuleSet())
			dialer.hold = make(chan struct{})

			injectTCP(t, s, f, clientSYN())
			require.Eventually(t, func() bool { return len(dialer.dials()) == 1 },
				2*time.Second, 10*time.Millisecond, "the forwarder must dial")
			assert.Nil(t, readTCP(t, s, 200*time.Millisecond),
				"no SYN/ACK while the dial is pending")

			injectTCP(t, s, f, clientSYN())
			assert.Nil(t, readTCP(t, s, 200*time.Millisecond),
				"a retransmitted SYN is not answered while the dial is pending")
			assert.Equal(
				t,
				[]string{f.dial},
				dialer.dials(),
				"a retransmitted SYN dials once",
			)

			close(dialer.hold)
			synAck := readTCP(t, s, 2*time.Second)
			require.NotNil(t, synAck, "the stack must answer once the dial succeeds")
			assert.True(t, synAck.SYN && synAck.ACK, "the answer must be a SYN-ACK")
			assert.False(t, synAck.RST)
			assert.Equal(t, uint32(1001), synAck.Ack)
			assert.Nil(
				t,
				readTCP(t, s, 200*time.Millisecond),
				"the handshake is answered once",
			)

			injectTCP(t, s, f, &layers.TCP{
				SrcPort: 40000,
				DstPort: 443,
				Seq:     1001,
				Ack:     synAck.Seq + 1,
				ACK:     true,
				Window:  65535,
			})
			assert.Eventually(t, func() bool { return s.conns.Active() == 1 },
				2*time.Second, 10*time.Millisecond, "the tcp handler must get the connection")
			assert.Equal(t, []string{f.dial}, dialer.dials())
		})
	}
}

// A destination that cannot be dialed gets a RST and never a SYN/ACK, so
// the client sees a refused connection.
func TestProxy_TCPRefusedWithoutHandshake(t *testing.T) {
	for _, f := range tcpFamilies {
		t.Run(f.name, func(t *testing.T) {
			s, dialer := listenTCPForwarder(t, rule.NewRuleSet())
			dialer.err = errors.New("connection refused")

			injectTCP(t, s, f, clientSYN())

			rst := readTCP(t, s, 2*time.Second)
			require.NotNil(t, rst, "the stack must answer the SYN")
			assert.True(t, rst.RST, "the answer must be a RST")
			assert.False(t, rst.SYN, "the connection must not be accepted")
			assert.Equal(t, uint32(1001), rst.Ack)
			assert.Nil(t, readTCP(t, s, 200*time.Millisecond), "nothing follows the RST")
			assert.Zero(t, s.conns.Active())
			assert.Equal(t, []string{f.dial}, dialer.dials())
		})
	}
}

// Shutting down while a dial is pending ends the dial and refuses the
// connection.
func TestProxy_TCPShutdownDuringDial(t *testing.T) {
	s, dialer := listenTCPForwarder(t, rule.NewRuleSet())
	dialer.hold = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.serveCtx = ctx

	f := tcpFamilies[0]
	injectTCP(t, s, f, clientSYN())
	require.Eventually(t, func() bool { return dialer.active.Load() == 1 },
		2*time.Second, 10*time.Millisecond, "the forwarder must dial")

	cancel()

	rst := readTCP(t, s, 2*time.Second)
	require.NotNil(t, rst, "the stack must answer the SYN")
	assert.True(t, rst.RST, "the answer must be a RST")
	assert.False(t, rst.SYN, "the connection must not be accepted")
	assert.Eventually(t, func() bool { return dialer.active.Load() == 0 },
		2*time.Second, 10*time.Millisecond, "the dial must end")
	assert.Zero(t, s.conns.Active())
}

// traceRecorder records the message and the trace ID of each log event.
type traceRecorder struct {
	mu     sync.Mutex
	traces map[string]string
}

func (r *traceRecorder) Run(e *zerolog.Event, _ zerolog.Level, msg string) {
	ctx := e.GetCtx()
	if ctx == nil {
		return
	}
	id, _ := logging.TraceIDFromContext(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.traces[msg] = id
}

func (r *traceRecorder) trace(msg string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.traces[msg]
	return id, ok
}

// The logs of the dial and of the handler of a connection carry the same
// trace ID.
func TestProxy_TCPDialSharesTraceID(t *testing.T) {
	rs := rule.NewRuleSet()
	require.NoError(t, rs.Add(&config.Rule{
		Name:     "addr",
		Priority: 10,
		Match:    &config.MatchAttrs{CIDRs: []string{"203.0.113.0/24"}},
	}))
	recorder := &traceRecorder{traces: map[string]string{}}
	h := NewTCPHandler(
		zerolog.New(io.Discard).Level(zerolog.TraceLevel).Hook(recorder),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		&proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
		noBind,
	)
	dialer := newFakeDialer(t)
	h.dial = dialer.dial
	s := stackOnlyProxy(t, h, nil, nil)
	s.SetIPv6Forwarding(true)

	f := tcpFamilies[0]
	injectTCP(t, s, f, clientSYN())
	synAck := readTCP(t, s, 2*time.Second)
	require.NotNil(t, synAck)
	require.True(t, synAck.SYN && synAck.ACK)
	injectTCP(t, s, f, &layers.TCP{
		SrcPort: 40000,
		DstPort: 443,
		Seq:     1001,
		Ack:     synAck.Seq + 1,
		ACK:     true,
		Window:  65535,
	})

	require.Eventually(t, func() bool {
		_, ok := recorder.trace("new remote conn")
		return ok
	}, 2*time.Second, 10*time.Millisecond, "the handler must log the connection")
	dialID, ok := recorder.trace("match")
	require.True(t, ok, "Dial must log the rule it matched")
	handleID, _ := recorder.trace("new remote conn")
	assert.Equal(t, dialID, handleID)
	assert.NotEqual(t, "0000000000000000", dialID)
}

// Shutting down while the handshake waits for the client closes the
// connection to the server at once.
func TestProxy_TCPShutdownDuringHandshake(t *testing.T) {
	s, dialer := listenTCPForwarder(t, rule.NewRuleSet())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.serveCtx = ctx

	injectTCP(t, s, tcpFamilies[0], clientSYN())
	synAck := readTCP(t, s, 2*time.Second)
	require.NotNil(t, synAck)
	require.True(t, synAck.SYN && synAck.ACK)

	cancel()

	upstream := dialer.upstream(t, 0)
	// net.Pipe refuses a deadline once the other end is closed, which is the
	// outcome the test waits for, so only the read decides.
	_ = upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := upstream.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF, "the connection to the server must be closed")
}
