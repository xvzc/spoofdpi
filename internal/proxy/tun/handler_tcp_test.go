package tun

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"github.com/xvzc/spoofdpi/internal/rule"
	"golang.org/x/sys/unix"
)

// clientHelloRecord returns a Client Hello record for www.example.com, whose
// name is as long as the IP literals that replace it in place.
func clientHelloRecord(t *testing.T) []byte {
	t.Helper()
	raw, err := proto.NewTLSFakeClientHello("www.example.com", 0)
	require.NoError(t, err)
	return raw
}

// clientHelloSNI returns the server name in clientHelloRecord.
func clientHelloSNI(t *testing.T) string {
	t.Helper()
	raw := clientHelloRecord(t)
	start, end, err := proto.SNIOffset(raw)
	require.NoError(t, err)
	return string(raw[start:end])
}

// fakeDialer stands in for netutil.DialFastest. Each dial records its
// network, the first address and port of its destination, and its
// options, and returns one end of a pipe, whose other end is kept as the
// upstream, or fails with err. While hold is open, a dial waits for it to
// close or for its context to end.
type fakeDialer struct {
	err  error
	hold chan struct{}
	// beforeDial, if not nil, runs as each dial starts.
	beforeDial func()

	active atomic.Int32
	mu     sync.Mutex
	dsts   []string
	opts   []netutil.DialOptions
	peers  []net.Conn
}

func (d *fakeDialer) dial(
	ctx context.Context,
	network string,
	addrs []netip.Addr,
	port int,
	o netutil.DialOptions,
) (net.Conn, error) {
	d.active.Add(1)
	defer d.active.Add(-1)
	if d.beforeDial != nil {
		d.beforeDial()
	}

	d.mu.Lock()
	addr := net.JoinHostPort(addrs[0].String(), strconv.Itoa(port))
	d.dsts = append(d.dsts, network+" "+addr)
	d.opts = append(d.opts, o)
	d.mu.Unlock()

	if d.hold != nil {
		select {
		case <-d.hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if d.err != nil {
		return nil, d.err
	}

	conn, peer := net.Pipe()
	d.mu.Lock()
	d.peers = append(d.peers, peer)
	d.mu.Unlock()
	return conn, nil
}

func (d *fakeDialer) dials() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dsts...)
}

// upstream returns the server end of the i-th successful dial.
func (d *fakeDialer) upstream(t *testing.T, i int) net.Conn {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	require.Greater(t, len(d.peers), i, "dial %d did not succeed", i)
	return d.peers[i]
}

func (d *fakeDialer) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range d.peers {
		_ = p.Close()
	}
}

// newFakeDialer returns a fakeDialer whose upstreams are closed when the
// test ends.
func newFakeDialer(t *testing.T) *fakeDialer {
	d := &fakeDialer{}
	t.Cleanup(d.close)
	return d
}

// handleFirstData runs h.Handle on a client that sends firstData and on
// rConn, with addrSel, the selection Dial returned with rConn, and reports
// whether anything of it reached upstream, the server end of rConn. It ends
// the connection and waits for Handle to return.
func handleFirstData(
	t *testing.T,
	h *TCPHandler,
	rConn net.Conn,
	addrSel proxy.RuleSelection,
	upstream net.Conn,
	firstData []byte,
) (forwarded bool) {
	t.Helper()
	lConn, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	dst := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 443)

	done := make(chan struct{})
	go func() {
		h.Handle(context.Background(), lConn, rConn, dst, addrSel)
		close(done)
	}()
	go func() { _, _ = peer.Write(firstData) }()

	require.NoError(t, upstream.SetReadDeadline(time.Now().Add(5*time.Second)))
	n, err := upstream.Read(make([]byte, len(firstData)))
	if err != nil {
		require.ErrorIs(t, err, io.EOF, "Handle must close the upstream it does not use")
		// The client connection is closed too.
		_, err := peer.Read(make([]byte, 1))
		assert.ErrorIs(t, err, io.EOF)
	}

	_ = peer.Close()
	_ = upstream.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle did not return")
	}
	return n > 0
}

// matchedRules returns the names of the rules in the trace "match"
// summaries of logs, in the order they were logged.
func matchedRules(t *testing.T, logs string) []string {
	t.Helper()

	var names []string
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var entry struct {
			Message string `json:"message"`
			Summary struct {
				Name string `json:"name"`
			} `json:"summary"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		if entry.Message == "match" {
			names = append(names, entry.Summary.Name)
		}
	}
	return names
}

// Dial selects the rule of the address, and Handle the rule of a TLS
// connection with its SNI as well; the trace "match" summaries name the
// rule each selects.
func TestTCPHandler_RuleSelection(t *testing.T) {
	const dstCIDR = "203.0.113.0/24"
	sni := clientHelloSNI(t)

	clientHello := clientHelloRecord(t)
	plain := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")

	// An IP literal of the same length as the SNI, so that it can replace it
	// in place.
	const ipLiteral = "203.113.113.177"
	require.Len(t, ipLiteral, len(sni))
	ipLiteralHello := bytes.Replace(clientHello, []byte(sni), []byte(ipLiteral), 1)
	require.NotEqual(t, clientHello, ipLiteralHello)

	addrRule := func() *config.Rule {
		return &config.Rule{
			Name:     "addr",
			Priority: 10,
			Match:    &config.MatchAttrs{CIDRs: []string{dstCIDR}},
		}
	}
	domainRule := func(domain string, priority uint16) *config.Rule {
		return &config.Rule{
			Name:     "domain",
			Priority: priority,
			Match:    &config.MatchAttrs{Domains: []string{domain}},
		}
	}

	tcs := []struct {
		name      string
		rules     []*config.Rule
		firstData []byte
		// wantRules are the rules selected by Dial, then by Handle for TLS.
		wantRules []string
	}{
		{
			"plain tcp: the address rule",
			[]*config.Rule{addrRule()},
			plain,
			[]string{"addr"},
		},
		{
			"tls without a domain match: the address rule",
			[]*config.Rule{addrRule(), domainRule("other.test", 20)},
			clientHello,
			[]string{"addr"},
		},
		{
			"tls: the domain rule by sni",
			[]*config.Rule{domainRule(sni, 5)},
			clientHello,
			[]string{"domain"},
		},
		{
			"higher-priority sni domain rule overrides an address rule",
			[]*config.Rule{addrRule(), domainRule(sni, 20)},
			clientHello,
			[]string{"addr", "domain"},
		},
		{
			"lower-priority sni domain rule loses to an address rule",
			[]*config.Rule{addrRule(), domainRule(sni, 5)},
			clientHello,
			[]string{"addr"},
		},
		{
			"address rule wins a priority tie with an sni domain rule",
			[]*config.Rule{addrRule(), domainRule(sni, 10)},
			clientHello,
			[]string{"addr"},
		},
		{
			"tls: an ip literal sni is not matched as a domain",
			[]*config.Rule{addrRule(), domainRule(ipLiteral, 20)},
			ipLiteralHello,
			[]string{"addr"},
		},
		{
			"tls: no rule",
			nil,
			clientHello,
			nil,
		},
		{
			"plain tcp: a domain rule does not apply, there is no name",
			[]*config.Rule{domainRule(sni, 20)},
			plain, nil,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rs := rule.NewRuleSet()
			for _, r := range tc.rules {
				require.NoError(t, rs.Add(r))
			}

			var logs bytes.Buffer
			h := NewTCPHandler(
				zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.TraceLevel),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				&proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
				noBind,
			)
			dialer := newFakeDialer(t)
			h.dial = dialer.dial
			dst := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 443)

			rConn, addrSel, err := h.Dial(context.Background(), dst)
			require.NoError(t, err)
			require.Len(t, dialer.dials(), 1)

			// handleFirstData waits for Handle to return, so logs is
			// complete.
			assert.True(
				t,
				handleFirstData(t, h, rConn, addrSel, dialer.upstream(t, 0), tc.firstData),
			)
			assert.Equal(t, tc.wantRules, matchedRules(t, logs.String()))
		})
	}
}

// hopRegistrar records the addresses registered for hop-count learning.
type hopRegistrar struct {
	desync.HopRegistry
	mu         sync.Mutex
	registered [][]netip.Addr
}

func (r *hopRegistrar) Register(_ desync.Proto, addrs []netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registered = append(r.registered, addrs)
}

func (r *hopRegistrar) registrations() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.registered)
}

// Each selectable config has its own TCP timeout, so the timeout the dial
// carries identifies the config Dial applied.
const (
	addrRuleTCPTimeout   = 100 * time.Second
	domainRuleTCPTimeout = 200 * time.Second
)

// Dial applies the rule of the address, and Handle the rule selected with
// the SNI: the dial carries the TCP timeout of the address rule only.
func TestTCPHandler_AppliedConfig(t *testing.T) {
	const dstIP = "203.0.113.7"
	sni := clientHelloSNI(t)
	clientHello := clientHelloRecord(t)

	// An IP literal of the same length as the SNI, so that it can replace it
	// in place.
	const ipLiteral = "203.113.113.177"
	require.Len(t, ipLiteral, len(sni))
	ipLiteralHello := bytes.Replace(clientHello, []byte(sni), []byte(ipLiteral), 1)
	require.NotEqual(t, clientHello, ipLiteralHello)

	plain := []byte("GET / HTTP/1.1\r\nHost: " + sni + "\r\n\r\n")

	addrRule := &config.Rule{
		Name:     "addr",
		Priority: 10,
		Match:    &config.MatchAttrs{CIDRs: []string{"203.0.113.0/24"}},
	}
	addrRule.Config.Conn.TCPTimeout = addrRuleTCPTimeout
	addrRule.Config.Desync.TLS.FakePreflight = 1

	domainRule := func(domain string, priority uint16) *config.Rule {
		r := &config.Rule{
			Name:     "domain",
			Priority: priority,
			Match:    &config.MatchAttrs{Domains: []string{domain}},
		}
		r.Config.Conn.TCPTimeout = domainRuleTCPTimeout
		r.Config.Desync.TLS.FakePreflight = 1
		return r
	}

	tcs := []struct {
		name      string
		rules     []*config.Rule
		firstData []byte
		// wantTimeout is the TCP timeout the dial must carry, 0 for the
		// base config, which has none.
		wantTimeout time.Duration
	}{
		{
			"tls: a domain rule matching the sni does not set the dial timeout",
			[]*config.Rule{domainRule(sni, 10)},
			clientHello, 0,
		},
		{
			"tls: the address rule sets the timeout even when a higher domain rule matches the sni",
			[]*config.Rule{addrRule, domainRule(sni, 20)},
			clientHello,
			addrRuleTCPTimeout,
		},
		{
			"tls: a domain rule not matching the sni does not apply",
			[]*config.Rule{domainRule("other.test", 20)},
			clientHello, 0,
		},
		{
			"tls: an address rule beats an equal-priority domain rule",
			[]*config.Rule{addrRule, domainRule(sni, 10)},
			clientHello, addrRuleTCPTimeout,
		},
		{
			"tls: an ip literal sni is not matched as a domain",
			[]*config.Rule{domainRule(ipLiteral, 20)},
			ipLiteralHello, 0,
		},
		{
			"plain tcp: an address rule applies",
			[]*config.Rule{addrRule},
			plain, addrRuleTCPTimeout,
		},
		{
			"plain tcp: a domain rule does not apply, there is no name",
			[]*config.Rule{domainRule(sni, 20)},
			plain, 0,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rs := rule.NewRuleSet()
			for _, r := range tc.rules {
				require.NoError(t, rs.Add(r))
			}

			h := NewTCPHandler(
				zerolog.Nop(),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				&proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
				noBind,
			)
			dialer := newFakeDialer(t)
			h.dial = dialer.dial
			dst := netip.AddrPortFrom(netip.MustParseAddr(dstIP), 443)

			rConn, addrSel, err := h.Dial(context.Background(), dst)
			require.NoError(t, err)
			require.Len(t, dialer.opts, 1)
			assert.Equal(t, tc.wantTimeout, dialer.opts[0].Timeout)
			assert.NotNil(t, dialer.opts[0].Control, "the dial turns the flow label off")

			assert.True(
				t,
				handleFirstData(t, h, rConn, addrSel, dialer.upstream(t, 0), tc.firstData),
			)
		})
	}
}

// Dial registers the destination for hop-count and sequence learning
// before it dials, whatever the rule of the address, so the SYN/ACK of the
// first connection is learned even when only the rule of the SNI, known
// after it, sends fakes. The SNI does not register it again.
func TestTCPHandler_DialPreparesPassiveLearning(t *testing.T) {
	sni := clientHelloSNI(t)
	domainRule := &config.Rule{
		Name:     "domain",
		Priority: 10,
		Match:    &config.MatchAttrs{Domains: []string{sni}},
	}
	domainRule.Config.Desync.TLS.FakePreflight = 1
	rs := rule.NewRuleSet()
	require.NoError(t, rs.Add(domainRule))

	hops := &hopRegistrar{}
	// The global config sends no fakes.
	h := NewTCPHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, hops, nil, nil),
		proxy.NewTLSAlertWatcher(),
		&proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
		noBind,
	)
	dialer := newFakeDialer(t)
	var registeredAtDial int
	dialer.beforeDial = func() { registeredAtDial = hops.registrations() }
	h.dial = dialer.dial
	dst := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 443)

	rConn, addrSel, err := h.Dial(context.Background(), dst)
	require.NoError(t, err)
	assert.Equal(t, 1, registeredAtDial, "dst is registered before the dial")
	assert.Equal(t, [][]netip.Addr{{dst.Addr()}}, hops.registered)

	clientHello := clientHelloRecord(t)
	assert.True(
		t,
		handleFirstData(t, h, rConn, addrSel, dialer.upstream(t, 0), clientHello),
	)
	assert.Equal(t, 1, hops.registrations(), "the sni does not register dst again")
}

// addrConn reports the addresses of an upstream connection, which the
// pipe it wraps does not have.
type addrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c addrConn) LocalAddr() net.Addr  { return c.local }
func (c addrConn) RemoteAddr() net.Addr { return c.remote }

// cursorStub learns the cursors of the connections to the servers of every
// family: Wait returns cursor at once, and records the key it is asked for.
type cursorStub struct {
	cursor desync.TCPFlowCursor
	mu     sync.Mutex
	keys   []netutil.NATKey
}

func (s *cursorStub) Wait(
	_ context.Context,
	key netutil.NATKey,
	_ time.Duration,
) (desync.TCPFlowCursor, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, key)
	return s.cursor, true
}

// A TLS connection to a server of either family gets its fake packets
// through the sender of that family, from the local address of the
// upstream connection, the uplink address the kernel chose, with the hop
// count learned for the server Dial registered and the sequence numbers
// learned for the connection.
func TestTCPHandler_Handle_FakesPerFamily(t *testing.T) {
	for name, addrs := range map[string][2]string{
		"ipv4": {"192.0.2.10", "203.0.113.7"},
		"ipv6": {"2001:db8::10", "2001:db8:1::7"},
	} {
		t.Run(name, func(t *testing.T) {
			local := &net.TCPAddr{IP: net.ParseIP(addrs[0]), Port: 50000}
			remote := &net.TCPAddr{IP: net.ParseIP(addrs[1]), Port: 443}
			v4, v6 := &injecttest.Sender{}, &injecttest.Sender{}
			hops := desync.NewHopEstimator()
			cursors := &cursorStub{cursor: desync.TCPFlowCursor{Seq: 1001, Ack: 7001}}
			cfg := config.DefaultConfig().RuntimeConfig
			cfg.Desync.TLS.FakePreflight = 1
			cfg.Desync.SafeSNI = testSafeSNI
			h := NewTCPHandler(
				zerolog.Nop(),
				desync.NewTLSDesyncer(
					zerolog.Nop(),
					inject.Senders{V4: v4, V6: v6},
					hops,
					cursors,
					nil,
				),
				proxy.NewTLSAlertWatcher(),
				&proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: &cfg},
				noBind,
			)
			dialer := newFakeDialer(t)
			h.dial = func(
				ctx context.Context,
				network string,
				addrs []netip.Addr,
				port int,
				o netutil.DialOptions,
			) (net.Conn, error) {
				conn, err := dialer.dial(ctx, network, addrs, port, o)
				if err != nil {
					return nil, err
				}
				return addrConn{Conn: conn, local: local, remote: remote}, nil
			}
			dst := netip.AddrPortFrom(remote.AddrPort().Addr().Unmap(), uint16(remote.Port))

			rConn, addrSel, err := h.Dial(context.Background(), dst)
			require.NoError(t, err)
			_, _, registered := hops.Learn(desync.ProtoTCP, remote.IP, 64-12)
			require.True(t, registered, "Dial registers the server for hop learning")

			clientHello := clientHelloRecord(t)
			assert.True(
				t,
				handleFirstData(t, h, rConn, addrSel, dialer.upstream(t, 0), clientHello),
			)

			used, unused := v4, v6
			if remote.IP.To4() == nil {
				used, unused = v6, v4
			}
			assert.Empty(t, unused.Packets())
			sent := used.Packets()
			require.NotEmpty(t, sent, "fake packets are sent")
			for _, p := range sent {
				assert.Equal(t, netip.MustParseAddr(addrs[0]), p.Src,
					"the source is the upstream connection's local address")
				assert.Equal(t, netip.MustParseAddr(addrs[1]), p.Dst)
				assert.Equal(t, uint8(11), p.HopLimit,
					"12 hops learned, minus 1, plus fake-ttl-offset 0")
			}
			pkt := gopacket.NewPacket(sent[0].L4, layers.LayerTypeTCP, gopacket.Default)
			tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
			require.True(t, ok)
			assert.Equal(t, layers.TCPPort(local.Port), tcp.SrcPort)
			assert.Equal(t, uint32(1001), tcp.Seq, "the learned sequence number")
			assert.Equal(
				t,
				[]netutil.NATKey{desync.TCPFlowCursorKey(local, remote)},
				cursors.keys,
			)
		})
	}
}

// A dial that fails is reported to the caller.
func TestTCPHandler_DialFails(t *testing.T) {
	h := NewTCPHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		&proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: &config.RuntimeConfig{}},
		noBind,
	)
	dialer := newFakeDialer(t)
	dialer.err = errors.New("connection refused")
	h.dial = dialer.dial
	dst := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 443)

	_, _, err := h.Dial(context.Background(), dst)
	assert.ErrorIs(t, err, dialer.err)
	assert.Equal(t, []string{"tcp 203.0.113.7:443"}, dialer.dials())
}

// noBind dials without binding to an interface.
func noBind(*net.Dialer, string, net.IP) error { return nil }

// timeoutError is a timeout as gVisor's gonet reports it: a net.Error
// whose Timeout is true, which is not os.ErrDeadlineExceeded.
type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// gonetConn reports the timeouts of the conn it wraps as gonet.TCPConn,
// the conn the TCP handler gets on the TUN, does.
type gonetConn struct{ net.Conn }

func (c gonetConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = &net.OpError{Op: "read", Net: "tcp", Err: timeoutError{}}
	}
	return n, err
}

// A client that sends nothing first, as in a protocol where the server
// speaks first such as SSH, is relayed as plain TCP once the wait for its
// first byte ends: the banner of the server reaches it, and then its
// reply reaches the server.
func TestTCPHandler_Handle_ServerSpeaksFirst(t *testing.T) {
	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"pipe":  func(c net.Conn) net.Conn { return c },
		"gonet": func(c net.Conn) net.Conn { return gonetConn{c} },
	} {
		t.Run(name, func(t *testing.T) { testServerSpeaksFirst(t, wrap) })
	}
}

func testServerSpeaksFirst(t *testing.T, wrap func(net.Conn) net.Conn) {
	const banner = "SSH-2.0-test\r\n"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.Write([]byte(banner)); err != nil {
			return
		}
		_, _ = io.Copy(conn, conn)
	}()

	h := NewTCPHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		&proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: &config.RuntimeConfig{}},
		noBind,
	)
	h.firstByteWait = 50 * time.Millisecond

	lConn, peer := net.Pipe()
	require.NoError(t, peer.SetDeadline(time.Now().Add(5*time.Second)))
	addr := ln.Addr().(*net.TCPAddr)
	dst := netip.AddrPortFrom(addr.AddrPort().Addr().Unmap(), uint16(addr.Port))
	rConn, addrSel, err := h.Dial(context.Background(), dst)
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		h.Handle(context.Background(), wrap(lConn), rConn, dst, addrSel)
		close(done)
	}()

	got := make([]byte, len(banner))
	_, err = io.ReadFull(peer, got)
	require.NoError(t, err)
	assert.Equal(t, banner, string(got))

	_, err = peer.Write([]byte("ping"))
	require.NoError(t, err)
	got = make([]byte, 4)
	_, err = io.ReadFull(peer, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got))

	_ = peer.Close()
	<-done
}

// noSNIClientHello returns the first TLS record of a crypto/tls client
// whose ServerName is empty, as one that connects to an IP address sends.
func noSNIClientHello(t *testing.T) []byte {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	go func() {
		_ = tls.Client(client, &tls.Config{InsecureSkipVerify: true}).Handshake()
	}()

	msg, err := proto.ReadTLSMessage(server)
	require.NoError(t, err)
	require.True(t, msg.IsClientHello())
	_, _, err = msg.ExtractSNIOffset()
	require.Error(t, err, "the client hello must have no sni")
	return msg.Raw()
}

// A ClientHello without an SNI and any other first data is relayed: the
// upstream receives its bytes and the reply of the upstream comes back. The
// address rule applies to a ClientHello without an SNI, with split mode sni
// falling back to sending it whole.
func TestTCPHandler_Handle_RelaysWithoutSNI(t *testing.T) {
	const reply = "reply"
	sni := clientHelloSNI(t)
	noSNIHello := noSNIClientHello(t)
	// A TLS record that is not a ClientHello: a ServerHello header.
	notClientHello := []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}
	notTLS := []byte("SSH-2.0-test\r\n")

	tcs := []struct {
		name      string
		firstData []byte
		// wantRules are the rules selected by Dial, then by Handle with the
		// SNI.
		wantRules []string
	}{
		{"client hello without sni", noSNIHello, []string{"addr"}},
		{"tls record that is not a client hello", notClientHello, []string{"addr"}},
		{"not tls", notTLS, []string{"addr"}},
		{
			"client hello with sni",
			clientHelloRecord(t),
			[]string{"addr", "domain"},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rs := rule.NewRuleSet()
			addrRule := &config.Rule{
				Name:     "addr",
				Priority: 10,
				Match:    &config.MatchAttrs{CIDRs: []string{"203.0.113.0/24"}},
			}
			addrRule.Config.Desync.TLS.SplitMode = config.HTTPSSplitModeSNI
			domainRule := &config.Rule{
				Name:     "domain",
				Priority: 20,
				Match:    &config.MatchAttrs{Domains: []string{sni}},
			}
			domainRule.Config.Desync.TLS.SplitMode = config.HTTPSSplitModeSNI
			require.NoError(t, rs.Add(addrRule))
			require.NoError(t, rs.Add(domainRule))

			var logs bytes.Buffer
			h := NewTCPHandler(
				zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.TraceLevel),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				&proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
				noBind,
			)
			dialer := newFakeDialer(t)
			h.dial = dialer.dial
			dst := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 443)
			rConn, addrSel, err := h.Dial(context.Background(), dst)
			require.NoError(t, err)
			upstream := dialer.upstream(t, 0)
			require.NoError(t, upstream.SetDeadline(time.Now().Add(5*time.Second)))

			lConn, peer := net.Pipe()
			require.NoError(t, peer.SetDeadline(time.Now().Add(5*time.Second)))
			done := make(chan struct{})
			go func() {
				h.Handle(context.Background(), lConn, rConn, dst, addrSel)
				close(done)
			}()
			go func() { _, _ = peer.Write(tc.firstData) }()

			got := make([]byte, len(tc.firstData))
			_, err = io.ReadFull(upstream, got)
			require.NoError(t, err)
			assert.Equal(t, tc.firstData, got)

			go func() { _, _ = upstream.Write([]byte(reply)) }()
			back := make([]byte, len(reply))
			_, err = io.ReadFull(peer, back)
			require.NoError(t, err)
			assert.Equal(t, reply, string(back))

			_ = peer.Close()
			_ = upstream.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Handle did not return")
			}
			assert.Equal(t, tc.wantRules, matchedRules(t, logs.String()))
		})
	}
}

// newHandleHarness returns a handler on rs and base, and starts Handle on a
// connection that Dial made to a fake upstream. It returns the client end,
// the upstream, and a channel that closes when Handle returns.
func newHandleHarness(
	t *testing.T,
	logger zerolog.Logger,
	rs *rule.RuleSet,
) (peer, upstream net.Conn, done chan struct{}) {
	t.Helper()
	h := NewTCPHandler(
		logger,
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		&proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
		noBind,
	)
	dialer := newFakeDialer(t)
	h.dial = dialer.dial
	dst := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 443)
	dialed, addrSel, err := h.Dial(context.Background(), dst)
	require.NoError(t, err)
	// The alert inspector needs the TCP address of the upstream.
	rConn := addrConn{
		Conn:   dialed,
		local:  &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 40000},
		remote: net.TCPAddrFromAddrPort(dst),
	}
	upstream = dialer.upstream(t, 0)
	require.NoError(t, upstream.SetDeadline(time.Now().Add(5*time.Second)))

	lConn, peer := net.Pipe()
	require.NoError(t, peer.SetDeadline(time.Now().Add(5*time.Second)))
	t.Cleanup(func() { _ = peer.Close() })
	done = make(chan struct{})
	go func() {
		h.Handle(context.Background(), lConn, rConn, dst, addrSel)
		close(done)
	}()
	return peer, upstream, done
}

func waitDone(t *testing.T, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle did not return")
	}
}

// The address rule applies to a ClientHello without an SNI: its split mode
// splits the ClientHello, where the base config sends it whole.
func TestTCPHandler_Handle_NoSNIAppliesAddressRule(t *testing.T) {
	hello := noSNIClientHello(t)
	const chunkSize = 50
	require.Greater(t, len(hello), chunkSize)

	chunkRule := &config.Rule{
		Name:     "addr",
		Priority: 10,
		Match:    &config.MatchAttrs{CIDRs: []string{"203.0.113.0/24"}},
	}
	chunkRule.Config.Desync.TLS.SplitMode = config.HTTPSSplitModeChunk
	chunkRule.Config.Desync.TLS.ChunkSize = chunkSize

	tcs := []struct {
		name      string
		rules     []*config.Rule
		wantFirst int
	}{
		{"no rule: sent whole", nil, len(hello)},
		{"address rule with split mode chunk: split", []*config.Rule{chunkRule}, chunkSize},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rs := rule.NewRuleSet()
			for _, r := range tc.rules {
				require.NoError(t, rs.Add(r))
			}
			peer, upstream, done := newHandleHarness(t, zerolog.Nop(), rs)
			go func() { _, _ = peer.Write(hello) }()

			first := make([]byte, len(hello))
			n, err := upstream.Read(first)
			require.NoError(t, err)
			assert.Equal(t, tc.wantFirst, n)

			rest := make([]byte, len(hello)-n)
			_, err = io.ReadFull(upstream, rest)
			require.NoError(t, err)
			assert.Equal(t, hello, append(first[:n], rest...))

			_ = peer.Close()
			_ = upstream.Close()
			waitDone(t, done)
		})
	}
}

// Bytes the client sends in the same write as its first record are relayed
// after it, and a first record cut short closes both connections.
func TestTCPHandler_Handle_FirstRecord(t *testing.T) {
	hello := noSNIClientHello(t)

	t.Run("bytes after the first record are not lost", func(t *testing.T) {
		const extra = "extra-bytes"
		peer, upstream, done := newHandleHarness(t, zerolog.Nop(), rule.NewRuleSet())
		go func() { _, _ = peer.Write(append(append([]byte{}, hello...), extra...)) }()

		got := make([]byte, len(hello)+len(extra))
		_, err := io.ReadFull(upstream, got)
		require.NoError(t, err)
		assert.Equal(t, append(append([]byte{}, hello...), extra...), got)

		_ = peer.Close()
		_ = upstream.Close()
		waitDone(t, done)
	})

	t.Run("a truncated first record closes both connections", func(t *testing.T) {
		peer, upstream, done := newHandleHarness(t, zerolog.Nop(), rule.NewRuleSet())
		go func() {
			_, _ = peer.Write(hello[:len(hello)/2])
			_ = peer.Close()
		}()

		waitDone(t, done)
		_, err := upstream.Read(make([]byte, 1))
		assert.ErrorIs(t, err, io.EOF, "nothing of the record reaches the upstream")
	})
}

// The TLS alert report names the SNI of the ClientHello, and no SNI is
// reported when there is none, though the destination is an address.
func TestTCPHandler_Handle_AlertReportSNI(t *testing.T) {
	const dstHost = "203.0.113.7"
	// A fatal handshake_failure alert.
	alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}

	tcs := []struct {
		name    string
		hello   []byte
		wantSNI string
	}{
		{"with sni", clientHelloRecord(t), clientHelloSNI(t)},
		{"without sni", noSNIClientHello(t), ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			peer, upstream, done := newHandleHarness(
				t,
				zerolog.New(zerolog.SyncWriter(&logs)),
				rule.NewRuleSet(),
			)
			go func() { _, _ = peer.Write(tc.hello) }()
			_, err := io.ReadFull(upstream, make([]byte, len(tc.hello)))
			require.NoError(t, err)
			go func() { _, _ = upstream.Write(alert) }()
			_, err = io.ReadFull(peer, make([]byte, len(alert)))
			require.NoError(t, err)

			_ = peer.Close()
			_ = upstream.Close()
			waitDone(t, done)

			var reported int
			for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
				var entry map[string]any
				require.NoError(t, json.Unmarshal([]byte(line), &entry))
				if _, ok := entry["alert"]; !ok {
					continue
				}
				reported++
				sni, hasSNI := entry["sni"]
				assert.Equal(t, tc.wantSNI != "", hasSNI)
				if hasSNI {
					assert.Equal(t, tc.wantSNI, sni)
				}
				assert.NotContains(t, entry, "host", "the address is not a host")
				assert.NotContains(t, entry["message"], dstHost, "no probe hint for an address")
			}
			assert.Equal(t, 1, reported)
		})
	}
}

// A client that closes before it sends anything is not relayed, and the
// upstream is closed.
func TestTCPHandler_Handle_ClosedBeforeData(t *testing.T) {
	h := NewTCPHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		&proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: &config.RuntimeConfig{}},
		noBind,
	)
	lConn, peer := net.Pipe()
	_ = peer.Close()
	rConn, upstream := net.Pipe()
	t.Cleanup(func() { _ = upstream.Close() })

	dst := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 22)
	done := make(chan struct{})
	go func() {
		// The client sends nothing, so no rule is applied.
		h.Handle(context.Background(), lConn, rConn, dst, proxy.RuleSelection{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle did not return")
	}
	_, err := upstream.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
}

func TestDialFailureLevel(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	opErr := func(err error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", err)}
	}

	tcs := []struct {
		name string
		ctx  context.Context
		err  error
		want zerolog.Level
	}{
		{"shutdown", cancelled, context.Canceled, zerolog.DebugLevel},
		{"refused", context.Background(), opErr(syscall.ECONNREFUSED), zerolog.WarnLevel},
		{
			"host unreachable",
			context.Background(),
			opErr(syscall.EHOSTUNREACH),
			zerolog.WarnLevel,
		},
		{
			"network unreachable",
			context.Background(),
			opErr(syscall.ENETUNREACH),
			zerolog.WarnLevel,
		},
		{
			"timeout",
			context.Background(),
			&net.OpError{Op: "dial", Err: timeoutError{}},
			zerolog.WarnLevel,
		},
		{
			"unexpected",
			context.Background(),
			errors.New("no addresses"),
			zerolog.ErrorLevel,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, dialFailureLevel(tc.ctx, tc.err))
		})
	}
}

// flowLabelBinder binds each dial with a control that turns
// IPV6_AUTOFLOWLABEL on, as a kernel default may, and keeps the socket of
// the dial, so a test can read the option the socket ends up with.
type flowLabelBinder struct {
	mu   sync.Mutex
	sock syscall.RawConn
}

func (s *flowLabelBinder) BindDialer(d *net.Dialer, _ string, _ net.IP) error {
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(
				int(fd),
				unix.IPPROTO_IPV6,
				unix.IPV6_AUTOFLOWLABEL,
				1,
			)
		})
		s.mu.Lock()
		s.sock = c
		s.mu.Unlock()
		return errors.Join(err, sockErr)
	}
	return nil
}

// autoFlowLabel returns IPV6_AUTOFLOWLABEL of the socket of the dial.
func (s *flowLabelBinder) autoFlowLabel(t *testing.T) int {
	t.Helper()
	s.mu.Lock()
	sock := s.sock
	s.mu.Unlock()
	require.NotNil(t, sock, "the dial must run the control of Bind")
	var v int
	var sockErr error
	require.NoError(t, sock.Control(func(fd uintptr) {
		v, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_AUTOFLOWLABEL)
	}))
	require.NoError(t, sockErr)
	return v
}

// The TCP handler dials an IPv6 destination with the automatic flow label
// off, set after the control of Bind.
func TestTCPHandler_Handle_NoAutoFlowLabel(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("listen tcp6 [::1]: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	binder := &flowLabelBinder{}
	h := NewTCPHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		&proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: &config.RuntimeConfig{}},
		binder.BindDialer,
	)
	lConn, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	addr := ln.Addr().(*net.TCPAddr)
	dst := netip.AddrPortFrom(addr.AddrPort().Addr().Unmap(), uint16(addr.Port))

	rConn, addrSel, err := h.Dial(context.Background(), dst)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		h.Handle(context.Background(), lConn, rConn, dst, addrSel)
		close(done)
	}()
	go func() { _, _ = peer.Write([]byte("ping")) }()

	select {
	case conn := <-accepted:
		t.Cleanup(func() { _ = conn.Close() })
	case <-time.After(5 * time.Second):
		t.Fatal("the handler did not dial the destination")
	}
	assert.Equal(t, 0, binder.autoFlowLabel(t))

	_ = peer.Close()
	<-done
}
