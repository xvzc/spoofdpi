package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/dns"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// udpAssociation is a running UDP ASSOCIATE seen from the client side.
type udpAssociation struct {
	client *net.UDPConn
	relay  *net.UDPAddr
	conn   *udpAssociateConn

	// end closes the TCP connection, which ends the association, and
	// waits for Handle to return.
	end func()
}

// startUdpAssociation serves an association of h, as Handle does, on a
// loopback TCP connection and returns the client's UDP socket and the relay
// address from the reply.
func startUdpAssociation(t *testing.T, h *UdpAssociateHandler) *udpAssociation {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return startUdpAssociationOn(t, h, ln)
}

// startUdpAssociationOn is startUdpAssociation with the TCP connection
// made to ln, which it closes. The client's UDP socket is on ln's IP.
func startUdpAssociationOn(
	t *testing.T,
	h *UdpAssociateHandler,
	ln net.Listener,
) *udpAssociation {
	t.Helper()

	defer func() { _ = ln.Close() }()

	ctrl, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	srvConn, err := ln.Accept()
	require.NoError(t, err)

	c := newUdpAssociateConn(h, srvConn, &proto.SOCKS5Request{})
	done := make(chan struct{})
	go func() {
		_ = c.serve(context.Background())
		close(done)
	}()
	var endOnce sync.Once
	end := func() {
		endOnce.Do(func() {
			_ = ctrl.Close()
			<-done
			_ = srvConn.Close()
		})
	}
	t.Cleanup(end)

	code, relayIP, relayPort := readSOCKS5Reply(t, ctrl)
	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), code)

	lnIP := ln.Addr().(*net.TCPAddr).IP
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: lnIP})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	return &udpAssociation{
		client: client,
		relay:  &net.UDPAddr{IP: relayIP, Port: relayPort},
		conn:   c,
		end:    end,
	}
}

// send sends payload to dst through the relay.
func (a *udpAssociation) send(t *testing.T, dst *net.UDPAddr, payload string) {
	t.Helper()
	a.sendWithHeader(t, createUDPHeaderFromAddr(dst), payload)
}

// sendToName sends payload through the relay to a destination given as a
// domain name (ATYP 3).
func (a *udpAssociation) sendToName(
	t *testing.T,
	name string,
	port int,
	payload string,
) {
	t.Helper()
	header := []byte{0, 0, 0, proto.SOCKS5AddrTypeFQDN, byte(len(name))}
	header = append(header, name...)
	header = binary.BigEndian.AppendUint16(header, uint16(port))
	a.sendWithHeader(t, header, payload)
}

func (a *udpAssociation) sendWithHeader(t *testing.T, header []byte, payload string) {
	t.Helper()
	_, err := a.client.WriteToUDP(append(header, payload...), a.relay)
	require.NoError(t, err)
}

// receive returns the next payload relayed back to the client.
func (a *udpAssociation) receive(t *testing.T) string {
	t.Helper()
	require.NoError(t, a.client.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 1500)
	n, _, err := a.client.ReadFromUDP(buf)
	require.NoError(t, err)
	_, payload, err := parseUDPHeader(buf[:n])
	require.NoError(t, err)
	return string(payload)
}

// key returns the key of the client's flow to dst.
func (a *udpAssociation) key(dst *net.UDPAddr) netutil.NATKey {
	src := a.client.LocalAddr().(*net.UDPAddr)
	return netutil.NewNATKey(src.IP, src.Port, dst.IP, dst.Port)
}

// flow returns the association's open flow from the client to dst, or nil.
func (a *udpAssociation) flow(dst *net.UDPAddr) *udpFlow {
	a.conn.mu.Lock()
	defer a.conn.mu.Unlock()
	return a.conn.flows[a.key(dst)]
}

// hasFlow reports whether the association has an open flow from the client
// to dst.
func (a *udpAssociation) hasFlow(dst *net.UDPAddr) bool {
	return a.flow(dst) != nil
}

// flowCount returns the number of the association's open flows.
func (a *udpAssociation) flowCount() int {
	a.conn.mu.Lock()
	defer a.conn.mu.Unlock()
	return len(a.conn.flows)
}

// startUDPEcho runs a loopback UDP server that echoes each datagram.
func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()

	return conn.LocalAddr().(*net.UDPAddr)
}

func newRelayingUdpAssociateHandler(
	t *testing.T,
	base *config.RuntimeConfig,
	rules ...*config.Rule,
) *UdpAssociateHandler {
	t.Helper()

	rs := rule.NewRuleSet()
	for _, r := range rules {
		require.NoError(t, rs.Add(r))
	}

	return NewUdpAssociateHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, desync.FakeCapability{}),
		&proxy.HostResolver{
			Selector: &proxy.RuleSelector{Rules: rs, Base: base},
			Names:    &stubResolver{},
		},
	)
}

func TestUdpAssociateHandler_Handle_IPv6(t *testing.T) {
	echo := startUDPEcho(t)
	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{})

	a := startUdpAssociationOn(t, h, listenIPv6Loopback(t))

	// The reply advertises the relay on ::1 as an IPv6 address.
	assert.Len(t, a.relay.IP, net.IPv6len, "sent as ATYP 4")
	assert.True(t, a.relay.IP.Equal(net.IPv6loopback))

	a.send(t, echo, "ping")
	assert.Equal(t, "ping", a.receive(t))
}

func TestUdpAssociateHandler_Handle_IdleTimeout(t *testing.T) {
	const short, long = 400 * time.Millisecond, time.Hour

	loopbackRule := func(timeout time.Duration) *config.Rule {
		r := &config.Rule{
			Name:     "loopback",
			Priority: 10,
			Match:    &config.MatchAttrs{CIDRs: []string{"127.0.0.0/8"}},
		}
		r.Config.Conn.UDPIdleTimeout = timeout
		return r
	}

	tcs := []struct {
		name        string
		baseTimeout time.Duration
		rules       []*config.Rule
		wantEvicted bool
	}{
		{"base timeout applies without a rule", short, nil, true},
		{
			"rule timeout overrides a longer base",
			long,
			[]*config.Rule{loopbackRule(short)},
			true,
		},
		{
			"rule timeout overrides a shorter base",
			short,
			[]*config.Rule{loopbackRule(long)},
			false,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := &config.RuntimeConfig{}
			base.Conn.UDPIdleTimeout = tc.baseTimeout

			h := newRelayingUdpAssociateHandler(t, base, tc.rules...)
			a := startUdpAssociation(t, h)

			dst := startUDPEcho(t)
			a.send(t, dst, "hello")
			require.Equal(t, "hello", a.receive(t))

			flow := a.flow(dst)
			require.NotNil(t, flow)

			// The association only drops the flow once its relay goroutine
			// has given up on the idle connection.
			if !tc.wantEvicted {
				assert.Never(t, func() bool {
					return !a.hasFlow(dst)
				}, 2*short, 10*time.Millisecond)
				return
			}

			assert.Eventually(t, func() bool {
				return !a.hasFlow(dst)
			}, 5*time.Second, 10*time.Millisecond)
			// The expired flow's socket is closed.
			_, err := flow.conn.Write([]byte("x"))
			assert.ErrorIs(t, err, net.ErrClosed)

			// The association stays up and opens a new flow.
			a.send(t, dst, "again")
			assert.Equal(t, "again", a.receive(t))
			assert.True(t, a.hasFlow(dst))
		})
	}
}

// stubResolver resolves domain names from a fixed table and counts the
// lookups; a name not in the table resolves to no address, and a name in
// errs fails with its error. It records the DNS options of each name's
// latest lookup.
type stubResolver struct {
	names   map[string]net.IP
	errs    map[string]error
	lookups atomic.Int32
	opts    sync.Map // domain -> *config.DNSOptions
}

func (r *stubResolver) Resolve(
	_ context.Context,
	opts *config.DNSOptions,
	domain string,
) ([]netip.Addr, error) {
	r.lookups.Add(1)
	r.opts.Store(domain, opts)
	if err, ok := r.errs[domain]; ok {
		return nil, err
	}
	ip, ok := r.names[domain]
	if !ok {
		return nil, nil
	}
	addr, _ := netip.AddrFromSlice(ip)
	return []netip.Addr{addr.Unmap()}, nil
}

// lookupOpts returns the DNS options of domain's latest lookup, or nil.
func (r *stubResolver) lookupOpts(domain string) *config.DNSOptions {
	opts, ok := r.opts.Load(domain)
	if !ok {
		return nil
	}
	return opts.(*config.DNSOptions)
}

func TestUdpAssociateHandler_Handle_NameLookup(t *testing.T) {
	ruleDNS := &config.Rule{
		Name:     "rule dns",
		Priority: 10,
		Match:    &config.MatchAttrs{Domains: []string{"rule.test"}},
	}
	ruleDNS.Config.DNS.HTTPSURL = "rule"
	base := &config.RuntimeConfig{}
	base.DNS.HTTPSURL = "base"

	h := newRelayingUdpAssociateHandler(t, base, ruleDNS)
	dst := startUDPEcho(t)
	resolver := &stubResolver{
		names: map[string]net.IP{"rule.test": dst.IP, "base.test": dst.IP},
		errs:  map[string]error{"fail.test": errors.New("lookup failed")},
	}
	h.hosts.Names = resolver
	a := startUdpAssociation(t, h)

	// A failed lookup drops only that datagram.
	a.sendToName(t, "fail.test", dst.Port, "failed")
	a.sendToName(t, "rule.test", dst.Port, "by rule")
	assert.Equal(t, "by rule", a.receive(t))
	a.sendToName(t, "base.test", dst.Port, "by base")
	assert.Equal(t, "by base", a.receive(t))

	assert.Equal(t, int32(3), resolver.lookups.Load())
	if opts := resolver.lookupOpts("rule.test"); assert.NotNil(t, opts) {
		assert.Equal(t, "rule", opts.HTTPSURL)
	}
	assert.Same(t, &base.DNS, resolver.lookupOpts("base.test"))
	assert.Same(t, &base.DNS, resolver.lookupOpts("fail.test"))
}

// multiAddrResolver resolves every name to addrs and records the DNS
// options of the latest lookup.
type multiAddrResolver struct {
	addrs []netip.Addr
	opts  atomic.Pointer[config.DNSOptions]
}

func (r *multiAddrResolver) Resolve(
	_ context.Context,
	opts *config.DNSOptions,
	_ string,
) ([]netip.Addr, error) {
	r.opts.Store(opts)
	return r.addrs, nil
}

func TestUdpAssociateHandler_SelectRule_FirstResolvedAddress(t *testing.T) {
	ruleDNS := &config.Rule{
		Name:     "rule dns",
		Priority: 10,
		Match:    &config.MatchAttrs{Domains: []string{"dual.test"}},
	}
	ruleDNS.Config.DNS.QType = config.DNSQueryAll
	base := &config.RuntimeConfig{}
	base.DNS.QType = config.DNSQueryIPv4

	rs := rule.NewRuleSet()
	require.NoError(t, rs.Add(ruleDNS))
	resolver := &multiAddrResolver{addrs: []netip.Addr{
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("192.0.2.1"),
	}}
	h := NewUdpAssociateHandler(
		zerolog.Nop(),
		nil,
		&proxy.HostResolver{
			Selector: &proxy.RuleSelector{Rules: rs, Base: base},
			Names:    resolver,
		},
	)
	c := newUdpAssociateConn(h, nil, nil)
	c.logger = zerolog.Nop()

	dstAddr, _, _, ok := c.selectRule(context.Background(), "dual.test:443")
	require.True(t, ok)
	assert.Equal(t, "[2001:db8::1]:443", dstAddr.String())
	// The qtype of the rule the name matches reaches the resolver.
	if opts := resolver.opts.Load(); assert.NotNil(t, opts) {
		assert.Equal(t, config.DNSQueryAll, opts.QType)
	}
}

// With the DNS client the server uses, datagrams to one name are resolved
// once while the answer's TTL lasts, not once per datagram.
func TestUdpAssociateHandler_Handle_NameResolvedOnce(t *testing.T) {
	dst := startUDPEcho(t)
	dnsServer := startFakeDNSServer(t, dst.IP) // answers with a TTL of 60s
	base := &config.RuntimeConfig{DNS: dnsOptionsFor(dnsServer)}
	h := NewUdpAssociateHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, desync.FakeCapability{}),
		&proxy.HostResolver{
			Selector: &proxy.RuleSelector{Rules: rule.NewRuleSet(), Base: base},
			Names:    dns.NewClient(zerolog.Nop(), nil),
		},
	)
	a := startUdpAssociation(t, h)

	for _, payload := range []string{"one", "two", "three"} {
		a.sendToName(t, "name.test", dst.Port, payload)
		assert.Equal(t, payload, a.receive(t))
	}
	assert.Equal(t, int32(1), dnsServer.queries.Load())
}

func TestUdpAssociateHandler_SelectRule_LinkLocalDropped(t *testing.T) {
	resolver := &stubResolver{names: map[string]net.IP{}}
	h := NewUdpAssociateHandler(
		zerolog.Nop(),
		nil,
		&proxy.HostResolver{
			Selector: &proxy.RuleSelector{
				Rules: rule.NewRuleSet(),
				Base:  &config.RuntimeConfig{},
			},
			Names: resolver,
		},
	)
	c := newUdpAssociateConn(h, nil, nil)
	c.logger = zerolog.Nop()

	for _, dst := range []string{
		"[fe80::1%en0]:53", // a zoned literal sent as a name
		"[fe80::1]:53",     // a link-local address, which needs a zone
		"[2001:db8::1%en0]:53",
	} {
		_, _, _, ok := c.selectRule(context.Background(), dst)
		assert.False(t, ok, dst)
	}
	assert.Equal(t, int32(0), resolver.lookups.Load(), "a literal is not looked up")
}

// traceLogs makes h log at trace level to the returned buffer, whose
// trace "match" summaries name the rule selected for each datagram.
func traceLogs(h *UdpAssociateHandler) *lockedBuffer {
	logs := &lockedBuffer{}
	h.logger = zerolog.New(logs).Level(zerolog.TraceLevel)
	return logs
}

// lockedBuffer is a log destination that the relay goroutine and the test
// can use at the same time.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestUdpAssociateHandler_Handle_NameRule(t *testing.T) {
	const name = "rule.test"

	nameRule := &config.Rule{
		Name:     "name",
		Priority: 10,
		Match:    &config.MatchAttrs{Domains: []string{name}},
	}
	cidrRule := func(cidr string, priority uint16) *config.Rule {
		return &config.Rule{
			Name:     "cidr " + cidr,
			Priority: priority,
			Match:    &config.MatchAttrs{CIDRs: []string{cidr}},
		}
	}

	tcs := []struct {
		name     string
		cidrRule *config.Rule
		wantRule string
	}{
		{"no cidr rule", nil, "name"},
		{"lower-priority cidr rule can't override", cidrRule("127.0.0.0/8", 5), "name"},
		{
			"equal-priority cidr rule overrides the name",
			cidrRule("127.0.0.0/8", 10),
			"cidr 127.0.0.0/8",
		},
		{"higher-priority cidr rule elsewhere", cidrRule("192.0.2.0/24", 20), "name"},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rules := []*config.Rule{nameRule}
			if tc.cidrRule != nil {
				rules = append(rules, tc.cidrRule)
			}

			h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{}, rules...)
			logs := traceLogs(h)
			dst := startUDPEcho(t)
			resolver := &stubResolver{names: map[string]net.IP{name: dst.IP}}
			h.hosts.Names = resolver
			a := startUdpAssociation(t, h)

			a.sendToName(t, name, dst.Port, "by name")

			assert.Equal(t, "by name", a.receive(t))
			assert.Equal(t, []string{tc.wantRule}, matchedRules(t, logs.String()))
			// The name is resolved before the rule is selected.
			assert.Equal(t, int32(1), resolver.lookups.Load())
		})
	}
}

func TestUdpAssociateHandler_Handle_NameRuleOnFlowOpenedByAddr(t *testing.T) {
	const name = "rule.test"

	nameRule := &config.Rule{
		Name:     "name",
		Priority: 10,
		Match:    &config.MatchAttrs{Domains: []string{name}},
	}

	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{}, nameRule)
	logs := traceLogs(h)
	dst := startUDPEcho(t)
	resolver := &stubResolver{names: map[string]net.IP{name: dst.IP}}
	h.hosts.Names = resolver
	a := startUdpAssociation(t, h)

	// The address opens a flow to the address the name resolves to.
	a.send(t, dst, "first")
	require.Equal(t, "first", a.receive(t))
	require.True(t, a.hasFlow(dst))
	require.Empty(t, matchedRules(t, logs.String()))

	// The name selects its own rule on the flow the address opened.
	a.sendToName(t, name, dst.Port, "by name")

	assert.Equal(t, "by name", a.receive(t))
	assert.Equal(t, []string{"name"}, matchedRules(t, logs.String()))
	assert.Equal(t, 1, a.flowCount())
}

func TestUdpAssociateHandler_Handle_AddrRuleOnFlowOpenedByName(t *testing.T) {
	const name = "rule.test"

	rules := []*config.Rule{
		{
			Name:     "name",
			Priority: 20,
			Match:    &config.MatchAttrs{Domains: []string{name}},
		},
		{
			Name:     "addr",
			Priority: 10,
			Match:    &config.MatchAttrs{CIDRs: []string{"127.0.0.0/8"}},
		},
	}

	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{}, rules...)
	logs := traceLogs(h)
	dst := startUDPEcho(t)
	resolver := &stubResolver{names: map[string]net.IP{name: dst.IP}}
	h.hosts.Names = resolver
	a := startUdpAssociation(t, h)

	// The name's higher-priority rule opens the flow.
	a.sendToName(t, name, dst.Port, "first")
	require.Equal(t, "first", a.receive(t))
	require.True(t, a.hasFlow(dst))

	// The address alone selects the address rule, though the flow it maps
	// to was opened by the name.
	a.send(t, dst, "by addr")

	assert.Equal(t, "by addr", a.receive(t))
	assert.Equal(t, []string{"name", "addr"}, matchedRules(t, logs.String()))
	assert.Equal(t, 1, a.flowCount())
}

func TestUdpAssociateHandler_Handle_InvalidDestination(t *testing.T) {
	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{})
	dst := startUDPEcho(t)
	// "unset.test" resolves to no address.
	resolver := &stubResolver{names: map[string]net.IP{}}
	h.hosts.Names = resolver
	a := startUdpAssociation(t, h)

	unspecified := &net.UDPAddr{IP: net.IPv4zero.To4(), Port: dst.Port}
	a.sendToName(t, "", dst.Port, "empty name")
	a.sendToName(t, "unset.test", dst.Port, "no address")
	a.send(t, unspecified, "unspecified")
	a.send(t, dst, "valid")

	assert.Equal(t, "valid", a.receive(t))
	// The empty name is dropped before any lookup.
	assert.Equal(t, int32(1), resolver.lookups.Load())
	assert.False(t, a.hasFlow(unspecified))
	assert.Equal(t, 1, a.flowCount())
}

func TestUdpAssociateHandler_Handle_EndReleasesFlows(t *testing.T) {
	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{})
	dst := startUDPEcho(t)

	other := startUdpAssociation(t, h)
	other.send(t, dst, "other")
	require.Equal(t, "other", other.receive(t))

	baseline := goroutinesIn(udpAssocFile)

	a := startUdpAssociation(t, h)
	a.send(t, dst, "hello")
	require.Equal(t, "hello", a.receive(t))
	require.True(t, a.hasFlow(dst))

	a.end()

	assert.False(t, a.hasFlow(dst), "flow outlived its association")
	assert.True(
		t,
		other.hasFlow(dst),
		"another association's flow was closed",
	)
	// Handle waits for the goroutines it started; the other association's
	// remain.
	assert.Equal(
		t,
		baseline,
		goroutinesIn(udpAssocFile),
		"goroutines outlived the association",
	)

	// The other association keeps relaying.
	other.send(t, dst, "still up")
	assert.Equal(t, "still up", other.receive(t))
}

// countingFakeWriter counts the fake packets written to it.
type countingFakeWriter struct {
	writes atomic.Int32
}

func (w *countingFakeWriter) WriteCraftedPacket(
	_ context.Context,
	_, _ net.Addr,
	_ uint8,
	payload []byte,
) (int, error) {
	w.writes.Add(1)
	return len(payload), nil
}

// unlearnedHops knows no hop counts, so fakes use the default TTL.
type unlearnedHops struct{}

func (unlearnedHops) Register(desync.Proto, []netip.Addr) {}

func (unlearnedHops) Lookup(desync.Proto, net.IP) desync.HopEstimate {
	return desync.HopEstimate{Source: desync.HopSourceDefault}
}

func (unlearnedHops) MarkWarned(desync.Proto, net.IP) bool { return true }

func TestUdpAssociateHandler_Handle_RulePerDatagram(t *testing.T) {
	const nameA, nameB = "a.test", "b.test"
	const short, long = 400 * time.Millisecond, time.Hour

	domainRule := func(name string, timeout time.Duration, fakes uint8) *config.Rule {
		r := &config.Rule{
			Name:     name,
			Priority: 10,
			Match:    &config.MatchAttrs{Domains: []string{name}},
		}
		r.Config.Conn.UDPIdleTimeout = timeout
		r.Config.UDP.FakePreflight = fakes
		return r
	}

	// start runs an association whose datagrams to nameA and nameB reach
	// the returned echo server.
	start := func(
		t *testing.T,
		rules ...*config.Rule,
	) (*UdpAssociateHandler, *net.UDPAddr) {
		t.Helper()

		h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{}, rules...)
		dst := startUDPEcho(t)
		resolver := &stubResolver{names: map[string]net.IP{nameA: dst.IP, nameB: dst.IP}}
		h.hosts.Names = resolver
		return h, dst
	}

	t.Run("names under different rules share a flow", func(t *testing.T) {
		h, dst := start(t, domainRule(nameA, long, 0), domainRule(nameB, long, 0))
		a := startUdpAssociation(t, h)

		a.sendToName(t, nameA, dst.Port, "a")
		require.Equal(t, "a", a.receive(t))
		a.sendToName(t, nameB, dst.Port, "b")
		require.Equal(t, "b", a.receive(t))

		assert.True(t, a.hasFlow(dst))
		assert.Equal(t, 1, a.flowCount())
	})

	t.Run("idle timeout follows the latest datagram's rule", func(t *testing.T) {
		tcs := []struct {
			name          string
			first, second time.Duration
			wantEvicted   bool
		}{
			{"short then long", short, long, false},
			{"long then short", long, short, true},
		}

		for _, tc := range tcs {
			t.Run(tc.name, func(t *testing.T) {
				h, dst := start(
					t,
					domainRule(nameA, tc.first, 0),
					domainRule(nameB, tc.second, 0),
				)
				a := startUdpAssociation(t, h)

				a.sendToName(t, nameA, dst.Port, "a")
				require.Equal(t, "a", a.receive(t))
				a.sendToName(t, nameB, dst.Port, "b")
				require.Equal(t, "b", a.receive(t))

				if tc.wantEvicted {
					assert.Eventually(t, func() bool {
						return !a.hasFlow(dst)
					}, 5*time.Second, 10*time.Millisecond)
				} else {
					assert.Never(t, func() bool {
						return !a.hasFlow(dst)
					}, 2*short, 10*time.Millisecond)
				}
			})
		}
	})

	t.Run("fakes are sent once with the first datagram's rule", func(t *testing.T) {
		tcs := []struct {
			name      string
			first     string
			second    string
			wantFakes int32
		}{
			{"a first", nameA, nameB, 2},
			{"b first", nameB, nameA, 3},
		}

		for _, tc := range tcs {
			t.Run(tc.name, func(t *testing.T) {
				h, dst := start(t, domainRule(nameA, long, 2), domainRule(nameB, long, 3))
				writer := &countingFakeWriter{}
				h.desyncer = desync.NewUDPDesyncer(
					zerolog.Nop(),
					writer,
					unlearnedHops{},
					desync.FakeCapability{},
				)
				a := startUdpAssociation(t, h)

				for _, name := range []string{tc.first, tc.second, tc.first} {
					a.sendToName(t, name, dst.Port, name)
					require.Equal(t, name, a.receive(t))
				}

				assert.Equal(t, tc.wantFakes, writer.writes.Load())
			})
		}
	})
}

func TestUdpAssociateHandler_Handle_ReplySourceIsDestination(t *testing.T) {
	const name = "a.test"

	nameRule := &config.Rule{
		Name:     name,
		Priority: 10,
		Match:    &config.MatchAttrs{Domains: []string{name}},
	}

	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{}, nameRule)
	dst := startUDPEcho(t)
	resolver := &stubResolver{names: map[string]net.IP{name: dst.IP}}
	h.hosts.Names = resolver
	a := startUdpAssociation(t, h)

	// Replies on the flow to dst carry dst as the source in the SOCKS5
	// header, whether the datagram was sent to the name or the address.
	for _, send := range []func(){
		func() { a.sendToName(t, name, dst.Port, "x") },
		func() { a.send(t, dst, "x") },
	} {
		send()
		require.NoError(t, a.client.SetReadDeadline(time.Now().Add(5*time.Second)))
		buf := make([]byte, 1500)
		n, _, err := a.client.ReadFromUDP(buf)
		require.NoError(t, err)
		src, _, err := parseUDPHeader(buf[:n])
		require.NoError(t, err)
		assert.Equal(t, dst.String(), src)
	}
	assert.Equal(t, 1, a.flowCount())
}

// udpAssocFile is the path suffix of the handler's source, for goroutinesIn.
const udpAssocFile = "/socks5/handler_udp_assoc.go"

func TestNewUdpAssociateHandler_MaxFlows(t *testing.T) {
	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{})
	assert.Equal(t, 256, h.maxFlows)
}

func TestUdpAssociateHandler_Handle_FlowLimit(t *testing.T) {
	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{})
	h.maxFlows = 2
	a := startUdpAssociation(t, h)
	d1, d2, d3 := startUDPEcho(t), startUDPEcho(t), startUDPEcho(t)

	a.send(t, d1, "d1")
	require.Equal(t, "d1", a.receive(t))
	a.send(t, d2, "d2")
	require.Equal(t, "d2", a.receive(t))
	evicted := a.flow(d2)
	require.NotNil(t, evicted)

	// d1 is used again, so d2 is the least recently used flow.
	a.send(t, d1, "d1 again")
	require.Equal(t, "d1 again", a.receive(t))

	a.send(t, d3, "d3")
	require.Equal(t, "d3", a.receive(t))

	assert.Equal(t, 2, a.flowCount())
	assert.True(t, a.hasFlow(d1))
	assert.True(t, a.hasFlow(d3))
	assert.False(t, a.hasFlow(d2), "the least recently used flow stayed open")
	_, err := evicted.conn.Write([]byte("x"))
	assert.ErrorIs(t, err, net.ErrClosed, "the evicted flow's socket is open")

	// A datagram to the evicted destination opens a new flow, evicting the
	// now least recently used d1.
	a.send(t, d2, "d2 again")
	assert.Equal(t, "d2 again", a.receive(t))
	assert.Equal(t, 2, a.flowCount())
	assert.False(t, a.hasFlow(d1))
}

func TestUdpAssociateHandler_Handle_EndClosesRelayAndFlows(t *testing.T) {
	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{})
	a := startUdpAssociation(t, h)
	d1, d2 := startUDPEcho(t), startUDPEcho(t)

	var flows []*udpFlow
	for _, dst := range []*net.UDPAddr{d1, d2} {
		a.send(t, dst, "hello")
		require.Equal(t, "hello", a.receive(t))
		flows = append(flows, a.flow(dst))
	}
	require.Equal(t, 2, a.flowCount())

	a.end()

	assert.Zero(t, goroutinesIn(udpAssocFile), "goroutines outlived the association")
	assert.Zero(t, a.flowCount())
	for _, f := range flows {
		_, err := f.conn.Write([]byte("x"))
		assert.ErrorIs(t, err, net.ErrClosed, "a flow's socket outlived the association")
	}
	relay, err := net.ListenUDP("udp", a.relay)
	if assert.NoError(t, err, "the relay socket outlived the association") {
		_ = relay.Close()
	}
}

func TestUdpAssociateHandler_Handle_NoFlowLimit(t *testing.T) {
	h := newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{})
	h.maxFlows = 0
	a := startUdpAssociation(t, h)

	for _, dst := range []*net.UDPAddr{startUDPEcho(t), startUDPEcho(t)} {
		a.send(t, dst, "hello")
		require.Equal(t, "hello", a.receive(t))
	}
	assert.Equal(t, 2, a.flowCount())
}

// A reply that is too large to send to the client once the SOCKS5 header
// is added is dropped, and the flow goes on: the next reply reaches the
// client.
func TestUdpAssociateHandler_Handle_DropsReplyTooLargeForClient(t *testing.T) {
	upstream, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = upstream.Close() })
	go func() {
		buf := make([]byte, 1500)
		_, addr, err := upstream.ReadFromUDP(buf)
		if err != nil {
			return
		}
		// The largest datagram this host sends, 65507 bytes or the 9216
		// of macOS: with the header added, the reply exceeds it.
		for _, size := range []int{65507, 9216} {
			if _, err := upstream.WriteToUDP(make([]byte, size), addr); err == nil {
				break
			}
		}
		_, _ = upstream.WriteToUDP([]byte("after"), addr)
	}()

	a := startUdpAssociation(
		t,
		newRelayingUdpAssociateHandler(t, &config.RuntimeConfig{}),
	)
	dst := upstream.LocalAddr().(*net.UDPAddr)
	a.send(t, dst, "ping")

	assert.Equal(t, "after", a.receive(t))
	assert.True(t, a.hasFlow(dst))
}

// Under a rule that sets ipv6 = false itself, a datagram to an IPv6
// destination is dropped, and a datagram to a name goes to its first IPv4
// address. A rule that inherits ipv6, and an IPv4-mapped literal, are not
// affected.
func TestUdpAssociateHandler_SelectRule_RuleIPv6Off(t *testing.T) {
	off := false
	doc6 := config.MatchAttrs{CIDRs: []string{"2001:db8::/32"}}
	doc4 := config.MatchAttrs{CIDRs: []string{"192.0.2.0/24"}}
	dual := []netip.Addr{
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("192.0.2.1"),
	}

	tcs := []struct {
		name   string
		rule   *config.Rule
		dst    string
		answer []netip.Addr
		want   string // "" when the datagram is dropped
	}{
		{
			"set off drops an IPv6 literal",
			ipv6Rule(doc6, &off),
			"[2001:db8::1]:443",
			nil,
			"",
		},
		{
			"set off sends a name to its first IPv4 address",
			ipv6Rule(dualNameMatch, &off),
			"dual.test:443",
			dual,
			"192.0.2.1:443",
		},
		{
			"set off drops a name with IPv6 addresses only",
			ipv6Rule(dualNameMatch, &off),
			"dual.test:443",
			dual[:1],
			"",
		},
		{
			"inherited off sends to an IPv6 literal",
			ipv6Rule(doc6, nil),
			"[2001:db8::1]:443",
			nil,
			"[2001:db8::1]:443",
		},
		{
			"set off sends to an IPv4-mapped literal",
			ipv6Rule(doc4, &off),
			"[::ffff:192.0.2.1]:443",
			nil,
			"192.0.2.1:443",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rs := rule.NewRuleSet()
			require.NoError(t, rs.Add(tc.rule))
			h := NewUdpAssociateHandler(
				zerolog.Nop(),
				nil,
				&proxy.HostResolver{
					Selector: &proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
					Names:    &multiAddrResolver{addrs: tc.answer},
				},
			)
			c := newUdpAssociateConn(h, nil, nil)
			c.logger = zerolog.Nop()

			dstAddr, _, _, ok := c.selectRule(context.Background(), tc.dst)
			if tc.want == "" {
				assert.False(t, ok)
				return
			}
			require.True(t, ok)
			assert.Equal(t, tc.want, dstAddr.String())
		})
	}
}

// A datagram to a name selects its rule with all the name's addresses, so
// that a higher-priority rule for its IPv4 address applies whichever
// address it goes to. A rule with ipv6 = false sends it to the IPv4
// address.
func TestUdpAssociateHandler_SelectRule_WholeAnswer(t *testing.T) {
	off := false
	v4Only := ipv6Rule(config.MatchAttrs{CIDRs: []string{"2001:db8::/32"}}, &off)
	v4Only.Config.Conn.UDPIdleTimeout = 3 * time.Second
	v4Range := &config.Rule{
		Name:     "ipv4 range",
		Priority: 20,
		Match:    &config.MatchAttrs{CIDRs: []string{"192.0.2.0/24"}},
	}
	v4Range.Config.Conn.UDPIdleTimeout = 7 * time.Second
	dual := []netip.Addr{
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("192.0.2.1"),
	}

	selectRule := func(t *testing.T, rules ...*config.Rule) (*net.UDPAddr, *config.RuntimeConfig, bool) {
		t.Helper()
		rs := rule.NewRuleSet()
		for _, r := range rules {
			require.NoError(t, rs.Add(r))
		}
		h := NewUdpAssociateHandler(
			zerolog.Nop(),
			nil,
			&proxy.HostResolver{
				Selector: &proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
				Names:    &multiAddrResolver{addrs: dual},
			},
		)
		c := newUdpAssociateConn(h, nil, nil)
		c.logger = zerolog.Nop()
		dstAddr, _, cfg, ok := c.selectRule(context.Background(), "dual.test:443")
		return dstAddr, cfg, ok
	}

	t.Run("the higher-priority rule for the IPv4 address applies", func(t *testing.T) {
		dstAddr, cfg, ok := selectRule(t, v4Only, v4Range)
		require.True(t, ok)
		assert.Equal(t, "[2001:db8::1]:443", dstAddr.String(),
			"the selected rule keeps IPv6, so the first address is used")
		assert.Equal(t, 7*time.Second, cfg.Conn.UDPIdleTimeout)
	})

	t.Run(
		"without a rule for the IPv4 address the ipv6 = false rule applies",
		func(t *testing.T) {
			dstAddr, cfg, ok := selectRule(t, v4Only)
			require.True(t, ok)
			assert.Equal(t, "192.0.2.1:443", dstAddr.String())
			assert.Equal(t, 3*time.Second, cfg.Conn.UDPIdleTimeout)
		},
	)
}

func newNAT64UdpConn(
	t *testing.T,
	translator *nat64.Translator,
	rules ...*config.Rule,
) *udpAssociateConn {
	t.Helper()
	h := NewUdpAssociateHandler(
		zerolog.Nop(),
		nil,
		&proxy.HostResolver{
			Selector: &proxy.RuleSelector{
				Rules: nat64RuleSet(t, translator, rules...),
				Base:  &config.RuntimeConfig{},
			},
			Names:      &stubResolver{},
			Translator: translator,
		},
	)
	c := newUdpAssociateConn(h, nil, nil)
	c.logger = zerolog.Nop()
	return c
}

// A datagram to an IPv4 literal goes to its NAT64 address, while the flow
// is keyed and the replies are headed with the address the client sent.
func TestUdpAssociateHandler_SelectRule_NAT64Literal(t *testing.T) {
	t.Run("translated", func(t *testing.T) {
		c := newNAT64UdpConn(t, wellKnownTranslator(t))

		dstAddr, peerAddr, _, ok := c.selectRule(context.Background(), "8.8.8.8:53")

		require.True(t, ok)
		assert.Equal(t, "[64:ff9b::808:808]:53", dstAddr.String())
		assert.Equal(t, "8.8.8.8:53", peerAddr.String())
		header := createUDPHeaderFromAddr(peerAddr)
		assert.Equal(t, byte(proto.SOCKS5AddrTypeIPv4), header[3])
		assert.Equal(t, []byte{8, 8, 8, 8}, header[4:8])
	})

	t.Run("IPv4 rule matches", func(t *testing.T) {
		c := newNAT64UdpConn(
			t,
			wellKnownTranslator(t),
			cidrRule("v4", "8.8.8.0/24"),
		)
		var logs bytes.Buffer
		c.logger = zerolog.New(&logs).Level(zerolog.TraceLevel)

		dstAddr, _, _, ok := c.selectRule(context.Background(), "8.8.8.8:53")

		require.True(t, ok)
		assert.Equal(t, "[64:ff9b::808:808]:53", dstAddr.String())
		assert.Equal(t, []string{"v4"}, matchedRules(t, logs.String()))
	})

	t.Run("ipv6 = false keeps the NAT64 address", func(t *testing.T) {
		off := false
		v4Only := cidrRule("v4 only", "8.8.8.0/24")
		v4Only.IPv6 = &off
		c := newNAT64UdpConn(t, wellKnownTranslator(t), v4Only)

		dstAddr, _, _, ok := c.selectRule(context.Background(), "8.8.8.8:53")

		require.True(t, ok)
		assert.Equal(t, "[64:ff9b::808:808]:53", dstAddr.String())
	})

	t.Run("nil translator: unchanged", func(t *testing.T) {
		c := newNAT64UdpConn(t, nil)

		dstAddr, peerAddr, _, ok := c.selectRule(context.Background(), "8.8.8.8:53")

		require.True(t, ok)
		assert.Equal(t, "8.8.8.8:53", dstAddr.String())
		assert.Equal(t, "8.8.8.8:53", peerAddr.String())
	})
}

// A datagram to an IPv4 literal, relayed over loopback with a translator
// for ::/96, which turns 0.0.0.1 into ::1: the flow is keyed by the
// requested address, the NAT64 address is registered for hop-count
// learning and dialed, and the replies are headed with the requested
// IPv4 address.
func TestUdpAssociateHandler_Handle_NAT64Literal(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	from := make(chan *net.UDPAddr, 1)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case from <- addr:
			default:
			}
			_, _ = echo.WriteToUDP(buf[:n], addr)
		}
	}()
	port := echo.LocalAddr().(*net.UDPAddr).Port

	p, err := nat64.ParsePrefix("::/96")
	require.NoError(t, err)
	translator := nat64.NewTranslator([]nat64.Prefix{p})
	hops := desync.NewHopStore()
	base := &config.RuntimeConfig{}
	base.UDP.FakePreflight = 1
	h := NewUdpAssociateHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, hops, desync.FakeCapability{}),
		&proxy.HostResolver{
			Selector:   &proxy.RuleSelector{Rules: nat64RuleSet(t, translator), Base: base},
			Names:      &stubResolver{},
			Translator: translator,
		},
	)
	a := startUdpAssociation(t, h)
	t.Cleanup(a.end)
	requested := &net.UDPAddr{IP: net.IPv4(0, 0, 0, 1), Port: port}

	a.send(t, requested, "ping")

	require.NoError(t, a.client.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 1500)
	n, _, err := a.client.ReadFromUDP(buf)
	require.NoError(t, err)
	assert.Equal(t, byte(proto.SOCKS5AddrTypeIPv4), buf[3], "reply header ATYP")
	assert.Equal(t, []byte{0, 0, 0, 1}, buf[4:8], "reply header address")
	_, payload, err := parseUDPHeader(buf[:n])
	require.NoError(t, err)
	assert.Equal(t, "ping", string(payload))

	assert.True(t, (<-from).IP.Equal(net.IPv6loopback), "dialed at the NAT64 address")
	assert.True(t, a.hasFlow(requested), "flow keyed by the requested address")
	_, _, registered := hops.Learn(desync.ProtoUDP, net.IPv6loopback, 5)
	assert.True(t, registered, "the NAT64 address is registered for hop counts")
	_, _, registered = hops.Learn(desync.ProtoUDP, requested.IP, 5)
	assert.False(t, registered, "the requested address is not")
}

// A datagram to a name selects its rule with the whole answer, on every
// network, before the address to send it to is picked.
func TestUdpAssociateHandler_SelectRule_NameWholeAnswer(t *testing.T) {
	off := false
	dual := []netip.Addr{
		netip.MustParseAddr("2001:db8::5"),
		netip.MustParseAddr("1.2.3.5"),
	}
	nameV4Only := &config.Rule{
		Name:     "name v4 only",
		Priority: 10,
		IPv6:     &off,
		Match:    &config.MatchAttrs{Domains: []string{"dual.test"}},
	}
	v6Range := cidrRule("v6 range", "2001:db8::/32")
	v6Range.Priority = 20

	tcs := []struct {
		name       string
		answer     []netip.Addr
		translator bool
		rules      []*config.Rule
		want       string
		wantRule   string // the name of the selected rule, "" for none
	}{
		{
			name:     "dual-stack: IPv4 rule matches by the A record",
			answer:   dual,
			rules:    []*config.Rule{cidrRule("v4", "1.2.3.0/24")},
			want:     "[2001:db8::5]:53",
			wantRule: "v4",
		},
		{
			name:       "IPv6-only: IPv4 rule matches by the A record",
			answer:     dual,
			translator: true,
			rules:      []*config.Rule{cidrRule("v4", "1.2.3.0/24")},
			want:       "[2001:db8::5]:53",
			wantRule:   "v4",
		},
		{
			name:   "dual-stack: no rule, first address",
			answer: dual,
			want:   "[2001:db8::5]:53",
		},
		{
			name:     "ipv6 = false name rule loses to a higher-priority address rule",
			answer:   dual,
			rules:    []*config.Rule{nameV4Only, v6Range},
			want:     "[2001:db8::5]:53",
			wantRule: "v6 range",
		},
		{
			name: "IPv6-only: the address rule is consulted before NAT64 synthesis",
			answer: []netip.Addr{
				netip.MustParseAddr("2001:db8::5"),
				netip.MustParseAddr("10.0.0.1"),
			},
			translator: true,
			rules:      []*config.Rule{nameV4Only, v6Range},
			want:       "[2001:db8::5]:53",
			wantRule:   "v6 range",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var translator *nat64.Translator
			if tc.translator {
				translator = wellKnownTranslator(t)
			}
			var logs bytes.Buffer
			h := NewUdpAssociateHandler(
				zerolog.Nop(),
				nil,
				&proxy.HostResolver{
					Selector: &proxy.RuleSelector{
						Rules: nat64RuleSet(t, translator, tc.rules...),
						Base:  &config.RuntimeConfig{},
					},
					Names:      &multiAddrResolver{addrs: tc.answer},
					Translator: translator,
				},
			)
			c := newUdpAssociateConn(h, nil, nil)
			c.logger = zerolog.New(&logs).Level(zerolog.TraceLevel)

			dstAddr, peerAddr, _, ok := c.selectRule(context.Background(), "dual.test:53")

			require.True(t, ok)
			assert.Equal(t, tc.want, dstAddr.String())
			assert.Equal(t, dstAddr, peerAddr)
			var wantRules []string
			if tc.wantRule != "" {
				wantRules = []string{tc.wantRule}
			}
			assert.Equal(t, wantRules, matchedRules(t, logs.String()))
		})
	}
}
