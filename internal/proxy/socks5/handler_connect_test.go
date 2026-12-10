package socks5

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/dns"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

// fakeDNSServer answers every A query with answer and counts the queries.
type fakeDNSServer struct {
	addr    net.TCPAddr
	queries atomic.Int32
}

func startFakeDNSServer(t *testing.T, answer net.IP) *fakeDNSServer {
	t.Helper()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	udpAddr := conn.LocalAddr().(*net.UDPAddr)
	s := &fakeDNSServer{addr: net.TCPAddr{IP: udpAddr.IP, Port: udpAddr.Port}}

	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			req := new(mdns.Msg)
			if err := req.Unpack(buf[:n]); err != nil {
				continue
			}
			s.queries.Add(1)

			resp := new(mdns.Msg)
			resp.SetReply(req)
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{
					Name:   req.Question[0].Name,
					Rrtype: mdns.TypeA,
					Class:  mdns.ClassINET,
					Ttl:    60,
				},
				A: answer,
			})
			out, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = conn.WriteTo(out, from)
		}
	}()

	return s
}

func dnsOptionsFor(s *fakeDNSServer) config.DNSOptions {
	opts := config.DefaultConfig().DNS
	opts.Mode = config.DNSModeUDP
	opts.Addr = s.addr
	opts.Timeout = 2 * time.Second
	return opts
}

// startTCPEcho runs a loopback TCP server that echoes what it reads, and
// counts the connections it accepts.
func startTCPEcho(t *testing.T) (*net.TCPAddr, *atomic.Int32) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	return ln.Addr().(*net.TCPAddr), &accepted
}

// runConnect runs h.Handle for req on a loopback connection and returns
// the client side, and a channel that delivers Handle's result.
func runConnect(
	t *testing.T,
	h *ConnectHandler,
	req *proto.SOCKS5Request,
) (net.Conn, <-chan error) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	srvConn, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = srvConn.Close() })

	done := make(chan error, 1)
	go func() {
		done <- h.Handle(context.Background(), srvConn, req)
	}()

	return client, done
}

// readReply returns the reply code of the SOCKS5 reply on conn.
func readReply(t *testing.T, conn net.Conn) byte {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	// VER REP RSV ATYP(IPv4) ADDR(4) PORT(2)
	reply := make([]byte, 10)
	_, err := io.ReadFull(conn, reply)
	require.NoError(t, err)
	return reply[1]
}

func TestConnectHandler_Handle(t *testing.T) {
	const name = "target.test"

	echo, accepted := startTCPEcho(t)

	timeout := config.ConnOptions{
		TCPTimeout: 2 * time.Second,
		IPFamilies: config.IPFamilyIPv4,
	}
	domainRule := kindRule[config.ConnPatch]("domain", domainMatch(name), timeout)
	addrRule := kindRule[config.ConnPatch]("addr", cidrMatch("127.0.0.0/8"), timeout)

	byName := &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeFQDN,
		FQDN: name,
		Port: echo.Port,
	}
	byAddr := &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeIPv4,
		IP:   echo.IP.To4(),
		Port: echo.Port,
	}

	tcs := []struct {
		name        string
		req         *proto.SOCKS5Request
		rules       []config.Rule[config.ConnPatch]
		wantRule    string // the names of the matched rules, "" for none
		wantLookups int32  // through the base DNS options
	}{
		{"address, no rule", byAddr, nil, "", 0},
		{"name, no rule", byName, nil, "", 1},
		{
			"address rule",
			byAddr,
			[]config.Rule[config.ConnPatch]{addrRule},
			"addr",
			0,
		},
		{
			"domain rule",
			byName,
			[]config.Rule[config.ConnPatch]{domainRule},
			"domain",
			1,
		},
		{
			"a domain rule applies over an address rule",
			byName,
			[]config.Rule[config.ConnPatch]{addrRule, domainRule},
			"addr,domain",
			1,
		},
		{
			"a domain rule applies over an address rule listed after it",
			byName,
			[]config.Rule[config.ConnPatch]{domainRule, addrRule},
			"addr,domain",
			1,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			baseDNS := startFakeDNSServer(t, echo.IP)
			base := &config.RuntimeConfig{
				Conn: config.ConnOptions{IPFamilies: config.IPFamilyIPv4},
				DNS:  dnsOptionsFor(baseDNS),
			}
			base.Conn.TCPTimeout = 2 * time.Second

			rules := connRules(tc.rules...)

			var logs bytes.Buffer
			h := NewConnectHandler(
				zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.TraceLevel),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				newHosts(t, base, rules, dns.NewClient(zerolog.Nop(), nil), nil),
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)
			acceptedBefore := accepted.Load()

			client, done := runConnect(t, h, tc.req)

			require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
			_, err := client.Write([]byte("ping"))
			require.NoError(t, err)
			buf := make([]byte, 4)
			_, err = io.ReadFull(client, buf)
			require.NoError(t, err)
			assert.Equal(t, "ping", string(buf))
			_ = client.Close()
			assert.NoError(t, <-done)

			assert.Equal(t, acceptedBefore+1, accepted.Load())
			var wantRules []string
			if tc.wantRule != "" {
				wantRules = []string{tc.wantRule}
			}
			assert.Equal(t, wantRules, matchedRules(t, logs.String()))
			assert.Equal(t, tc.wantLookups, baseDNS.queries.Load())
		})
	}
}

// A CONNECT request selects its connection rule once, with the requested
// name, and, for a ClientHello, the tls rule of its SNI, which wins over the
// rule of the requested name when the two differ. Other traffic selects no
// tls rule.
func TestConnectHandler_Handle_TLSRuleBySNI(t *testing.T) {
	const name = "origin.test"
	hello, err := proto.NewTLSFakeClientHello("www.google.com", 0)
	require.NoError(t, err)

	tcs := []struct {
		name      string
		first     []byte
		wantRules []string
	}{
		{"ClientHello", hello, []string{"conn", "sni rule"}},
		{"not TLS", []byte("ping"), []string{"conn"}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			echo, _ := startTCPEcho(t)
			rules := config.RuleSets{
				Conn: []config.Rule[config.ConnPatch]{
					kindRule[config.ConnPatch](
						"conn",
						domainMatch(name),
						config.ConnOptions{IPFamilies: bothFamilies},
					),
				},
				TLS: []config.Rule[config.DesyncPatch]{
					kindRule[config.DesyncPatch](
						"name rule",
						domainMatch(name),
						config.DesyncOptions{},
					),
					kindRule[config.DesyncPatch]("sni rule", domainMatch("www.google.com"),
						config.DesyncOptions{}),
				},
			}
			var logs bytes.Buffer
			h := NewConnectHandler(
				zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.TraceLevel),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				newHosts(t, baseWithFamily(bothFamilies), rules,
					&stubResolver{names: map[string]net.IP{name: echo.IP}}, nil),
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)

			client, done := runConnect(t, h, &proto.SOCKS5Request{
				Cmd:  proto.SOCKS5CmdConnect,
				ATYP: proto.SOCKS5AddrTypeFQDN,
				FQDN: name,
				Port: echo.Port,
			})

			require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
			_, err := client.Write(tc.first)
			require.NoError(t, err)
			_, err = io.ReadFull(client, make([]byte, len(tc.first)))
			require.NoError(t, err)
			_ = client.Close()
			assert.NoError(t, <-done)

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

func (r *hopRegistrar) registrations() [][]netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.registered)
}

// startRegistrationEcho runs a loopback TCP echo server that sends, for
// each connection it accepts, the registrations of hops at that time, so a
// test sees what was registered before the dial.
func startRegistrationEcho(
	t *testing.T,
	hops *hopRegistrar,
) (*net.TCPAddr, <-chan [][]netip.Addr) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	atAccept := make(chan [][]netip.Addr, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			atAccept <- hops.registrations()
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	return ln.Addr().(*net.TCPAddr), atAccept
}

// A CONNECT request registers its destination for hop-count and sequence
// learning once, before the dial, whatever its tls settings: here they send
// no fakes.
func TestConnectHandler_Handle_PreparesPassiveLearning(t *testing.T) {
	hops := &hopRegistrar{}
	echo, atAccept := startRegistrationEcho(t, hops)
	base := baseWithFamily(bothFamilies)
	base.Desync.TLSSkip = true
	h := NewConnectHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, hops, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, base, config.RuleSets{}, &stubResolver{}, nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)
	hello, err := proto.NewTLSFakeClientHello("www.google.com", 0)
	require.NoError(t, err)

	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeIPv4,
		IP:   echo.IP.To4(),
		Port: echo.Port,
	})

	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
	_, err = client.Write(hello)
	require.NoError(t, err)
	_, err = io.ReadFull(client, make([]byte, len(hello)))
	require.NoError(t, err)
	_ = client.Close()
	assert.NoError(t, <-done)

	want := [][]netip.Addr{{netip.MustParseAddr("127.0.0.1")}}
	assert.Equal(t, want, <-atAccept, "registered before the dial")
	assert.Equal(t, want, hops.registrations(), "registered once")
}

func TestConnectHandler_Handle_DomainDNSOverride(t *testing.T) {
	const name = "target.test"

	echo, _ := startTCPEcho(t)
	baseDNS := startFakeDNSServer(t, echo.IP)
	ruleDNS := startFakeDNSServer(t, echo.IP)

	base := &config.RuntimeConfig{
		Conn: config.ConnOptions{IPFamilies: config.IPFamilyIPv4},
		DNS:  dnsOptionsFor(baseDNS),
	}
	base.Conn.TCPTimeout = 2 * time.Second

	rules := config.RuleSets{DNS: []config.Rule[config.DNSPatch]{
		kindRule[config.DNSPatch](
			"override dns",
			domainMatch(name),
			dnsOptionsFor(ruleDNS),
		),
	}}

	h := NewConnectHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, base, rules, dns.NewClient(zerolog.Nop(), nil), nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeFQDN,
		FQDN: name,
		Port: echo.Port,
	})

	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
	_ = client.Close()
	assert.NoError(t, <-done)

	assert.Equal(t, int32(1), ruleDNS.queries.Load())
	assert.Equal(t, int32(0), baseDNS.queries.Load())
}

func TestConnectHandler_Handle_EmptyName(t *testing.T) {
	resolver := &stubResolver{}
	h := NewConnectHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, baseWithFamily(bothFamilies), config.RuleSets{}, resolver, nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	// An empty name is malformed: it is not looked up, and the failure
	// reply is sent.
	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeFQDN,
		FQDN: "",
		Port: 443,
	})

	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	reply := make([]byte, 10)
	_, err := io.ReadFull(client, reply)
	require.NoError(t, err)
	// VER 5, REP general failure, RSV, ATYP IPv4, BND.ADDR 0.0.0.0, BND.PORT 0.
	assert.Equal(t, []byte{5, proto.SOCKS5RCodeGenFailure, 0, 1, 0, 0, 0, 0, 0, 0}, reply)
	assert.NoError(t, <-done)
	assert.Equal(t, int32(0), resolver.lookups.Load())
}

func TestConnectHandler_Handle_SingleCharName(t *testing.T) {
	const name = "x"
	echo, _ := startTCPEcho(t)
	resolver := &stubResolver{names: map[string]net.IP{name: echo.IP}}
	base := baseWithFamily(bothFamilies)
	base.Conn.TCPTimeout = 2 * time.Second

	h := NewConnectHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, base, config.RuleSets{}, resolver, nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeFQDN,
		FQDN: name,
		Port: echo.Port,
	})

	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
	_ = client.Close()
	assert.NoError(t, <-done)

	assert.Equal(t, int32(1), resolver.lookups.Load())
}

func TestConnectHandler_Handle_IPLiteralName(t *testing.T) {
	echo, _ := startTCPEcho(t)
	baseDNS := startFakeDNSServer(t, echo.IP)
	base := &config.RuntimeConfig{
		Conn: config.ConnOptions{IPFamilies: config.IPFamilyIPv4},
		DNS:  dnsOptionsFor(baseDNS),
	}
	base.Conn.TCPTimeout = 2 * time.Second

	literal := echo.IP.String()

	// A domain rule for the literal doesn't apply: an address sent as a
	// name is matched only as an address.
	rules := connRules(
		kindRule[config.ConnPatch](
			"literal as domain",
			domainMatch(literal),
			config.ConnOptions{IPFamilies: bothFamilies},
		),
	)

	var logs bytes.Buffer
	h := NewConnectHandler(
		zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.TraceLevel),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, base, rules, dns.NewClient(zerolog.Nop(), nil), nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeFQDN,
		FQDN: literal,
		Port: echo.Port,
	})

	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
	_ = client.Close()
	assert.NoError(t, <-done)

	assert.Empty(t, matchedRules(t, logs.String()))
	assert.Equal(t, int32(0), baseDNS.queries.Load())
}

// A link-local destination without a zone can't be dialed, and a SOCKS5
// address has no zone, so it gets "address type not supported". So does a
// domain name whose only address is link-local, as the zones of a DNS
// answer are dropped.
func TestConnectHandler_Handle_LinkLocalWithoutZone(t *testing.T) {
	reqs := []struct {
		name        string
		req         *proto.SOCKS5Request
		wantLookups int32
	}{
		{"address", &proto.SOCKS5Request{
			Cmd:  proto.SOCKS5CmdConnect,
			ATYP: proto.SOCKS5AddrTypeIPv6,
			IP:   net.ParseIP("fe80::1"),
			Port: 443,
		}, 0},
		{"name", &proto.SOCKS5Request{
			Cmd:  proto.SOCKS5CmdConnect,
			ATYP: proto.SOCKS5AddrTypeFQDN,
			FQDN: "fe80::1",
			Port: 443,
		}, 0},
		{"resolved name", &proto.SOCKS5Request{
			Cmd:  proto.SOCKS5CmdConnect,
			ATYP: proto.SOCKS5AddrTypeFQDN,
			FQDN: "link-local.test",
			Port: 443,
		}, 1},
	}
	for _, tc := range reqs {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &stubResolver{
				names: map[string]net.IP{"link-local.test": net.ParseIP("fe80::1")},
			}
			h := NewConnectHandler(
				zerolog.Nop(),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				newHosts(t, baseWithFamily(bothFamilies), config.RuleSets{}, resolver, nil),
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)

			client, done := runConnect(t, h, tc.req)
			require.Equal(
				t,
				byte(proto.SOCKS5RCodeAddrNotSupported),
				readReply(t, client),
			)
			assert.Error(t, <-done)
			assert.Equal(t, tc.wantLookups, resolver.lookups.Load())
		})
	}
}

// A link-local literal sent as a name carries its zone, so it is dialed
// through the interface the zone names.
func TestConnectHandler_Handle_LinkLocalNameWithZone(t *testing.T) {
	ln := listenLinkLocalLoopback(t)
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)

	resolver := &stubResolver{}
	base := baseWithFamily(bothFamilies)
	base.Conn.TCPTimeout = 2 * time.Second
	h := NewConnectHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, base, config.RuleSets{}, resolver, nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeFQDN,
		FQDN: addr.IP.String() + "%" + addr.Zone,
		Port: addr.Port,
	})

	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
	_ = client.Close()
	assert.NoError(t, <-done)

	assert.Equal(t, int32(1), accepted.Load())
	assert.Equal(t, int32(0), resolver.lookups.Load())
}

// An unspecified destination, which Go dials as the local host, gets a
// failure reply on any port, and is not dialed.
func TestConnectHandler_Handle_Unspecified(t *testing.T) {
	echo, accepted := startTCPEcho(t)
	listens := []struct {
		name   string
		listen net.TCPAddr
	}{
		{"the listen port", *echo},
		{"another port", net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}},
	}
	reqs := []*proto.SOCKS5Request{
		{
			Cmd:  proto.SOCKS5CmdConnect,
			ATYP: proto.SOCKS5AddrTypeIPv4,
			IP:   net.IPv4zero,
			Port: echo.Port,
		},
		{
			Cmd:  proto.SOCKS5CmdConnect,
			ATYP: proto.SOCKS5AddrTypeIPv6,
			IP:   net.IPv6unspecified,
			Port: echo.Port,
		},
	}

	for _, l := range listens {
		for _, req := range reqs {
			t.Run(req.IP.String()+" on "+l.name, func(t *testing.T) {
				h := NewConnectHandler(
					zerolog.Nop(),
					desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
					proxy.NewTLSAlertWatcher(),
					newHosts(
						t,
						baseWithFamily(bothFamilies),
						config.RuleSets{},
						&stubResolver{},
						nil,
					),
					l.listen,
				)

				client, done := runConnect(t, h, req)
				require.Equal(t, byte(proto.SOCKS5RCodeGenFailure), readReply(t, client))
				assert.Error(t, <-done)
			})
		}
	}

	assert.Equal(t, int32(0), accepted.Load(), "the upstream is not dialed")
}

func TestConnectHandler_Handle_LookupError(t *testing.T) {
	errLookup := errors.New("lookup failed")
	resolver := &stubResolver{errs: map[string]error{"fail.test": errLookup}}
	base := baseWithFamily(bothFamilies)

	h := NewConnectHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, base, config.RuleSets{}, resolver, nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeFQDN,
		FQDN: "fail.test",
		Port: 443,
	})

	assert.ErrorIs(t, <-done, errLookup)
	assert.Equal(t, int32(1), resolver.lookups.Load())
	assert.Equal(t, &base.DNS, resolver.lookupOpts("fail.test"))

	// The client gets a host-unreachable reply instead of the connection
	// being closed without one.
	require.NoError(t, client.SetReadDeadline(time.Now().Add(2*time.Second)))
	reply := make([]byte, 10)
	_, err := io.ReadFull(client, reply)
	require.NoError(t, err, "the client gets a reply for the failed lookup")
	assert.Equal(t, byte(proto.SOCKSVersion), reply[0])
	assert.Equal(t, byte(proto.SOCKS5RCodeHostUnreachable), reply[1])
	assert.Equal(t, byte(0), reply[2], "RSV")
	assert.Equal(t, byte(proto.SOCKS5AddrTypeIPv4), reply[3], "ATYP")
	assert.Equal(t, make([]byte, 6), reply[4:10], "BND.ADDR and BND.PORT")
}

// listenLinkLocalLoopback returns a TCP listener on the IPv6 link-local
// address of a loopback interface, such as fe80::1%lo0, or skips the test
// when the host has none.
func listenLinkLocalLoopback(t *testing.T) net.Listener {
	t.Helper()

	ifaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP.To4() != nil || !ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			host := ipNet.IP.String() + "%" + iface.Name
			ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err == nil {
				return ln
			}
		}
	}
	t.Skip("no IPv6 link-local address on a loopback interface")
	return nil
}

func TestConnectHandler_Handle_TLSAlertReply(t *testing.T) {
	alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32}

	// The upstream reads the Client Hello and answers it with an alert.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	clientHello, err := proto.NewTLSFakeClientHello("www.google.com", 0)
	require.NoError(t, err)
	gotHello := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		hello := make([]byte, len(clientHello))
		_, _ = io.ReadFull(conn, hello)
		gotHello <- hello
		_, _ = conn.Write(alert)
	}()

	var logs bytes.Buffer
	base := baseWithFamily(bothFamilies)
	base.Conn.TCPTimeout = 2 * time.Second
	base.Desync.TLSSkip = true
	h := NewConnectHandler(
		zerolog.New(&logs),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, base, config.RuleSets{}, nil, nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	upstream := ln.Addr().(*net.TCPAddr)
	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeIPv4,
		IP:   upstream.IP,
		Port: upstream.Port,
	})
	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
	_, err = client.Write(clientHello)
	require.NoError(t, err)

	reply, err := io.ReadAll(client)
	require.NoError(t, err)
	assert.Equal(t, alert, reply, "the client gets the alert unchanged")
	assert.Equal(t, clientHello, <-gotHello)
	assert.NoError(t, <-done)

	var warned map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		if entry["alert"] != nil {
			warned = entry
		}
	}
	require.NotNil(t, warned, "the alert is logged")
	assert.Equal(t, "warn", warned["level"])
	assert.Equal(t, "decode_error", warned["alert"])
	assert.Equal(t, upstream.String(), warned["dst"])
	assert.NotEmpty(t, warned["sni"])
	assert.Contains(t, warned["message"], "spoofdpi probe --url "+warned["sni"].(string))
}

func TestConnectHandler_Handle_PlainTCPReplyIsNotWatched(t *testing.T) {
	alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.ReadFull(conn, make([]byte, 4))
		_, _ = conn.Write(alert)
	}()

	var logs bytes.Buffer
	base := baseWithFamily(bothFamilies)
	base.Conn.TCPTimeout = 2 * time.Second
	h := NewConnectHandler(
		zerolog.New(&logs),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, base, config.RuleSets{}, nil, nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	upstream := ln.Addr().(*net.TCPAddr)
	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeIPv4,
		IP:   upstream.IP,
		Port: upstream.Port,
	})
	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
	_, err = client.Write([]byte("ping"))
	require.NoError(t, err)

	reply, err := io.ReadAll(client)
	require.NoError(t, err)
	assert.Equal(t, alert, reply)
	assert.NoError(t, <-done)
	assert.NotContains(t, logs.String(), "TLS alert")
}

// matchedRules returns the names of the rules in each trace "match"
// summary of logs, joined by commas in the order the rules apply, in the
// order they were logged.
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
				Rules []struct {
					Name string `json:"name"`
				} `json:"rules"`
			} `json:"summary"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		if entry.Message == "match" {
			var rules []string
			for _, r := range entry.Summary.Rules {
				rules = append(rules, r.Name)
			}
			names = append(names, strings.Join(rules, ","))
		}
	}
	return names
}

// tunnelSizes enables trace logs for the test, and returns a function
// that reads the bytes sent to the remote ("out") and received from it
// ("in") from the "tunnel closed" entry in logs.
func tunnelSizes(t *testing.T) func(logs string) (out, in float64) {
	t.Helper()

	prev := zerolog.GlobalLevel()
	zerolog.SetGlobalLevel(zerolog.TraceLevel)
	t.Cleanup(func() { zerolog.SetGlobalLevel(prev) })

	return func(logs string) (float64, float64) {
		t.Helper()
		for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
			var entry map[string]any
			require.NoError(t, json.Unmarshal([]byte(line), &entry))
			if entry["message"] == "tunnel closed" {
				return entry["out"].(float64), entry["in"].(float64)
			}
		}
		require.Fail(t, "no tunnel closed entry", logs)
		return 0, 0
	}
}

func TestConnectHandler_Handle_RelayDirections(t *testing.T) {
	sizes := tunnelSizes(t)
	request, response := []byte("ping"), []byte("pong!!!")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.ReadFull(conn, make([]byte, len(request)))
		_, _ = conn.Write(response)
	}()

	var logs bytes.Buffer
	base := baseWithFamily(bothFamilies)
	base.Conn.TCPTimeout = 2 * time.Second
	h := NewConnectHandler(
		zerolog.New(zerolog.SyncWriter(&logs)),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newHosts(t, base, config.RuleSets{}, nil, nil),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	upstream := ln.Addr().(*net.TCPAddr)
	client, done := runConnect(t, h, &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeIPv4,
		IP:   upstream.IP,
		Port: upstream.Port,
	})
	require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
	_, err = client.Write(request)
	require.NoError(t, err)

	reply, err := io.ReadAll(client)
	require.NoError(t, err)
	assert.Equal(t, response, reply)
	assert.NoError(t, <-done)

	out, in := sizes(logs.String())
	assert.Equal(t, float64(len(request)), out, "client to remote is out")
	assert.Equal(t, float64(len(response)), in, "remote to client is in")
}

// startDualTCPEcho runs TCP echo servers on 127.0.0.1 and [::1] at the same
// port, and counts the connections each accepts. It skips the test when the
// host has no IPv6 loopback or the port is taken on [::1].
func startDualTCPEcho(t *testing.T) (port int, v4, v6 *atomic.Int32) {
	t.Helper()

	ln4, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln4.Close() })
	port = ln4.Addr().(*net.TCPAddr).Port

	ln6, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		t.Skipf("no IPv6 loopback at port %d: %v", port, err)
	}
	t.Cleanup(func() { _ = ln6.Close() })

	serve := func(ln net.Listener, accepted *atomic.Int32) {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}
	v4, v6 = new(atomic.Int32), new(atomic.Int32)
	go serve(ln4, v4)
	go serve(ln6, v6)

	return port, v4, v6
}

// A connection uses only the addresses of its merged ip-families, whether its
// rule matches by name or by address, or it inherits the global one: a
// destination of another family gets "connection not allowed by ruleset",
// and the addresses of a name of another family are not dialed. An
// IPv4-mapped literal is IPv4.
func TestConnectHandler_Handle_IPFamily(t *testing.T) {
	ipv4, ipv6 := config.IPFamilyIPv4, config.IPFamilyIPv6
	port, v4, v6 := startDualTCPEcho(t)

	atyp6 := func(ip string) *proto.SOCKS5Request {
		return &proto.SOCKS5Request{
			Cmd:  proto.SOCKS5CmdConnect,
			ATYP: proto.SOCKS5AddrTypeIPv6,
			IP:   net.ParseIP(ip),
			Port: port,
		}
	}
	byName := func(name string) *proto.SOCKS5Request {
		return &proto.SOCKS5Request{
			Cmd:  proto.SOCKS5CmdConnect,
			ATYP: proto.SOCKS5AddrTypeFQDN,
			FQDN: name,
			Port: port,
		}
	}
	dual := []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}
	only6 := []netip.Addr{netip.MustParseAddr("::1")}

	tcs := []struct {
		name     string
		base     config.IPFamily
		rule     config.Rule[config.ConnPatch]
		req      *proto.SOCKS5Request
		answer   []netip.Addr
		wantFail bool
		wantV4   int32
		wantV6   int32
	}{
		{
			"ipv4 refuses ATYP 4",
			bothFamilies,
			ipFamilyRule(loopback6Match, &ipv4),
			atyp6("::1"),
			nil,
			true,
			0,
			0,
		},
		{
			"ipv4 refuses an IPv6 literal name",
			bothFamilies,
			ipFamilyRule(loopback6Match, &ipv4),
			byName("::1"),
			nil,
			true,
			0,
			0,
		},
		{
			"ipv4 drops the IPv6 addresses of a name",
			bothFamilies,
			ipFamilyRule(dualNameMatch, &ipv4),
			byName("dual.test"),
			dual,
			false,
			1,
			0,
		},
		{
			"ipv4 refuses a name with IPv6 addresses only",
			bothFamilies,
			ipFamilyRule(dualNameMatch, &ipv4),
			byName("dual.test"),
			only6,
			true,
			0,
			0,
		},
		{
			"ipv4 refuses a zoned link-local name",
			bothFamilies,
			ipFamilyRule(cidrMatch("fe80::/10"), &ipv4),
			byName("fe80::1%lo0"),
			nil,
			true,
			0,
			0,
		},
		{
			"an inherited both proxies ATYP 4",
			bothFamilies,
			ipFamilyRule(loopback6Match, nil),
			atyp6("::1"),
			nil,
			false,
			0,
			1,
		},
		{
			"ipv4 proxies an IPv4-mapped literal name",
			bothFamilies,
			ipFamilyRule(loopback4Match, &ipv4),
			byName("::ffff:127.0.0.1"),
			nil,
			false,
			1,
			0,
		},
		{
			"an inherited ipv4 refuses ATYP 4",
			ipv4,
			ipFamilyRule(loopback6Match, nil),
			atyp6("::1"),
			nil,
			true,
			0,
			0,
		},
		{
			"ipv6 drops the IPv4 addresses of a name",
			bothFamilies,
			ipFamilyRule(dualNameMatch, &ipv6),
			byName("dual.test"),
			dual,
			false,
			0,
			1,
		},
		{
			"ipv6 refuses an IPv4-mapped literal name",
			bothFamilies,
			ipFamilyRule(loopback4Match, &ipv6),
			byName("::ffff:127.0.0.1"),
			nil,
			true,
			0,
			0,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			v4Before, v6Before := v4.Load(), v6.Load()

			rules := connRules(tc.rule)
			base := baseWithFamily(tc.base)
			base.Conn.TCPTimeout = 2 * time.Second
			h := NewConnectHandler(
				zerolog.Nop(),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				newHosts(t, base, rules, &multiAddrResolver{addrs: tc.answer}, nil),
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)

			client, done := runConnect(t, h, tc.req)

			if tc.wantFail {
				assert.Equal(t, byte(proto.SOCKS5RCodeNotAllowed), readReply(t, client))
				assert.ErrorIs(t, <-done, proxy.ErrNoAvailableAddrs)
			} else {
				require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
				_, err := client.Write([]byte("ping"))
				require.NoError(t, err)
				buf := make([]byte, 4)
				_, err = io.ReadFull(client, buf)
				require.NoError(t, err)
				assert.Equal(t, "ping", string(buf))
				_ = client.Close()
				assert.NoError(t, <-done)
			}

			assert.Equal(t, tc.wantV4, v4.Load()-v4Before, "IPv4 connections")
			assert.Equal(t, tc.wantV6, v6.Load()-v6Before, "IPv6 connections")
		})
	}
}

// The proxy refuses its own address and an unspecified address before the
// ip-families filter applies, so a destination that is the proxy
// itself gets a general failure reply with the validation error, not
// "connection not allowed by ruleset", and the answers that the filter
// would drop still count.
func TestConnectHandler_Handle_SelfBeforeIPFamily(t *testing.T) {
	ipv4 := config.IPFamilyIPv4
	port, v4, v6 := startDualTCPEcho(t)

	atyp6 := &proto.SOCKS5Request{
		Cmd:  proto.SOCKS5CmdConnect,
		ATYP: proto.SOCKS5AddrTypeIPv6,
		IP:   net.ParseIP("::1"),
		Port: port,
	}
	byName := func(name string) *proto.SOCKS5Request {
		return &proto.SOCKS5Request{
			Cmd:  proto.SOCKS5CmdConnect,
			ATYP: proto.SOCKS5AddrTypeFQDN,
			FQDN: name,
			Port: port,
		}
	}
	unspecifiedAndV4 := []netip.Addr{
		netip.MustParseAddr("::"),
		netip.MustParseAddr("127.0.0.1"),
	}

	tcs := []struct {
		name       string
		rule       config.Rule[config.ConnPatch]
		req        *proto.SOCKS5Request
		answer     []netip.Addr
		listenPort int
	}{
		{
			"ipv4 refuses the proxy's own ATYP 4 as self",
			ipFamilyRule(loopback6Match, &ipv4),
			atyp6,
			nil,
			port,
		},
		{
			"ipv4 refuses the proxy's own IPv6 literal name as self",
			ipFamilyRule(loopback6Match, &ipv4),
			byName("::1"),
			nil,
			port,
		},
		{
			"an inherited ipv4 refuses the proxy's own ATYP 4 as self",
			ipFamilyRule(loopback6Match, nil),
			atyp6,
			nil,
			port,
		},
		{
			"ipv4 refuses a name answered with :: as unspecified",
			ipFamilyRule(dualNameMatch, &ipv4),
			byName("dual.test"),
			unspecifiedAndV4,
			1,
		},
		{
			"an inherited ipv4 refuses a name answered with :: as unspecified",
			ipFamilyRule(dualNameMatch, nil),
			byName("dual.test"),
			unspecifiedAndV4,
			1,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			v4Before, v6Before := v4.Load(), v6.Load()

			rules := connRules(tc.rule)
			base := baseWithFamily(ipv4)
			base.Conn.TCPTimeout = 2 * time.Second
			h := NewConnectHandler(
				zerolog.Nop(),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				newHosts(t, base, rules, &multiAddrResolver{addrs: tc.answer}, nil),
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tc.listenPort},
			)

			client, done := runConnect(t, h, tc.req)

			assert.Equal(t, byte(proto.SOCKS5RCodeGenFailure), readReply(t, client))
			// Closing the client ends the tunnel of a request that wrongly went on.
			_ = client.Close()
			err := <-done
			require.Error(t, err)
			assert.NotErrorIs(t, err, proxy.ErrNoAvailableAddrs)
			assert.Regexp(t, "unspecified addr detected|loopback addr detected", err.Error())

			assert.Equal(t, int32(0), v4.Load()-v4Before, "IPv4 connections")
			assert.Equal(t, int32(0), v6.Load()-v6Before, "IPv6 connections")
		})
	}
}

// The refusal by policy logs the requested host as the destination: the
// name of a domain request, and the address of an address request. Only an
// IPv6 address is refused, as an IPv4 one always has an IPv4 address.
func TestConnectConn_Resolve_RefusedByPolicyLogsDst(t *testing.T) {
	ipv4 := config.IPFamilyIPv4
	tcs := []struct {
		name    string
		rule    config.RuleMatch
		req     *proto.SOCKS5Request
		wantDst string
	}{
		{
			"ATYP 4 address",
			loopback6Match,
			&proto.SOCKS5Request{
				ATYP: proto.SOCKS5AddrTypeIPv6, IP: net.ParseIP("::1"), Port: 443,
			},
			"[::1]:443",
		},
		{
			"domain name",
			dualNameMatch,
			&proto.SOCKS5Request{
				ATYP: proto.SOCKS5AddrTypeFQDN, FQDN: "dual.test", Port: 443,
			},
			"dual.test:443",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			rules := connRules(ipFamilyRule(tc.rule, &ipv4))
			var logs bytes.Buffer
			logger := zerolog.New(&logs)
			h := NewConnectHandler(
				logger,
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				newHosts(t, baseWithFamily(bothFamilies), rules, &multiAddrResolver{
					addrs: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
				}, nil),
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)
			client, server := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, client) }()
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
			c := &connectConn{h: h, conn: server, req: tc.req, logger: logger}

			require.ErrorIs(t, c.resolve(context.Background()), proxy.ErrNoAvailableAddrs)

			assert.Contains(t, logs.String(), `"dst":"`+tc.wantDst+`"`)
			assert.Contains(t, logs.String(), "request is refused by policy")
		})
	}
}

// v4Settings are the settings of v4Rule, which differ from the zero settings
// in their tcp-timeout, so a test can tell they apply.
var v4Settings = config.ConnOptions{TCPTimeout: time.Minute, IPFamilies: bothFamilies}

// v4Rule returns the connection rule "v4" for cidr, of v4Settings.
func v4Rule(cidr string) config.Rule[config.ConnPatch] {
	return kindRule[config.ConnPatch]("v4", cidrMatch(cidr), v4Settings)
}

func TestConnectConn_Resolve_NAT64(t *testing.T) {
	tcs := []struct {
		name        string
		req         *proto.SOCKS5Request
		translator  bool
		wantAddr    string
		wantMatched bool
	}{
		{
			name: "ATYP IPv4 translated, IPv4 rule matches",
			req: &proto.SOCKS5Request{
				ATYP: proto.SOCKS5AddrTypeIPv4, IP: net.IPv4(1, 2, 3, 4).To4(), Port: 443,
			},
			translator:  true,
			wantAddr:    "64:ff9b::102:304",
			wantMatched: true,
		},
		{
			name: "IPv4 literal sent as a name translated",
			req: &proto.SOCKS5Request{
				ATYP: proto.SOCKS5AddrTypeFQDN, FQDN: "1.2.3.4", Port: 443,
			},
			translator:  true,
			wantAddr:    "64:ff9b::102:304",
			wantMatched: true,
		},
		{
			name: "private IPv4 kept",
			req: &proto.SOCKS5Request{
				ATYP: proto.SOCKS5AddrTypeIPv4, IP: net.IPv4(10, 0, 0, 1).To4(), Port: 443,
			},
			translator: true,
			wantAddr:   "10.0.0.1",
		},
		{
			name: "nil translator: unchanged",
			req: &proto.SOCKS5Request{
				ATYP: proto.SOCKS5AddrTypeIPv4, IP: net.IPv4(1, 2, 3, 4).To4(), Port: 443,
			},
			wantAddr:    "1.2.3.4",
			wantMatched: true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var translator *nat64.Translator
			if tc.translator {
				translator = wellKnownTranslator(t)
			}
			base := baseWithFamily(bothFamilies)
			v4 := v4Rule("1.2.3.0/24")
			h := NewConnectHandler(
				zerolog.Nop(),
				nil,
				nil,
				newHosts(t, base, connRules(v4), &stubResolver{}, translator),
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)
			c := &connectConn{h: h, req: tc.req, logger: zerolog.Nop()}

			require.NoError(t, c.resolve(context.Background()))

			require.Len(t, c.addrs, 1)
			assert.Equal(t, tc.wantAddr, c.addrs[0].String())
			if tc.wantMatched {
				assert.Equal(t, v4Settings, *c.dst.Conn, "the v4 rule's settings apply")
			} else {
				assert.Equal(t, base.Conn, *c.dst.Conn, "the base settings apply")
			}
		})
	}
}

// An A and AAAA name on an IPv6-only network: a rule for the A record's
// range applies to CONNECT, which dials the AAAA record, and a datagram
// under ip-families ipv4 goes to the NAT64 form of the A record.
func TestSOCKS5_NAT64DualAnswer(t *testing.T) {
	answer := []netip.Addr{
		netip.MustParseAddr("2001:db8::5"),
		netip.MustParseAddr("1.2.3.5"),
	}

	t.Run("CONNECT: IPv4 rule matches", func(t *testing.T) {
		translator := wellKnownTranslator(t)
		v4 := v4Rule("1.2.3.0/24")
		h := NewConnectHandler(
			zerolog.Nop(),
			nil,
			nil,
			newHosts(
				t,
				baseWithFamily(bothFamilies),
				connRules(v4),
				&multiAddrResolver{addrs: answer},
				translator,
			),
			net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
		)
		c := &connectConn{h: h, logger: zerolog.Nop(), req: &proto.SOCKS5Request{
			ATYP: proto.SOCKS5AddrTypeFQDN, FQDN: "dual.test", Port: 443,
		}}

		require.NoError(t, c.resolve(context.Background()))

		assert.Equal(t, v4Settings, *c.dst.Conn, "the v4 rule's settings apply")
		assert.Equal(t, answer[:1], c.addrs,
			"the AAAA record is dialed")
	})

	t.Run("UDP: ip-families ipv4 alone dials the A record as it is", func(t *testing.T) {
		v4Only := kindRule[config.ConnPatch]("v4 only", domainMatch("dual.test"),
			config.ConnOptions{IPFamilies: config.IPFamilyIPv4})
		translator := wellKnownTranslator(t)
		h := NewUdpAssociateHandler(
			zerolog.Nop(),
			nil,
			newHosts(
				t,
				baseWithFamily(bothFamilies),
				connRules(v4Only),
				&multiAddrResolver{addrs: answer},
				translator,
			),
		)
		c := newUdpAssociateConn(h, nil, nil)
		c.logger = zerolog.Nop()

		dstAddr, peerAddr, _, ok := c.resolveDestination(
			context.Background(),
			"dual.test:53",
		)

		require.True(t, ok)
		assert.Equal(t, "1.2.3.5:53", dstAddr.String())
		assert.Equal(t, dstAddr, peerAddr, "a name's replies come from the dialed address")
	})
}
