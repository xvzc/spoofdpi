package socks5

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"github.com/xvzc/spoofdpi/internal/rule"
)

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

// ipv6Rule returns a rule matching match whose ipv6 is ipv6, nil when the
// rule inherits the global value, which is off.
func ipv6Rule(match config.MatchAttrs, ipv6 *bool) *config.Rule {
	r := &config.Rule{Name: "rule", Priority: 10, Match: &match, IPv6: ipv6}
	if ipv6 != nil {
		r.Config.IPv6 = *ipv6
	}
	r.Config.Conn.TCPTimeout = 2 * time.Second
	return r
}

var (
	loopback6Match = config.MatchAttrs{CIDRs: []string{"::1/128"}}
	loopback4Match = config.MatchAttrs{CIDRs: []string{"127.0.0.0/8"}}
	dualNameMatch  = config.MatchAttrs{Domains: []string{"dual.test"}}
)

// A rule that sets ipv6 = false itself keeps its connections to IPv4: an
// IPv6 destination gets "connection not allowed by ruleset", and the IPv6
// addresses of a name are not dialed. A rule that inherits ipv6, and an
// IPv4-mapped literal, are not affected.
func TestConnectHandler_Handle_RuleIPv6Off(t *testing.T) {
	off := false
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
		rule     *config.Rule
		req      *proto.SOCKS5Request
		answer   []netip.Addr
		wantFail bool
		wantV4   int32
		wantV6   int32
	}{
		{
			"set off refuses ATYP 4",
			ipv6Rule(loopback6Match, &off),
			atyp6("::1"),
			nil,
			true,
			0,
			0,
		},
		{
			"set off refuses an IPv6 literal name",
			ipv6Rule(loopback6Match, &off),
			byName("::1"),
			nil,
			true,
			0,
			0,
		},
		{
			"set off drops the IPv6 addresses of a name",
			ipv6Rule(dualNameMatch, &off),
			byName("dual.test"),
			dual,
			false,
			1,
			0,
		},
		{
			"set off refuses a name with IPv6 addresses only",
			ipv6Rule(dualNameMatch, &off),
			byName("dual.test"),
			only6,
			true,
			0,
			0,
		},
		{
			"set off refuses a zoned link-local name",
			ipv6Rule(config.MatchAttrs{CIDRs: []string{"fe80::/10"}}, &off),
			byName("fe80::1%lo0"),
			nil,
			true,
			0,
			0,
		},
		{
			"inherited off proxies ATYP 4",
			ipv6Rule(loopback6Match, nil),
			atyp6("::1"),
			nil,
			false,
			0,
			1,
		},
		{
			"set off proxies an IPv4-mapped literal name",
			ipv6Rule(loopback4Match, &off),
			byName("::ffff:127.0.0.1"),
			nil,
			false,
			1,
			0,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			v4Before, v6Before := v4.Load(), v6.Load()

			rs := rule.NewRuleSet()
			require.NoError(t, rs.Add(tc.rule))
			base := &config.RuntimeConfig{}
			base.Conn.TCPTimeout = 2 * time.Second
			h := NewConnectHandler(
				zerolog.Nop(),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				&proxy.HostResolver{
					Selector: &proxy.RuleSelector{Rules: rs, Base: base},
					Names:    &multiAddrResolver{addrs: tc.answer},
				},
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)

			client, done := runConnect(t, h, tc.req)

			if tc.wantFail {
				assert.Equal(t, byte(proto.SOCKS5RCodeNotAllowed), readReply(t, client))
				assert.ErrorIs(t, <-done, proxy.ErrIPv4Only)
			} else {
				require.Equal(t, byte(proto.SOCKS5RCodeSuccess), readReply(t, client))
				_, err := client.Write([]byte("ping"))
				require.NoError(t, err)
				buf := make([]byte, 4)
				_, err = io.ReadFull(client, buf)
				require.NoError(t, err)
				assert.Equal(t, "ping", string(buf))
				_ = client.Close()
				<-done
			}

			assert.Equal(t, tc.wantV4, v4.Load()-v4Before, "IPv4 connections")
			assert.Equal(t, tc.wantV6, v6.Load()-v6Before, "IPv6 connections")
		})
	}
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

// The proxy refuses its own address and an unspecified address before the
// rule's ipv6 = false filter applies, so a destination that is the proxy
// itself gets a general failure reply with the validation error, not
// "connection not allowed by ruleset", and the answers that the filter
// would drop still count.
func TestConnectHandler_Handle_SelfBeforeIPv6Off(t *testing.T) {
	off := false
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
		rule       *config.Rule
		req        *proto.SOCKS5Request
		answer     []netip.Addr
		listenPort int
	}{
		{
			"set off refuses the proxy's own ATYP 4 as self",
			ipv6Rule(loopback6Match, &off),
			atyp6,
			nil,
			port,
		},
		{
			"set off refuses the proxy's own IPv6 literal name as self",
			ipv6Rule(loopback6Match, &off),
			byName("::1"),
			nil,
			port,
		},
		{
			"inherited off refuses the proxy's own ATYP 4 as self",
			ipv6Rule(loopback6Match, nil),
			atyp6,
			nil,
			port,
		},
		{
			"set off refuses a name answered with :: as unspecified",
			ipv6Rule(dualNameMatch, &off),
			byName("dual.test"),
			unspecifiedAndV4,
			1,
		},
		{
			"inherited off refuses a name answered with :: as unspecified",
			ipv6Rule(dualNameMatch, nil),
			byName("dual.test"),
			unspecifiedAndV4,
			1,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			v4Before, v6Before := v4.Load(), v6.Load()

			rs := rule.NewRuleSet()
			require.NoError(t, rs.Add(tc.rule))
			base := &config.RuntimeConfig{}
			base.Conn.TCPTimeout = 2 * time.Second
			h := NewConnectHandler(
				zerolog.Nop(),
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				&proxy.HostResolver{
					Selector: &proxy.RuleSelector{Rules: rs, Base: base},
					Names:    &multiAddrResolver{addrs: tc.answer},
				},
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tc.listenPort},
			)

			client, done := runConnect(t, h, tc.req)

			assert.Equal(t, byte(proto.SOCKS5RCodeGenFailure), readReply(t, client))
			// Closing the client ends the tunnel of a request that wrongly went on.
			_ = client.Close()
			err := <-done
			require.Error(t, err)
			assert.NotErrorIs(t, err, proxy.ErrIPv4Only)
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
	off := false
	tcs := []struct {
		name    string
		rule    config.MatchAttrs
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
			rs := rule.NewRuleSet()
			require.NoError(t, rs.Add(ipv6Rule(tc.rule, &off)))
			var logs bytes.Buffer
			logger := zerolog.New(&logs)
			h := NewConnectHandler(
				logger,
				desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
				proxy.NewTLSAlertWatcher(),
				&proxy.HostResolver{
					Selector: &proxy.RuleSelector{Rules: rs, Base: &config.RuntimeConfig{}},
					Names: &multiAddrResolver{
						addrs: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
					},
				},
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)
			client, server := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, client) }()
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
			c := &connectConn{h: h, conn: server, req: tc.req, logger: logger}

			require.ErrorIs(t, c.resolve(context.Background()), proxy.ErrIPv4Only)

			assert.Contains(t, logs.String(), `"dst":"`+tc.wantDst+`"`)
			assert.Contains(t, logs.String(), "request is refused by policy")
		})
	}
}
