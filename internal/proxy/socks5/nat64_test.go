package socks5

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// wellKnownTranslator returns a Translator for 64:ff9b::/96.
func wellKnownTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}

// nat64RuleSet returns a rule set with translator and rules.
func nat64RuleSet(
	t *testing.T,
	translator *nat64.Translator,
	rules ...*config.Rule,
) *rule.RuleSet {
	t.Helper()
	rs := rule.NewRuleSet()
	rs.SetTranslator(translator)
	for _, r := range rules {
		require.NoError(t, rs.Add(r))
	}
	return rs
}

func cidrRule(name string, cidrs ...string) *config.Rule {
	return &config.Rule{
		Name:     name,
		Priority: 10,
		Match:    &config.MatchAttrs{CIDRs: cidrs},
	}
}

// v4Rule returns the rule "v4" for cidr, whose config differs from the
// zero config in its split mode, so a test can tell it applies.
func v4Rule(cidr string) *config.Rule {
	r := cidrRule("v4", cidr)
	r.Config.HTTPS.SplitMode = config.HTTPSSplitModeChunk
	return r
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
			base := &config.RuntimeConfig{}
			v4 := v4Rule("1.2.3.0/24")
			h := NewConnectHandler(
				zerolog.Nop(),
				nil,
				nil,
				&proxy.HostResolver{
					Selector: &proxy.RuleSelector{
						Rules: nat64RuleSet(t, translator, v4),
						Base:  base,
					},
					Names:      &stubResolver{},
					Translator: translator,
				},
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
			)
			c := &connectConn{h: h, req: tc.req, logger: zerolog.Nop()}

			require.NoError(t, c.resolve(context.Background()))

			require.Len(t, c.dst.Addrs, 1)
			assert.Equal(t, tc.wantAddr, c.dst.Addrs[0].String())
			if tc.wantMatched {
				assert.Equal(t, v4.Config, *c.cfg, "the v4 rule's config applies")
			} else {
				assert.Same(t, base, c.cfg, "the base config applies")
			}
		})
	}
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

// An A and AAAA name on an IPv6-only network: a rule for the A record's
// range applies to CONNECT, which dials the AAAA record, and a datagram
// under ipv6 = false goes to the NAT64 form of the A record.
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
			&proxy.HostResolver{
				Selector: &proxy.RuleSelector{
					Rules: nat64RuleSet(t, translator, v4),
					Base:  &config.RuntimeConfig{},
				},
				Names:      &multiAddrResolver{addrs: answer},
				Translator: translator,
			},
			net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
		)
		c := &connectConn{h: h, logger: zerolog.Nop(), req: &proto.SOCKS5Request{
			ATYP: proto.SOCKS5AddrTypeFQDN, FQDN: "dual.test", Port: 443,
		}}

		require.NoError(t, c.resolve(context.Background()))

		assert.Equal(t, v4.Config, *c.cfg, "the v4 rule's config applies")
		assert.Equal(t, answer[:1], c.dst.Addrs,
			"the AAAA record is dialed")
	})

	t.Run("UDP: ipv6 = false dials the NAT64 form", func(t *testing.T) {
		off := false
		v4Only := &config.Rule{
			Name:     "v4 only",
			Priority: 10,
			IPv6:     &off,
			Match:    &config.MatchAttrs{Domains: []string{"dual.test"}},
		}
		translator := wellKnownTranslator(t)
		h := NewUdpAssociateHandler(
			zerolog.Nop(),
			nil,
			&proxy.HostResolver{
				Selector: &proxy.RuleSelector{
					Rules: nat64RuleSet(t, translator, v4Only),
					Base:  &config.RuntimeConfig{},
				},
				Names:      &multiAddrResolver{addrs: answer},
				Translator: translator,
			},
		)
		c := newUdpAssociateConn(h, nil, nil)
		c.logger = zerolog.Nop()

		dstAddr, peerAddr, _, ok := c.selectRule(context.Background(), "dual.test:53")

		require.True(t, ok)
		assert.Equal(t, "[64:ff9b::102:305]:53", dstAddr.String())
		assert.Equal(t, dstAddr, peerAddr, "a name's replies come from the dialed address")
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
		desync.NewUDPDesyncer(zerolog.Nop(), nil, hops, nil),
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
