package http

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// wellKnownTranslator returns a Translator for 64:ff9b::/96.
func wellKnownTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}

func TestResolveDestination_NAT64Literal(t *testing.T) {
	v4 := &config.Rule{
		Name:     "v4",
		Priority: 10,
		Match:    &config.MatchAttrs{CIDRs: []string{"1.2.3.0/24"}},
	}
	tcs := []struct {
		name        string
		host        string
		translator  bool
		wantAddr    string
		wantMatched bool
	}{
		{
			"global IPv4 translated, IPv4 rule matches",
			"1.2.3.4",
			true,
			"64:ff9b::102:304",
			true,
		},
		{"other IPv4 translated", "8.8.8.8", true, "64:ff9b::808:808", false},
		{"private IPv4 kept", "192.168.1.1", true, "192.168.1.1", false},
		{"loopback kept", "127.0.0.1", true, "127.0.0.1", false},
		{"IPv6 kept", "2001:db8::1", true, "2001:db8::1", false},
		{"nil translator: unchanged", "1.2.3.4", false, "1.2.3.4", true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var translator *nat64.Translator
			if tc.translator {
				translator = wellKnownTranslator(t)
			}
			rs := rule.NewRuleSet()
			rs.SetTranslator(translator)
			require.NoError(t, rs.Add(v4))
			resolver := &fakeResolver{}

			dst, matched, _, err := resolveDestination(
				context.Background(),
				zerolog.Nop(),
				resolver,
				rs,
				translator,
				&config.RuntimeConfig{},
				tc.host,
				443,
			)

			require.NoError(t, err)
			require.Len(t, dst.Addrs, 1)
			assert.Equal(t, tc.wantAddr, dst.Addrs[0].String())
			assert.Equal(t, tc.host, dst.Host)
			assert.Equal(t, tc.wantMatched, matched != nil)
			assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
		})
	}
}

// Under a rule that sets ipv6 = false, the NAT64 addresses of a name stay,
// as they stand for IPv4 addresses.
func TestVerifyDestination_NAT64IPv4Only(t *testing.T) {
	off := false
	matched := ipv6Rule(config.MatchAttrs{Domains: []string{"v4.test"}}, &off)
	dst := func() *netutil.Destination {
		return &netutil.Destination{
			Host:  "v4.test",
			Addrs: []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("64:ff9b::102:304")},
			Port:  443,
		}
	}

	d := dst()
	got := verifyDestination(
		zerolog.Nop(), d, matched, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
		wellKnownTranslator(t),
	)
	assert.Equal(t, destinationAllowed, got)
	assert.Equal(t, []net.IP{net.ParseIP("64:ff9b::102:304")}, d.Addrs)

	d = dst()
	got = verifyDestination(
		zerolog.Nop(), d, matched, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, nil,
	)
	assert.Equal(t, destinationIPv4Only, got, "without a translator both are IPv6")
}

// A name whose DNS answer is a NAT64 address matches an IPv4 CIDR rule.
func TestResolveDestination_NAT64Name(t *testing.T) {
	translator := wellKnownTranslator(t)
	rs := rule.NewRuleSet()
	rs.SetTranslator(translator)
	require.NoError(t, rs.Add(&config.Rule{
		Name:     "v4",
		Priority: 10,
		Match:    &config.MatchAttrs{CIDRs: []string{"1.2.3.0/24"}},
	}))
	resolver := &fakeResolver{
		addrs: []netip.Addr{netip.MustParseAddr("64:ff9b::102:304")},
	}

	_, matched, _, err := resolveDestination(
		context.Background(), zerolog.Nop(), resolver, rs, translator,
		&config.RuntimeConfig{}, "v4only.test", 443,
	)
	require.NoError(t, err)
	require.NotNil(t, matched)
	assert.Equal(t, "v4", matched.Name)
}

// On an IPv6-only network, the rule is selected with the whole answer of a
// name, its A records too, while the AAAA records alone are dialed; on a
// network with IPv4, the answer is dialed as it is.
func TestResolveDestination_NAT64DualAnswer(t *testing.T) {
	off := false
	answer := []netip.Addr{
		netip.MustParseAddr("2001:db8::5"),
		netip.MustParseAddr("1.2.3.5"),
	}
	v4 := &config.Rule{
		Name:     "v4",
		Priority: 10,
		Match:    &config.MatchAttrs{CIDRs: []string{"1.2.3.0/24"}},
	}
	v4Only := ipv6Rule(config.MatchAttrs{Domains: []string{"dual.test"}}, &off)

	tcs := []struct {
		name       string
		rule       *config.Rule
		translator bool
		wantAddrs  []string
		wantRule   string
	}{
		{
			"IPv4 rule matches by the A record; the AAAA record is dialed",
			v4,
			true,
			[]string{"2001:db8::5"},
			"v4",
		},
		{
			"ipv6 = false dials the NAT64 form",
			v4Only,
			true,
			[]string{"64:ff9b::102:305"},
			"rule",
		},
		{
			"dual-stack: unchanged",
			v4,
			false,
			[]string{"2001:db8::5", "1.2.3.5"},
			"v4",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var translator *nat64.Translator
			if tc.translator {
				translator = wellKnownTranslator(t)
			}
			rs := rule.NewRuleSet()
			rs.SetTranslator(translator)
			require.NoError(t, rs.Add(tc.rule))

			dst, matched, _, err := resolveDestination(
				context.Background(), zerolog.Nop(), &fakeResolver{addrs: answer}, rs,
				translator, &config.RuntimeConfig{}, "dual.test", 443,
			)

			require.NoError(t, err)
			var got []string
			for _, ip := range dst.Addrs {
				got = append(got, ip.String())
			}
			assert.Equal(t, tc.wantAddrs, got)
			require.NotNil(t, matched)
			assert.Equal(t, tc.wantRule, matched.Name)
		})
	}
}
