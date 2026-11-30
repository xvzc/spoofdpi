package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// fakeResolver answers every lookup with addrs and err, and records the
// DNS options of each lookup.
type fakeResolver struct {
	addrs []netip.Addr
	err   error

	lookups []*config.DNSOptions
}

func (r *fakeResolver) Resolve(
	_ context.Context,
	opts *config.DNSOptions,
	_ string,
) ([]netip.Addr, error) {
	r.lookups = append(r.lookups, opts)
	return r.addrs, r.err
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

			res, err := ResolveDestination(
				context.Background(),
				zerolog.Nop(),
				rs,
				resolver,
				translator,
				&config.RuntimeConfig{},
				tc.host,
			)

			require.NoError(t, err)
			require.Len(t, res.Addrs, 1)
			assert.Equal(t, tc.wantAddr, res.Addrs[0].String())
			assert.False(t, res.IsName)
			assert.Equal(t, tc.wantMatched, res.Matched != nil)
			assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
		})
	}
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

	res, err := ResolveDestination(
		context.Background(), zerolog.Nop(), rs, resolver, translator,
		&config.RuntimeConfig{}, "v4only.test",
	)
	require.NoError(t, err)
	assert.True(t, res.IsName)
	require.NotNil(t, res.Matched)
	assert.Equal(t, "v4", res.Matched.Name)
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
	v4Only := &config.Rule{
		Name:     "rule",
		Priority: 10,
		Match:    &config.MatchAttrs{Domains: []string{"dual.test"}},
		IPv6:     &off,
	}
	v4Only.Config.IPv6 = off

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

			res, err := ResolveDestination(
				context.Background(), zerolog.Nop(), rs, &fakeResolver{addrs: answer},
				translator, &config.RuntimeConfig{}, "dual.test",
			)

			require.NoError(t, err)
			var got []string
			for _, ip := range res.Addrs {
				got = append(got, ip.String())
			}
			assert.Equal(t, tc.wantAddrs, got)
			require.NotNil(t, res.Matched)
			assert.Equal(t, tc.wantRule, res.Matched.Name)
		})
	}
}

func TestResolveDestination_Zone(t *testing.T) {
	tcs := []struct {
		host     string
		wantIP   string
		wantZone string
	}{
		{"fe80::1%en0", "fe80::1", "en0"},
		{"fe80::1", "fe80::1", ""},
		{"192.0.2.1", "192.0.2.1", ""},
		{"2001:db8::1%en0", "2001:db8::1", ""},
		{"::ffff:192.0.2.1", "192.0.2.1", ""},
	}
	for _, tc := range tcs {
		t.Run(tc.host, func(t *testing.T) {
			resolver := &fakeResolver{err: errors.New("lookup failed")}
			res, err := ResolveDestination(
				context.Background(),
				zerolog.Nop(),
				rule.NewRuleSet(),
				resolver,
				nil,
				&config.RuntimeConfig{},
				tc.host,
			)
			require.NoError(t, err)
			require.Len(t, res.Addrs, 1)
			assert.Equal(t, tc.wantIP, res.Addrs[0].WithZone("").String())
			assert.Equal(t, tc.wantZone, res.Addrs[0].Zone())
			assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
		})
	}
}

// On an IPv6-only network, a zoned link-local literal keeps its zone and is
// not translated, and an IPv4-mapped literal is translated from the IPv4
// address it maps.
func TestResolveDestination_LiteralWithTranslator(t *testing.T) {
	tcs := []struct {
		host string
		want netip.Addr
	}{
		{"fe80::1%en0", netip.MustParseAddr("fe80::1%en0")},
		{"::ffff:1.2.3.4", netip.MustParseAddr("64:ff9b::102:304")},
	}
	for _, tc := range tcs {
		t.Run(tc.host, func(t *testing.T) {
			translator := wellKnownTranslator(t)
			rs := rule.NewRuleSet()
			rs.SetTranslator(translator)
			resolver := &fakeResolver{err: errors.New("lookup failed")}

			res, err := ResolveDestination(
				context.Background(), zerolog.Nop(), rs, resolver, translator,
				&config.RuntimeConfig{}, tc.host,
			)

			require.NoError(t, err)
			assert.Equal(t, []netip.Addr{tc.want}, res.Addrs)
			assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
		})
	}
}

// The addresses of a DNS answer are unmapped, and their zones are dropped.
func TestResolveDestination_AnswerForm(t *testing.T) {
	resolver := &fakeResolver{addrs: []netip.Addr{
		netip.MustParseAddr("fe80::1%en0"),
		netip.MustParseAddr("::ffff:192.0.2.1"),
	}}

	res, err := ResolveDestination(
		context.Background(), zerolog.Nop(), rule.NewRuleSet(), resolver, nil,
		&config.RuntimeConfig{}, "a.test",
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("192.0.2.1"),
	}, res.Addrs, "a zone of a DNS answer is dropped")
}

// The resolver may return its cached answer, which the resolution must
// not share.
func TestResolveDestination_DoesNotAliasAnswer(t *testing.T) {
	answer := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	resolver := &fakeResolver{addrs: answer}

	res, err := ResolveDestination(
		context.Background(), zerolog.Nop(), rule.NewRuleSet(), resolver, nil,
		&config.RuntimeConfig{}, "a.test",
	)

	require.NoError(t, err)
	require.Len(t, res.Addrs, 1)
	res.Addrs[0] = netip.MustParseAddr("198.51.100.1")
	assert.Equal(t, netip.MustParseAddr("192.0.2.1"), answer[0],
		"resolution does not alias the resolver's slice")
}

// A name is resolved with the DNS options of the domain rule it matches,
// and its rule is selected with the whole answer; the config is that rule's.
func TestResolveDestination_NameRuleDNS(t *testing.T) {
	nameRule := selectionRule("name rule", 10, []string{"a.test"}, nil)
	addrRule := selectionRule("addr rule", 20, nil, []string{"192.0.2.0/24"})
	resolver := &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	base := &config.RuntimeConfig{}

	res, err := ResolveDestination(
		context.Background(), zerolog.Nop(), newRuleSet(t, nameRule, addrRule),
		resolver, nil, base, "a.test",
	)

	require.NoError(t, err)
	require.Len(t, resolver.lookups, 1)
	assert.Equal(t, "name rule", resolver.lookups[0].HTTPSURL)
	require.NotNil(t, res.Matched)
	assert.Equal(t, "addr rule", res.Matched.Name)
	assert.Same(t, &res.Matched.Config, res.Config)
	require.Len(t, res.Addrs, 1)
	assert.Equal(t, "192.0.2.1", res.Addrs[0].String())
}

func TestResolveDestination_Errors(t *testing.T) {
	t.Run("empty host", func(t *testing.T) {
		resolver := &fakeResolver{}
		_, err := ResolveDestination(
			context.Background(), zerolog.Nop(), rule.NewRuleSet(), resolver, nil,
			&config.RuntimeConfig{}, "",
		)
		assert.EqualError(t, err, "no host to look up")
		assert.Empty(t, resolver.lookups)
	})

	t.Run("lookup failure", func(t *testing.T) {
		lookupErr := errors.New("lookup failed")
		_, err := ResolveDestination(
			context.Background(), zerolog.Nop(), rule.NewRuleSet(),
			&fakeResolver{err: lookupErr}, nil, &config.RuntimeConfig{}, "a.test",
		)
		assert.ErrorIs(t, err, lookupErr)
	})

	t.Run("no address NAT64 reaches", func(t *testing.T) {
		translator := wellKnownTranslator(t)
		rs := rule.NewRuleSet()
		rs.SetTranslator(translator)
		_, err := ResolveDestination(
			context.Background(), zerolog.Nop(), rs,
			&fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
			translator, &config.RuntimeConfig{}, "private.test",
		)
		assert.ErrorIs(t, err, ErrNoNAT64Address)
	})
}

// The trace "match" line of a name comes before its debug "dial via
// nat64" line.
func TestResolveDestination_LogOrder(t *testing.T) {
	translator := wellKnownTranslator(t)
	rs := newRuleSet(t, selectionRule("v4", 10, []string{"v4.test"}, nil))
	rs.SetTranslator(translator)
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.TraceLevel)

	_, err := ResolveDestination(
		context.Background(), logger, rs,
		&fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.2.3.4")}},
		translator, &config.RuntimeConfig{}, "v4.test",
	)

	require.NoError(t, err)
	var messages []string
	for line := range strings.Lines(logs.String()) {
		var entry struct {
			Message string `json:"message"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		messages = append(messages, entry.Message)
	}
	assert.Equal(t, []string{"match", "dial via nat64"}, messages)
}
