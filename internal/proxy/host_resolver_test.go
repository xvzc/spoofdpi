package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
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

// resolveHost resolves host with a HostResolver of rules, names,
// translator and base.
func resolveHost(
	ctx context.Context,
	logger zerolog.Logger,
	rules *rule.RuleSet,
	names NameResolver,
	translator *nat64.Translator,
	base *config.RuntimeConfig,
	host string,
) (ResolvedHost, error) {
	hosts := &HostResolver{
		Selector:   &RuleSelector{Rules: rules, Base: base},
		Names:      names,
		Translator: translator,
	}
	return hosts.Resolve(ctx, logger, host)
}

func TestHostResolver_Resolve_NAT64Literal(t *testing.T) {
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

			res, err := resolveHost(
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
			assert.Equal(t, tc.wantMatched, res.Rule != nil)
			assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
		})
	}
}

// A name whose DNS answer is a NAT64 address matches an IPv4 CIDR rule.
func TestHostResolver_Resolve_NAT64Name(t *testing.T) {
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

	res, err := resolveHost(
		context.Background(), zerolog.Nop(), rs, resolver, translator,
		&config.RuntimeConfig{}, "v4only.test",
	)
	require.NoError(t, err)
	assert.True(t, res.IsName)
	require.NotNil(t, res.Rule)
	assert.Equal(t, "v4", res.Rule.Name)
}

// On an IPv6-only network, the rule is selected with the whole answer of a
// name, its A records too, while the AAAA records alone are dialed; on a
// network with IPv4, the answer is dialed as it is.
func TestHostResolver_Resolve_NAT64DualAnswer(t *testing.T) {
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

			res, err := resolveHost(
				context.Background(), zerolog.Nop(), rs, &fakeResolver{addrs: answer},
				translator, &config.RuntimeConfig{}, "dual.test",
			)

			require.NoError(t, err)
			var got []string
			for _, ip := range res.Addrs {
				got = append(got, ip.String())
			}
			assert.Equal(t, tc.wantAddrs, got)
			require.NotNil(t, res.Rule)
			assert.Equal(t, tc.wantRule, res.Rule.Name)
		})
	}
}

func TestHostResolver_Resolve_Zone(t *testing.T) {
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
			res, err := resolveHost(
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
func TestHostResolver_Resolve_LiteralWithTranslator(t *testing.T) {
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

			res, err := resolveHost(
				context.Background(), zerolog.Nop(), rs, resolver, translator,
				&config.RuntimeConfig{}, tc.host,
			)

			require.NoError(t, err)
			assert.Equal(t, []netip.Addr{tc.want}, res.Addrs)
			assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
		})
	}
}

// A name is resolved with the DNS options of the domain rule it matches,
// and its rule is selected with the whole answer; the config is that rule's.
func TestHostResolver_Resolve_NameRuleDNS(t *testing.T) {
	nameRule := selectionRule("name rule", 10, []string{"a.test"}, nil)
	addrRule := selectionRule("addr rule", 20, nil, []string{"192.0.2.0/24"})
	resolver := &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	base := &config.RuntimeConfig{}

	res, err := resolveHost(
		context.Background(), zerolog.Nop(), newRuleSet(t, nameRule, addrRule),
		resolver, nil, base, "a.test",
	)

	require.NoError(t, err)
	require.Len(t, resolver.lookups, 1)
	assert.Equal(t, "name rule", resolver.lookups[0].HTTPSURL)
	require.NotNil(t, res.Rule)
	assert.Equal(t, "addr rule", res.Rule.Name)
	assert.Same(t, &res.Rule.Config, res.Config)
	require.Len(t, res.Addrs, 1)
	assert.Equal(t, "192.0.2.1", res.Addrs[0].String())
}

func TestHostResolver_Resolve_Errors(t *testing.T) {
	t.Run("empty host", func(t *testing.T) {
		resolver := &fakeResolver{}
		_, err := resolveHost(
			context.Background(), zerolog.Nop(), rule.NewRuleSet(), resolver, nil,
			&config.RuntimeConfig{}, "",
		)
		assert.EqualError(t, err, "no host to look up")
		assert.Empty(t, resolver.lookups)
	})

	t.Run("lookup failure", func(t *testing.T) {
		lookupErr := errors.New("lookup failed")
		_, err := resolveHost(
			context.Background(), zerolog.Nop(), rule.NewRuleSet(),
			&fakeResolver{err: lookupErr}, nil, &config.RuntimeConfig{}, "a.test",
		)
		assert.ErrorIs(t, err, lookupErr)
	})

	t.Run("no address NAT64 reaches", func(t *testing.T) {
		translator := wellKnownTranslator(t)
		rs := rule.NewRuleSet()
		rs.SetTranslator(translator)
		_, err := resolveHost(
			context.Background(), zerolog.Nop(), rs,
			&fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
			translator, &config.RuntimeConfig{}, "private.test",
		)
		assert.ErrorIs(t, err, ErrNoNAT64Address)
	})
}

// The trace "match" line of a name comes before its debug "dial via
// nat64" line, and that of an IP literal after it; each is logged once.
func TestHostResolver_Resolve_LogOrder(t *testing.T) {
	tcs := []struct {
		host string
		want []string
	}{
		{"v4.test", []string{"match", "dial via nat64"}},
		{"1.2.3.4", []string{"dial via nat64", "match"}},
	}
	for _, tc := range tcs {
		t.Run(tc.host, func(t *testing.T) {
			translator := wellKnownTranslator(t)
			rs := newRuleSet(t,
				selectionRule("name", 10, []string{"v4.test"}, nil),
				selectionRule("addr", 10, nil, []string{"1.2.3.0/24"}),
			)
			rs.SetTranslator(translator)
			var logs bytes.Buffer
			logger := zerolog.New(&logs).Level(zerolog.TraceLevel)

			_, err := resolveHost(
				context.Background(), logger, rs,
				&fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.2.3.4")}},
				translator, &config.RuntimeConfig{}, tc.host,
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
			assert.Equal(t, tc.want, messages)
		})
	}
}

// The addresses of a host that an IPv4-only rule matches are its IPv4
// ones, NAT64 addresses of the translator included.
func TestHostResolver_AllowedAddrs(t *testing.T) {
	off := false
	ipv4Only := &config.Rule{IPv6: &off}
	addrs := ips("2001:db8::1", "64:ff9b::102:304", "192.0.2.1")

	tcs := []struct {
		name       string
		rule       *config.Rule
		translator *nat64.Translator
		addrs      []netip.Addr
		want       []netip.Addr
		wantErr    error
	}{
		{"no rule: all", nil, nil, addrs, addrs, nil},
		{
			"ipv6 = false with a translator",
			ipv4Only,
			wellKnownTranslator(t),
			addrs,
			ips("64:ff9b::102:304", "192.0.2.1"),
			nil,
		},
		{
			"ipv6 = false without a translator",
			ipv4Only,
			nil,
			addrs,
			ips("192.0.2.1"),
			nil,
		},
		{"ipv6 = false without IPv4", ipv4Only, nil, ips("2001:db8::1"), nil, ErrIPv4Only},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			hosts := &HostResolver{Translator: tc.translator}
			resolved := ResolvedHost{
				RuleSelection: RuleSelection{Rule: tc.rule},
				Addrs:         tc.addrs,
			}

			got, err := hosts.AllowedAddrs(resolved)

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestHostResolver_Check(t *testing.T) {
	off := false
	ipv4Only := &config.Rule{IPv6: &off}
	const listenPort = 8080
	listenAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort}

	tcs := []struct {
		name        string
		rule        *config.Rule
		translator  bool
		addrs       []netip.Addr
		port        int
		want        []netip.Addr
		wantVerdict Verdict
		wantErr     string // "" for no error
	}{
		{
			name:        "no rule: all addresses",
			addrs:       ips("2001:db8::1", "192.0.2.1"),
			port:        443,
			want:        ips("2001:db8::1", "192.0.2.1"),
			wantVerdict: VerdictAllowed,
		},
		{
			name:        "ipv6 = false drops the IPv6 addresses",
			rule:        ipv4Only,
			addrs:       ips("2001:db8::1", "192.0.2.1"),
			port:        443,
			want:        ips("192.0.2.1"),
			wantVerdict: VerdictAllowed,
		},
		{
			name:        "loopback off the listen port",
			addrs:       ips("127.0.0.1"),
			port:        443,
			want:        ips("127.0.0.1"),
			wantVerdict: VerdictAllowed,
		},
		{
			name:        "loopback on the listen port is self",
			addrs:       ips("127.0.0.1"),
			port:        listenPort,
			wantVerdict: VerdictSelf,
			wantErr:     "loopback addr detected 127.0.0.1",
		},
		{
			name:        "unspecified on any port is self",
			addrs:       ips("192.0.2.1", "::"),
			port:        443,
			wantVerdict: VerdictSelf,
			wantErr:     "unspecified addr detected ::",
		},
		{
			name:        "ipv6 = false: own IPv6 literal is self, not IPv4-only",
			rule:        ipv4Only,
			addrs:       ips("::1"),
			port:        listenPort,
			wantVerdict: VerdictSelf,
			wantErr:     "loopback addr detected ::1",
		},
		{
			name:        "ipv6 = false: an unspecified AAAA that the filter drops is self",
			rule:        ipv4Only,
			addrs:       ips("::", "192.0.2.1"),
			port:        443,
			wantVerdict: VerdictSelf,
			wantErr:     "unspecified addr detected ::",
		},
		{
			name:        "ipv6 = false without IPv4",
			rule:        ipv4Only,
			addrs:       ips("2001:db8::1"),
			port:        443,
			wantVerdict: VerdictIPv4Only,
			wantErr:     ErrIPv4Only.Error(),
		},
		{
			// A zoned link-local literal is an IPv6 address like any other.
			name:        "ipv6 = false refuses a zoned link-local literal",
			rule:        ipv4Only,
			addrs:       []netip.Addr{netip.MustParseAddr("fe80::1%lo0")},
			port:        443,
			wantVerdict: VerdictIPv4Only,
			wantErr:     ErrIPv4Only.Error(),
		},
		{
			// The NAT64 addresses of a name stand for IPv4 addresses.
			name:        "ipv6 = false keeps a NAT64 address",
			rule:        ipv4Only,
			translator:  true,
			addrs:       ips("2001:db8::1", "64:ff9b::102:304"),
			port:        443,
			want:        ips("64:ff9b::102:304"),
			wantVerdict: VerdictAllowed,
		},
		{
			name:        "ipv6 = false without a translator: a NAT64 address is IPv6",
			rule:        ipv4Only,
			addrs:       ips("2001:db8::1", "64:ff9b::102:304"),
			port:        443,
			wantVerdict: VerdictIPv4Only,
			wantErr:     ErrIPv4Only.Error(),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			hosts := &HostResolver{}
			if tc.translator {
				hosts.Translator = wellKnownTranslator(t)
			}
			resolved := ResolvedHost{
				RuleSelection: RuleSelection{Rule: tc.rule},
				Addrs:         tc.addrs,
			}

			got, verdict, err := hosts.Check(resolved, tc.port, listenAddr)

			assert.Equal(t, tc.wantVerdict, verdict)
			assert.Equal(t, tc.want, got)
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.wantErr)
			}
			if tc.wantVerdict == VerdictIPv4Only {
				assert.Same(t, ErrIPv4Only, err, "ErrIPv4Only is not wrapped")
			}
		})
	}
}

func TestCheckSelf(t *testing.T) {
	const listenPort = 8080
	listen := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort}

	tcs := []struct {
		name  string
		addrs []string
		port  int
		want  bool
	}{
		{"ipv4 unspecified on the listen port", []string{"0.0.0.0"}, listenPort, false},
		{"ipv4 unspecified on another port", []string{"0.0.0.0"}, 443, false},
		{"ipv6 unspecified on the listen port", []string{"::"}, listenPort, false},
		{"ipv6 unspecified on another port", []string{"::"}, 443, false},
		{"ipv4-mapped unspecified", []string{"::ffff:0.0.0.0"}, 443, false},
		{"unspecified among others", []string{"192.0.2.1", "::"}, 443, false},
		{"loopback on the listen port", []string{"127.0.0.1"}, listenPort, false},
		{
			"ipv4-mapped loopback on the listen port",
			[]string{"::ffff:127.0.0.1"},
			listenPort,
			false,
		},
		{"ipv6 loopback on the listen port", []string{"::1"}, listenPort, false},
		{"loopback on another port", []string{"127.0.0.1"}, 443, true},
		{"public address on the listen port", []string{"192.0.2.1"}, listenPort, true},
		{"public address on another port", []string{"2001:db8::1"}, 443, true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var addrs []netip.Addr
			for _, a := range tc.addrs {
				addrs = append(addrs, netip.MustParseAddr(a))
			}

			ok, err := checkSelf(addrs, tc.port, listen)
			assert.Equal(t, tc.want, ok)
			if tc.want {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestCheckSelf_InterfaceAddr(t *testing.T) {
	const listenPort = 8080
	listen := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort}

	ifAddrs, err := net.InterfaceAddrs()
	require.NoError(t, err)

	var ifaceAddr netip.Addr
	for _, addr := range ifAddrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		a, ok := netip.AddrFromSlice(ipnet.IP)
		if ok && !a.Unmap().IsLoopback() {
			ifaceAddr = a.Unmap()
			break
		}
	}
	if !ifaceAddr.IsValid() {
		t.Skip("no non-loopback interface address")
	}

	// A zone on the destination does not hide the interface address.
	dstAddr := netutil.NormalizeAddr(ifaceAddr.WithZone("lo0"))

	ok, err := checkSelf([]netip.Addr{dstAddr}, listenPort, listen)
	assert.False(t, ok)
	require.ErrorContains(t, err, "interface addr detected")

	ok, err = checkSelf([]netip.Addr{dstAddr}, 443, listen)
	assert.True(t, ok)
	require.NoError(t, err)
}
