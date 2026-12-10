package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// fakeResolver answers every lookup with addrs and err, and records the
// IP families and DNS options of each lookup.
type fakeResolver struct {
	addrs []netip.Addr
	err   error

	lookups []fakeLookup
}

type fakeLookup struct {
	families config.IPFamily
	opts     *config.DNSOptions
}

func (r *fakeResolver) Resolve(
	_ context.Context,
	_ string,
	families config.IPFamily,
	opts *config.DNSOptions,
) ([]netip.Addr, error) {
	r.lookups = append(r.lookups, fakeLookup{families: families, opts: opts})
	return r.addrs, r.err
}

// resolveHost resolves host with a HostResolver of a policy of base and
// rules, names and translator.
func resolveHost(
	t *testing.T,
	logger zerolog.Logger,
	rules config.RuleSets,
	names NameResolver,
	translator *nat64.Translator,
	base *config.RuntimeConfig,
	host string,
) (ResolvedHost, error) {
	t.Helper()
	policy, err := NewPolicy(base, rules, translator)
	require.NoError(t, err)
	hosts := &HostResolver{Policy: policy, Names: names, Translator: translator}
	return hosts.Resolve(context.Background(), logger, host)
}

// ipFamilyOnly returns r that sets the ip-families option alone.
func ipFamilyOnly(r config.Rule[config.ConnPatch]) config.Rule[config.ConnPatch] {
	r.Patch = config.ConnPatch{IPFamilies: r.Patch.IPFamilies}
	return r
}

func TestHostResolver_Resolve_NAT64Literal(t *testing.T) {
	v4 := connRule(time.Second, nil, []string{"1.2.3.0/24"}, bothFamilies)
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
			resolver := &fakeResolver{}

			res, err := resolveHost(
				t,
				zerolog.Nop(),
				connRules(v4),
				resolver,
				translator,
				baseWithBothFamilies(),
				tc.host,
			)

			require.NoError(t, err)
			require.Len(t, res.Addrs, 1)
			assert.Equal(t, tc.wantAddr, res.Addrs[0].String())
			assert.Equal(t, res.Addrs, res.RuleAddrs)
			assert.False(t, res.IsName)
			assert.Empty(t, res.Name)
			assert.Equal(t, tc.wantMatched, res.Conn.TCPTimeout == time.Second)
			assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
		})
	}

	// The connection settings are those of the literal and its NAT64
	// address alike, and only an ip-families with ipv6 translates it.
	t.Run("ip-families ipv4 alone: not translated", func(t *testing.T) {
		v4Only := connRule(2*time.Second, nil, []string{"1.2.3.0/24"}, config.IPFamilyIPv4)

		res, err := resolveHost(
			t, zerolog.Nop(), connRules(v4Only), &fakeResolver{},
			wellKnownTranslator(t), baseWithBothFamilies(), "1.2.3.4",
		)

		require.NoError(t, err)
		assert.Equal(t, ips("1.2.3.4"), res.Addrs)
		assert.Equal(t, 2*time.Second, res.Conn.TCPTimeout)
	})
}

// A name whose DNS answer is a NAT64 address matches an IPv4 CIDR rule.
func TestHostResolver_Resolve_NAT64Name(t *testing.T) {
	translator := wellKnownTranslator(t)
	resolver := &fakeResolver{
		addrs: []netip.Addr{netip.MustParseAddr("64:ff9b::102:304")},
	}

	res, err := resolveHost(
		t, zerolog.Nop(),
		connRules(connRule(time.Second, nil, []string{"1.2.3.0/24"}, bothFamilies)),
		resolver, translator, baseWithBothFamilies(), "v4only.test",
	)
	require.NoError(t, err)
	assert.True(t, res.IsName)
	assert.Equal(t, "v4only.test", res.Name)
	assert.Equal(t, time.Second, res.Conn.TCPTimeout)
}

// On an IPv6-only network, the connection rule is selected with the whole
// answer of a name, its A records too, while the AAAA records alone are
// dialed with ipv6 in the ip-families; with ipv4 alone, and on a network with
// IPv4, the answer is left as it is for the ip-families filter.
func TestHostResolver_Resolve_NAT64DualAnswer(t *testing.T) {
	answer := ips("2001:db8::5", "1.2.3.5")
	v4 := connRule(time.Second, nil, []string{"1.2.3.0/24"}, bothFamilies)
	v4Only := connRule(2*time.Second, []string{"dual.test"}, nil, config.IPFamilyIPv4)

	tcs := []struct {
		name        string
		rule        config.Rule[config.ConnPatch]
		translator  bool
		wantAddrs   []string
		wantTimeout time.Duration
	}{
		{
			"IPv4 rule matches by the A record; the AAAA record is dialed",
			v4,
			true,
			[]string{"2001:db8::5"},
			time.Second,
		},
		{
			"ip-families ipv4 alone is not synthesized",
			v4Only,
			true,
			[]string{"2001:db8::5", "1.2.3.5"},
			2 * time.Second,
		},
		{
			"dual-stack: unchanged",
			v4,
			false,
			[]string{"2001:db8::5", "1.2.3.5"},
			time.Second,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var translator *nat64.Translator
			if tc.translator {
				translator = wellKnownTranslator(t)
			}

			res, err := resolveHost(
				t, zerolog.Nop(), connRules(tc.rule), &fakeResolver{addrs: answer},
				translator, baseWithBothFamilies(), "dual.test",
			)

			require.NoError(t, err)
			var got []string
			for _, ip := range res.Addrs {
				got = append(got, ip.String())
			}
			assert.Equal(t, tc.wantAddrs, got)
			assert.Equal(t, answer, res.RuleAddrs, "rules match the whole answer")
			assert.Equal(t, tc.wantTimeout, res.Conn.TCPTimeout)
		})
	}
}

// On an IPv6-only network with NAT64, a connection whose ip-families is
// ipv6 reaches a host with A records alone through NAT64, the same whether
// the global ip-families or a connection rule sets it: the lookup asks for A
// records, and the NAT64 addresses synthesized from them are IPv6 ones.
func TestHostResolver_IPv6OnlyNAT64_IPv6ReachesIPv4OnlyHost(t *testing.T) {
	ipv6Rule := ipFamilyOnly(
		connRule(0, []string{"v4only.test"}, nil, config.IPFamilyIPv6),
	)
	tcs := []struct {
		name  string
		base  config.IPFamily
		rules config.RuleSets
	}{
		{name: "global ipv6", base: config.IPFamilyIPv6},
		{name: "global default, rule ipv6", base: bothFamilies, rules: connRules(ipv6Rule)},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			base := &config.RuntimeConfig{Conn: config.ConnOptions{IPFamilies: tc.base}}
			translator := wellKnownTranslator(t)
			policy, err := NewPolicy(base, tc.rules, translator)
			require.NoError(t, err)
			names := &fakeResolver{addrs: ips("1.2.3.5")}
			hosts := &HostResolver{Policy: policy, Names: names, Translator: translator}

			resolved, err := hosts.Resolve(context.Background(), zerolog.Nop(), "v4only.test")
			require.NoError(t, err)
			got, err := hosts.FilterByIPFamily(resolved)

			require.NoError(t, err)
			assert.Equal(t, ips("64:ff9b::102:305"), got)
			require.Len(t, names.lookups, 1)
			assert.Equal(t, bothFamilies, names.lookups[0].families)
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
				t,
				zerolog.Nop(),
				config.RuleSets{},
				resolver,
				nil,
				baseWithBothFamilies(),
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
			resolver := &fakeResolver{err: errors.New("lookup failed")}

			res, err := resolveHost(
				t, zerolog.Nop(), config.RuleSets{}, resolver, translator,
				baseWithBothFamilies(), tc.host,
			)

			require.NoError(t, err)
			assert.Equal(t, []netip.Addr{tc.want}, res.Addrs)
			assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
		})
	}
}

// A name is looked up with the options of the dns rule it matches and the
// IP families of the connection rule it matches by name alone; its
// connection rule is then selected with the whole answer.
func TestHostResolver_Resolve_NameRules(t *testing.T) {
	const host = "a.test"
	answer := ips("192.0.2.1")
	dnsRule := kindRule[config.DNSPatch]("dns", []string{host}, nil,
		config.DNSOptions{HTTPSURL: "rule-url"})

	tcs := []struct {
		name         string
		conn         []config.Rule[config.ConnPatch]
		wantFamilies config.IPFamily
		wantTimeout  time.Duration
	}{
		{
			name:         "no connection rule: the base families",
			wantFamilies: bothFamilies,
			wantTimeout:  0,
		},
		{
			name: "the name's connection rule gives the families",
			conn: []config.Rule[config.ConnPatch]{
				connRule(time.Second, []string{host}, nil, config.IPFamilyIPv4),
			},
			wantFamilies: config.IPFamilyIPv4,
			wantTimeout:  time.Second,
		},
		{
			name: "the name's rule is more specific than an address rule",
			conn: []config.Rule[config.ConnPatch]{
				connRule(2*time.Second, nil, []string{"192.0.2.0/24"}, bothFamilies),
				connRule(time.Second, []string{host}, nil, config.IPFamilyIPv4),
			},
			wantFamilies: config.IPFamilyIPv4,
			wantTimeout:  time.Second,
		},
		{
			name: "an address rule matched after the lookup applies too, " +
				"but not to the lookup families",
			conn: []config.Rule[config.ConnPatch]{
				ipFamilyOnly(connRule(time.Second, []string{host}, nil, bothFamilies)),
				connRule(2*time.Second, nil, []string{"192.0.2.0/24"}, config.IPFamilyIPv4),
			},
			wantFamilies: bothFamilies,
			wantTimeout:  2 * time.Second,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &fakeResolver{addrs: answer}
			rules := config.RuleSets{
				DNS:  []config.Rule[config.DNSPatch]{dnsRule},
				Conn: tc.conn,
			}

			res, err := resolveHost(
				t, zerolog.Nop(), rules, resolver, nil, baseWithBothFamilies(), host,
			)

			require.NoError(t, err)
			require.Len(t, resolver.lookups, 1)
			assert.Equal(t, "rule-url", resolver.lookups[0].opts.HTTPSURL)
			assert.Equal(t, tc.wantFamilies, resolver.lookups[0].families)
			assert.Equal(t, tc.wantTimeout, res.Conn.TCPTimeout)
			assert.Equal(t, answer, res.Addrs)
		})
	}
}

func TestHostResolver_Resolve_Errors(t *testing.T) {
	t.Run("empty host", func(t *testing.T) {
		resolver := &fakeResolver{}
		_, err := resolveHost(
			t, zerolog.Nop(), config.RuleSets{}, resolver, nil,
			baseWithBothFamilies(), "",
		)
		assert.EqualError(t, err, "no host to look up")
		assert.Empty(t, resolver.lookups)
	})

	t.Run("lookup failure", func(t *testing.T) {
		lookupErr := errors.New("lookup failed")
		_, err := resolveHost(
			t, zerolog.Nop(), config.RuleSets{},
			&fakeResolver{err: lookupErr}, nil, baseWithBothFamilies(), "a.test",
		)
		assert.ErrorIs(t, err, lookupErr)
	})

	t.Run("no address NAT64 reaches", func(t *testing.T) {
		translator := wellKnownTranslator(t)
		_, err := resolveHost(
			t, zerolog.Nop(), config.RuleSets{},
			&fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
			translator, baseWithBothFamilies(), "private.test",
		)
		assert.ErrorIs(t, err, ErrNoNAT64Address)
	})
}

// The trace "match" lines of a name come before its debug "dial via nat64"
// line, and that of an IP literal after it. The connection rule is
// selected, and logged, once.
func TestHostResolver_Resolve_LogOrder(t *testing.T) {
	tcs := []struct {
		host string
		want []string
	}{
		{"v4.test", []string{"match:dns", "match:conn", "dial via nat64"}},
		{"1.2.3.4", []string{"match:conn", "dial via nat64"}},
	}
	for _, tc := range tcs {
		t.Run(tc.host, func(t *testing.T) {
			translator := wellKnownTranslator(t)
			rules := config.RuleSets{
				DNS: []config.Rule[config.DNSPatch]{
					kindRule[config.DNSPatch](
						"dns",
						[]string{"v4.test"},
						nil,
						config.DNSOptions{},
					),
				},
				Conn: []config.Rule[config.ConnPatch]{
					connRule(time.Second, []string{"v4.test"}, nil, bothFamilies),
					connRule(2*time.Second, nil, []string{"1.2.3.0/24"}, bothFamilies),
				},
			}
			var logs bytes.Buffer
			logger := zerolog.New(&logs).Level(zerolog.TraceLevel)

			_, err := resolveHost(
				t, logger, rules,
				&fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.2.3.4")}},
				translator, baseWithBothFamilies(), tc.host,
			)

			require.NoError(t, err)
			var messages []string
			for line := range strings.Lines(logs.String()) {
				var entry struct {
					Message string `json:"message"`
					Summary struct {
						Kind string `json:"kind"`
					} `json:"summary"`
				}
				require.NoError(t, json.Unmarshal([]byte(line), &entry))
				if entry.Summary.Kind != "" {
					entry.Message += ":" + entry.Summary.Kind
				}
				messages = append(messages, entry.Message)
			}
			assert.Equal(t, tc.want, messages)
		})
	}
}

func TestNAT64LiteralAddr(t *testing.T) {
	translator := wellKnownTranslator(t)
	tcs := []struct {
		name    string
		in      string
		want    string
		wantLog bool
	}{
		{"global IPv4", "1.2.3.4", "64:ff9b::102:304", true},
		{"private IPv4 kept", "10.0.0.1", "10.0.0.1", false},
		{"loopback kept", "127.0.0.1", "127.0.0.1", false},
		{"IPv6 kept", "2001:db8::1", "2001:db8::1", false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.DebugLevel)

			got := nat64LiteralAddr(logger, translator, netip.MustParseAddr(tc.in))

			assert.Equal(t, tc.want, got.String())
			if tc.wantLog {
				assert.Contains(t, buf.String(),
					`"dst":"`+tc.in+`","via":"`+tc.want+`","message":"dial via nat64"`)
			} else {
				assert.Empty(t, buf.String())
			}
		})
	}

	t.Run("nil translator", func(t *testing.T) {
		ip := netip.MustParseAddr("1.2.3.4")
		assert.Equal(t, ip, nat64LiteralAddr(zerolog.Nop(), nil, ip))
	})
}

func TestNAT64AnswerAddrs(t *testing.T) {
	translator := wellKnownTranslator(t)
	tcs := []struct {
		name     string
		families config.IPFamily
		in       []netip.Addr
		want     []netip.Addr
		wantErr  error
		// wantVia is the address the debug line names, "" for no line.
		wantVia string
	}{
		{
			name:     "both, A and AAAA: AAAA dialed",
			families: bothFamilies,
			in:       ips("2001:db8::5", "1.2.3.5"),
			want:     ips("2001:db8::5"),
		},
		{
			name:     "both, A only: synthesized",
			families: bothFamilies,
			in:       ips("1.2.3.5", "1.2.3.6"),
			want:     ips("64:ff9b::102:305", "64:ff9b::102:306"),
			wantVia:  "64:ff9b::102:305",
		},
		{
			name:     "both, DNS64 answer: NAT64 address dialed",
			families: bothFamilies,
			in:       ips("64:ff9b::102:305", "1.2.3.5"),
			want:     ips("64:ff9b::102:305"),
		},
		{
			name:     "both, private A only: not found",
			families: bothFamilies,
			in:       ips("10.0.0.1"),
			wantErr:  ErrNoNAT64Address,
		},
		{
			name:     "ipv6, A and AAAA: AAAA dialed",
			families: config.IPFamilyIPv6,
			in:       ips("1.2.3.5", "2001:db8::5"),
			want:     ips("2001:db8::5"),
		},
		{
			name:     "ipv6, A only: synthesized",
			families: config.IPFamilyIPv6,
			in:       ips("1.2.3.5"),
			want:     ips("64:ff9b::102:305"),
			wantVia:  "64:ff9b::102:305",
		},
		{
			name:     "ipv6, DNS64 answer and AAAA: both are IPv6",
			families: config.IPFamilyIPv6,
			in:       ips("64:ff9b::102:305", "2001:db8::5"),
			want:     ips("64:ff9b::102:305", "2001:db8::5"),
		},
		{
			name:     "ipv6, DNS64 answer only: dialed",
			families: config.IPFamilyIPv6,
			in:       ips("64:ff9b::102:305"),
			want:     ips("64:ff9b::102:305"),
		},
		{
			name:     "ipv6, private A only: not found",
			families: config.IPFamilyIPv6,
			in:       ips("10.0.0.1"),
			wantErr:  ErrNoNAT64Address,
		},
		{
			name:     "ipv4, A and AAAA: left to FilterByIPFamily",
			families: config.IPFamilyIPv4,
			in:       ips("2001:db8::5", "1.2.3.5"),
			want:     ips("2001:db8::5", "1.2.3.5"),
		},
		{
			name:     "ipv4, private A only: left to FilterByIPFamily",
			families: config.IPFamilyIPv4,
			in:       ips("10.0.0.1"),
			want:     ips("10.0.0.1"),
		},
		{
			name:     "empty answer: left to FilterByIPFamily",
			families: bothFamilies,
			in:       nil,
			want:     nil,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.DebugLevel)

			got, err := nat64AnswerAddrs(
				logger,
				"example.com",
				tc.in,
				translator,
				tc.families,
			)

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
			if tc.wantVia == "" {
				assert.Empty(t, buf.String())
				return
			}
			assert.Equal(t,
				`{"level":"debug","name":"example.com","via":"`+tc.wantVia+
					`","message":"dial via nat64"}`+"\n",
				buf.String())
		})
	}

	t.Run("nil translator: unchanged", func(t *testing.T) {
		var buf bytes.Buffer
		logger := zerolog.New(&buf).Level(zerolog.DebugLevel)
		in := ips("2001:db8::5", "1.2.3.5", "10.0.0.1")

		got, err := nat64AnswerAddrs(logger, "example.com", in, nil, config.IPFamilyIPv4)

		require.NoError(t, err)
		assert.Equal(t, in, got)
		assert.Empty(t, buf.String())
	})
}
