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

// ipFamilyOnly returns r that sets the ip-family option alone.
func ipFamilyOnly(r config.Rule[config.ConnOptions]) config.Rule[config.ConnOptions] {
	r.Keys = map[string]bool{"ip-family": true}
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
// dialed; on a network with IPv4, the answer is dialed as it is.
func TestHostResolver_Resolve_NAT64DualAnswer(t *testing.T) {
	answer := ips("2001:db8::5", "1.2.3.5")
	v4 := connRule(time.Second, nil, []string{"1.2.3.0/24"}, bothFamilies)
	v4Only := connRule(2*time.Second, []string{"dual.test"}, nil, config.IPFamilyIPv4)

	tcs := []struct {
		name        string
		rule        config.Rule[config.ConnOptions]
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
			"ip-family ipv4 dials the NAT64 form",
			v4Only,
			true,
			[]string{"64:ff9b::102:305"},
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
// record types of the connection rule it matches by name alone; its
// connection rule is then selected with the whole answer.
func TestHostResolver_Resolve_NameRules(t *testing.T) {
	const host = "a.test"
	answer := ips("192.0.2.1")
	dnsRule := kindRule("dns", []string{host}, nil,
		config.DNSOptions{HTTPSURL: "rule-url", QType: config.DNSQueryIPv4})

	tcs := []struct {
		name        string
		conn        []config.Rule[config.ConnOptions]
		wantQType   config.DNSQueryType
		wantTimeout time.Duration
	}{
		{
			name:        "no connection rule: the types of the dns rule",
			wantQType:   config.DNSQueryIPv4,
			wantTimeout: 0,
		},
		{
			name: "the name's connection rule gives the types",
			conn: []config.Rule[config.ConnOptions]{
				connRule(time.Second, []string{host}, nil, bothFamilies),
			},
			wantQType:   config.DNSQueryAll,
			wantTimeout: time.Second,
		},
		{
			name: "the name's rule is more specific than an address rule",
			conn: []config.Rule[config.ConnOptions]{
				connRule(2*time.Second, nil, []string{"192.0.2.0/24"}, bothFamilies),
				connRule(time.Second, []string{host}, nil, bothFamilies),
			},
			wantQType:   config.DNSQueryAll,
			wantTimeout: time.Second,
		},
		{
			name: "an address rule matched after the lookup applies too",
			conn: []config.Rule[config.ConnOptions]{
				ipFamilyOnly(connRule(time.Second, []string{host}, nil, bothFamilies)),
				connRule(2*time.Second, nil, []string{"192.0.2.0/24"}, bothFamilies),
			},
			wantQType:   config.DNSQueryAll,
			wantTimeout: 2 * time.Second,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &fakeResolver{addrs: answer}
			rules := config.RuleSets{
				DNS:  []config.Rule[config.DNSOptions]{dnsRule},
				Conn: tc.conn,
			}

			res, err := resolveHost(
				t, zerolog.Nop(), rules, resolver, nil, baseWithBothFamilies(), host,
			)

			require.NoError(t, err)
			require.Len(t, resolver.lookups, 1)
			assert.Equal(t, "rule-url", resolver.lookups[0].HTTPSURL)
			assert.Equal(t, tc.wantQType, resolver.lookups[0].QType)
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
		{"v4.test", []string{"match:dns", "match:connection", "dial via nat64"}},
		{"1.2.3.4", []string{"dial via nat64", "match:connection"}},
	}
	for _, tc := range tcs {
		t.Run(tc.host, func(t *testing.T) {
			translator := wellKnownTranslator(t)
			rules := config.RuleSets{
				DNS: []config.Rule[config.DNSOptions]{
					kindRule("dns", []string{"v4.test"}, nil, config.DNSOptions{}),
				},
				Conn: []config.Rule[config.ConnOptions]{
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
			name:     "ipv4, A and AAAA: NAT64 form of the A record",
			families: config.IPFamilyIPv4,
			in:       ips("2001:db8::5", "1.2.3.5"),
			want:     ips("64:ff9b::102:305"),
			wantVia:  "64:ff9b::102:305",
		},
		{
			name:     "ipv4, DNS64 answer and AAAA: the DNS64 address",
			families: config.IPFamilyIPv4,
			in:       ips("2001:db8::5", "64:ff9b::102:305"),
			want:     ips("64:ff9b::102:305"),
		},
		{
			name:     "ipv4, AAAA only: left to FilterByIPFamily",
			families: config.IPFamilyIPv4,
			in:       ips("2001:db8::5"),
			want:     ips("2001:db8::5"),
		},
		{
			name:     "ipv4, private A only: not found",
			families: config.IPFamilyIPv4,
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
			name:     "ipv6, DNS64 answer and AAAA: the AAAA record",
			families: config.IPFamilyIPv6,
			in:       ips("64:ff9b::102:305", "2001:db8::5"),
			want:     ips("2001:db8::5"),
		},
		{
			name:     "ipv6, A only: not synthesized, left to FilterByIPFamily",
			families: config.IPFamilyIPv6,
			in:       ips("1.2.3.5"),
			want:     ips("1.2.3.5"),
		},
		{
			name:     "ipv6, DNS64 answer only: left to FilterByIPFamily",
			families: config.IPFamilyIPv6,
			in:       ips("64:ff9b::102:305"),
			want:     ips("64:ff9b::102:305"),
		},
		{
			name:     "empty: left to FilterByIPFamily",
			families: 0,
			in:       ips("2001:db8::5", "1.2.3.5"),
			want:     ips("2001:db8::5", "1.2.3.5"),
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
