package rule

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// ┌──────────┐
// │  Set[S]  │
// └──────────┘

type testSettings struct{ Value int }

func mkRule(
	t *testing.T, name string, priority uint16, domains []string, cidrs []string,
) *config.Rule[testSettings] {
	r := &config.Rule[testSettings]{
		Name:     name,
		Priority: priority,
		Match:    config.RuleMatch{Domains: domains},
	}
	for _, c := range cidrs {
		r.Match.CIDRs = append(r.Match.CIDRs, mustPrefix(t, c))
	}
	return r
}

const testKind = "desync.tls.rules"

func newTestSet(
	t *testing.T, rules ...*config.Rule[testSettings],
) *Set[testSettings] {
	t.Helper()
	s := NewSet[testSettings](testKind)
	for _, r := range rules {
		require.NoError(t, s.Add(r))
	}
	return s
}

func matchedName(r *config.Rule[testSettings]) string {
	if r == nil {
		return ""
	}
	return r.Name
}

func TestSet_Add(t *testing.T) {
	t.Run("no domain or cidr", func(t *testing.T) {
		s := NewSet[testSettings](testKind)
		err := s.Add(&config.Rule[testSettings]{Name: "bad"})
		if assert.Error(t, err) {
			assert.Contains(t, err.Error(), testKind)
		}
	})

	// Spellings of the same prefix are canonical by now, so they conflict as
	// the same prefix.
	patterns := []struct {
		name         string
		first, other func(string, uint16) *config.Rule[testSettings]
		query        func(*Set[testSettings]) *config.Rule[testSettings]
	}{
		{
			"domain",
			func(n string, p uint16) *config.Rule[testSettings] {
				return mkRule(t, n, p, []string{"dup.com"}, nil)
			},
			nil,
			func(s *Set[testSettings]) *config.Rule[testSettings] {
				return s.MatchName("dup.com")
			},
		},
		{
			"cidr",
			func(n string, p uint16) *config.Rule[testSettings] {
				return mkRule(t, n, p, nil, []string{"10.0.0.0/8"})
			},
			func(n string, p uint16) *config.Rule[testSettings] {
				return mkRule(t, n, p, nil, []string{"::ffff:10.0.0.1/104"})
			},
			func(s *Set[testSettings]) *config.Rule[testSettings] {
				return s.MatchAddrs([]netip.Addr{netip.MustParseAddr("10.1.2.3")})
			},
		},
	}
	for _, pt := range patterns {
		other := pt.other
		if other == nil {
			other = pt.first
		}

		t.Run(pt.name+" conflict same priority", func(t *testing.T) {
			s := newTestSet(t, pt.first("a", 10))
			err := s.Add(other("b", 10))
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), "conflict")
				assert.Contains(t, err.Error(), testKind)
				assert.Contains(t, err.Error(), "'a'")
				assert.Contains(t, err.Error(), "'b'")
			}
		})

		for _, highFirst := range []bool{true, false} {
			order := "added second"
			if highFirst {
				order = "added first"
			}
			t.Run(pt.name+" higher priority "+order+" keeps the pattern", func(t *testing.T) {
				high, low := pt.first("high", 20), other("low", 10)
				s := NewSet[testSettings](testKind)
				first, second := low, high
				if highFirst {
					first, second = high, low
				}
				require.NoError(t, s.Add(first))
				require.NoError(t, s.Add(second))
				assert.Equal(t, "high", matchedName(pt.query(s)))
			})
		}
	}
}

func TestSet_MatchName(t *testing.T) {
	s := newTestSet(t,
		mkRule(t, "exact", 10, []string{"example.com"}, nil),
		mkRule(t, "wildcard", 20, []string{"*.google.com"}, nil),
		mkRule(t, "glob", 5, []string{"**.youtube.com"}, nil),
		mkRule(t, "mail", 30, []string{"mail.google.com"}, nil),
		mkRule(t, "cidr", 10, nil, []string{"192.0.2.0/24"}),
	)

	tcs := []struct {
		name  string
		set   *Set[testSettings]
		value string
		want  string
	}{
		{"exact match", s, "example.com", "exact"},
		{"wildcard match", s, "maps.google.com", "wildcard"},
		{"wildcard apex", s, "google.com", "wildcard"},
		{"exact beats wildcard", s, "mail.google.com", "mail"},
		{"globstar", s, "foo.bar.youtube.com", "glob"},
		{"no match", s, "naver.com", ""},
		{"empty name", s, "", ""},
		{"nil set", nil, "example.com", ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, matchedName(tc.set.MatchName(tc.value)))
		})
	}
}

func TestSet_MatchAddrs(t *testing.T) {
	s := newTestSet(t,
		mkRule(t, "low", 10, nil, []string{"192.0.2.0/24"}),
		mkRule(t, "high", 20, nil, []string{"198.51.100.0/24"}),
		mkRule(t, "wide", 5, nil, []string{"172.16.0.0/16"}),
		mkRule(t, "narrow", 4, nil, []string{"172.16.1.0/24"}),
		mkRule(t, "link-local", 5, nil, []string{"fe80::/10"}),
		mkRule(t, "mapped", 5, nil, []string{"::ffff:203.0.113.0/120"}),
		mkRule(t, "domain", 30, []string{"example.com"}, nil),
	)

	ips := func(ss ...string) []netip.Addr {
		out := make([]netip.Addr, len(ss))
		for i, v := range ss {
			out[i] = netip.MustParseAddr(v)
		}
		return out
	}

	tcs := []struct {
		name  string
		set   *Set[testSettings]
		addrs []netip.Addr
		want  string
	}{
		{"address matches", s, ips("192.0.2.1"), "low"},
		{"IPv4-mapped address matches the IPv4 CIDR", s, ips("::ffff:192.0.2.1"), "low"},
		{"mapped CIDR matches the IPv4 address", s, ips("203.0.113.9"), "mapped"},
		{"zoned link-local address matches", s, ips("fe80::1%en0"), "link-local"},
		{"longer prefix wins over higher priority", s, ips("172.16.1.5"), "narrow"},
		{"falls back to the wider prefix", s, ips("172.16.2.5"), "wide"},
		{"higher priority of all addresses", s, ips("192.0.2.1", "198.51.100.1"), "high"},
		{"no rule matches the address", s, ips("203.0.114.1"), ""},
		{"no addresses", s, nil, ""},
		{"nil set", nil, ips("192.0.2.1"), ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, matchedName(tc.set.MatchAddrs(tc.addrs)))
		})
	}
}

func TestSet_MatchCopiesRule(t *testing.T) {
	s := newTestSet(t, mkRule(t, "r", 10, []string{"example.com"}, nil))

	r1 := s.MatchName("example.com")
	r2 := s.MatchName("example.com")
	require.NotNil(t, r1)
	assert.NotSame(t, r1, r2)

	r1.Settings.Value = 7
	assert.Zero(t, s.MatchName("example.com").Settings.Value)
}

func TestSet_SetTranslator(t *testing.T) {
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	translator := nat64.NewTranslator([]nat64.Prefix{p})

	newSet := func(
		t *testing.T, tr *nat64.Translator, rules ...*config.Rule[testSettings],
	) *Set[testSettings] {
		s := newTestSet(t, rules...)
		s.SetTranslator(tr)
		return s
	}
	v4 := mkRule(t, "v4", 10, nil, []string{"1.2.3.0/24"})
	nat64Range := mkRule(t, "nat64", 20, nil, []string{"64:ff9b::/96"})
	nat64Low := mkRule(t, "nat64-low", 5, nil, []string{"64:ff9b::/96"})
	nat64Tie := mkRule(t, "nat64-tie", 10, nil, []string{"64:ff9b::/96"})
	addr := []netip.Addr{netip.MustParseAddr("64:ff9b::102:304")}

	tcs := []struct {
		name string
		set  *Set[testSettings]
		want string
	}{
		{"IPv4 rule matches the NAT64 address", newSet(t, translator, v4), "v4"},
		{"NAT64 prefix rule matches", newSet(t, translator, nat64Range), "nat64"},
		{"higher priority: NAT64 rule", newSet(t, translator, v4, nat64Range), "nat64"},
		{"higher priority: IPv4 rule", newSet(t, translator, v4, nat64Low), "v4"},
		{"same priority: NAT64 rule", newSet(t, translator, v4, nat64Tie), "nat64-tie"},
		{
			"same priority, added first: NAT64 rule",
			newSet(t, translator, nat64Tie, v4),
			"nat64-tie",
		},
		{"nil translator: IPv4 rule does not match", newSet(t, nil, v4), ""},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, matchedName(tc.set.MatchAddrs(addr)))
		})
	}
}

func TestHigherPriority(t *testing.T) {
	r10 := &config.Rule[testSettings]{Priority: 10}
	r20 := &config.Rule[testSettings]{Priority: 20}

	tcs := []struct {
		name string
		a, b *config.Rule[testSettings]
		want *config.Rule[testSettings]
	}{
		{"a wins", r20, r10, r20},
		{"b wins", r10, r20, r20},
		{"equal prefers a", r10, r10, r10},
		{"nil a", nil, r10, r10},
		{"nil b", r10, nil, r10},
		{"both nil", nil, nil, nil},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Same(t, tc.want, HigherPriority(tc.a, tc.b))
		})
	}
}
