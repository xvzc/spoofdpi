package rule

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

func mkRule(
	name string, priority uint16, domains []string, cidrs []string,
) *config.Rule {
	return &config.Rule{
		Name:     name,
		Priority: priority,
		Match:    &config.MatchAttrs{Domains: domains, CIDRs: cidrs},
	}
}

// ┌──────────────┐
// │   RuleSet    │
// └──────────────┘

func TestRuleSet_Add(t *testing.T) {
	t.Run("nil match", func(t *testing.T) {
		rs := NewRuleSet()
		assert.Error(t, rs.Add(&config.Rule{Name: "bad"}))
	})

	t.Run("no domain or cidr", func(t *testing.T) {
		rs := NewRuleSet()
		assert.Error(t, rs.Add(&config.Rule{Name: "bad", Match: &config.MatchAttrs{}}))
	})

	for _, cidr := range []string{"not-a-cidr", "::ffff:0:0/64"} {
		t.Run("invalid cidr "+cidr, func(t *testing.T) {
			rs := NewRuleSet()
			err := rs.Add(mkRule("bad", 10, nil, []string{cidr}))
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), "invalid cidr")
			}
			assert.Nil(t, rs.MatchAddrs([]netip.Addr{netip.MustParseAddr("10.0.0.1")}))
		})
	}

	t.Run("conflict same priority", func(t *testing.T) {
		rs := NewRuleSet()
		assert.NoError(t, rs.Add(mkRule("a", 10, []string{"dup.com"}, nil)))
		err := rs.Add(mkRule("b", 10, []string{"dup.com"}, nil))
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "conflict")
	})

	t.Run("higher priority overwrites", func(t *testing.T) {
		rs := NewRuleSet()
		assert.NoError(t, rs.Add(mkRule("low", 10, []string{"dup.com"}, nil)))
		assert.NoError(t, rs.Add(mkRule("high", 20, []string{"dup.com"}, nil)))
		r := rs.search([]query{{matchTypeDomain, "dup.com"}})
		assert.NotNil(t, r)
		assert.Equal(t, "high", r.Name)
	})

	// Spellings of the same prefix are the same CIDR.
	spellings := [][2]string{
		{"10.0.0.0/8", "::ffff:10.0.0.0/104"},
		{"10.0.0.0/8", "10.0.0.1/8"},
	}
	for _, sp := range spellings {
		t.Run("cidr conflict "+sp[0]+" "+sp[1], func(t *testing.T) {
			rs := NewRuleSet()
			assert.NoError(t, rs.Add(mkRule("a", 10, nil, []string{sp[0]})))
			err := rs.Add(mkRule("b", 10, nil, []string{sp[1]}))
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), "conflict")
			}
		})

		for _, order := range [][2]string{{sp[0], sp[1]}, {sp[1], sp[0]}} {
			t.Run(
				"cidr higher priority wins "+order[0]+" then "+order[1],
				func(t *testing.T) {
					for _, highFirst := range []bool{true, false} {
						rs := NewRuleSet()
						high := mkRule("high", 20, nil, []string{order[0]})
						low := mkRule("low", 10, nil, []string{order[1]})
						first, second := low, high
						if highFirst {
							first, second = high, low
						}
						assert.NoError(t, rs.Add(first))
						assert.NoError(t, rs.Add(second))
						r := rs.search([]query{{matchTypeAddr, "10.1.2.3"}})
						if assert.NotNil(t, r) {
							assert.Equal(t, "high", r.Name)
						}
					}
				},
			)
		}
	}

	t.Run("lower priority is dropped", func(t *testing.T) {
		rs := NewRuleSet()
		assert.NoError(t, rs.Add(mkRule("high", 20, []string{"dup.com"}, nil)))
		assert.NoError(t, rs.Add(mkRule("low", 10, []string{"dup.com"}, nil)))
		r := rs.search([]query{{matchTypeDomain, "dup.com"}})
		assert.NotNil(t, r)
		assert.Equal(t, "high", r.Name)
	})
}

func TestRuleSet_Search_Domain(t *testing.T) {
	rs := NewRuleSet()
	assert.NoError(t, rs.Add(mkRule("exact", 10, []string{"example.com"}, nil)))
	assert.NoError(t, rs.Add(mkRule("wildcard", 20, []string{"*.google.com"}, nil)))
	assert.NoError(t, rs.Add(mkRule("glob", 5, []string{"**.youtube.com"}, nil)))
	assert.NoError(t, rs.Add(mkRule("mail", 30, []string{"mail.google.com"}, nil)))

	tcs := []struct {
		name   string
		domain string
		want   string
	}{
		{"exact match", "example.com", "exact"},
		{"wildcard match", "maps.google.com", "wildcard"},
		{"wildcard apex", "google.com", "wildcard"},
		{"exact beats wildcard", "mail.google.com", "mail"},
		{"globstar", "foo.bar.youtube.com", "glob"},
		{"no match returns nil", "naver.com", ""},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := rs.search([]query{{matchTypeDomain, tc.domain}})
			if tc.want == "" {
				assert.Nil(t, r)
			} else {
				assert.NotNil(t, r)
				assert.Equal(t, tc.want, r.Name)
			}
		})
	}
}

func TestRuleSet_Search_CIDR(t *testing.T) {
	rs := NewRuleSet()
	assert.NoError(t, rs.Add(mkRule("wide", 5, nil, []string{"172.16.0.0/16"})))
	assert.NoError(t, rs.Add(mkRule("narrow", 4, nil, []string{"172.16.1.0/24"})))

	t.Run("longer prefix wins over higher priority", func(t *testing.T) {
		r := rs.search([]query{{matchTypeAddr, "172.16.1.5"}})
		assert.NotNil(t, r)
		assert.Equal(t, "narrow", r.Name)
	})

	t.Run("falls back to wider prefix", func(t *testing.T) {
		r := rs.search([]query{{matchTypeAddr, "172.16.2.5"}})
		assert.NotNil(t, r)
		assert.Equal(t, "wide", r.Name)
	})
}

func TestRuleSet_Search_DomainVsCIDR(t *testing.T) {
	rs := NewRuleSet()
	assert.NoError(t, rs.Add(mkRule("by-domain", 10, []string{"example.com"}, nil)))
	assert.NoError(t, rs.Add(mkRule("by-cidr", 20, nil, []string{"1.2.3.0/24"})))

	queries := []query{
		{matchTypeDomain, "example.com"},
		{matchTypeAddr, "1.2.3.4"},
	}

	r := rs.search(queries)
	assert.NotNil(t, r)
	assert.Equal(t, "by-cidr", r.Name)
}

func TestRuleSet_Search_ReturnsClone(t *testing.T) {
	rs := NewRuleSet()
	assert.NoError(t, rs.Add(mkRule("r", 10, []string{"example.com"}, nil)))

	r1 := rs.search([]query{{matchTypeDomain, "example.com"}})
	r2 := rs.search([]query{{matchTypeDomain, "example.com"}})
	assert.NotNil(t, r1)
	assert.NotSame(t, r1, r2)
}

// ┌──────────────────┐
// │  HigherPriority  │
// └──────────────────┘

func TestHigherPriority(t *testing.T) {
	r10 := &config.Rule{Priority: 10}
	r20 := &config.Rule{Priority: 20}

	tcs := []struct {
		name string
		a, b *config.Rule
		want *config.Rule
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
			assert.Equal(t, tc.want, HigherPriority(tc.a, tc.b))
		})
	}
}

func TestRuleSet_MatchName(t *testing.T) {
	rs := NewRuleSet()
	assert.NoError(t, rs.Add(mkRule("domain", 10, []string{"example.com"}, nil)))
	assert.NoError(t, rs.Add(mkRule("cidr", 10, nil, []string{"192.0.2.0/24"})))

	tcs := []struct {
		name  string
		rs    *RuleSet
		value string
		want  string
	}{
		{"domain matches", rs, "example.com", "domain"},
		{"no domain matches", rs, "other.com", ""},
		{"empty name", rs, "", ""},
		{"nil rule set", nil, "example.com", ""},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.rs.MatchName(tc.value)
			if tc.want == "" {
				assert.Nil(t, r)
				return
			}
			if assert.NotNil(t, r) {
				assert.Equal(t, tc.want, r.Name)
			}
		})
	}
}

func TestRuleSet_MatchAddrs(t *testing.T) {
	rs := NewRuleSet()
	assert.NoError(t, rs.Add(mkRule("low", 10, nil, []string{"192.0.2.0/24"})))
	assert.NoError(t, rs.Add(mkRule("high", 20, nil, []string{"198.51.100.0/24"})))
	assert.NoError(t, rs.Add(mkRule("domain", 30, []string{"example.com"}, nil)))

	assert.NoError(t, rs.Add(mkRule("link-local", 5, nil, []string{"fe80::/10"})))

	ips := func(ss ...string) []netip.Addr {
		out := make([]netip.Addr, len(ss))
		for i, s := range ss {
			out[i] = netip.MustParseAddr(s)
		}
		return out
	}

	tcs := []struct {
		name  string
		rs    *RuleSet
		addrs []netip.Addr
		want  string
	}{
		{"address matches", rs, ips("192.0.2.1"), "low"},
		{"IPv4-mapped address matches the IPv4 CIDR", rs, ips("::ffff:192.0.2.1"), "low"},
		{"zoned link-local address matches", rs, ips("fe80::1%en0"), "link-local"},
		{"higher priority of all addresses", rs, ips("192.0.2.1", "198.51.100.1"), "high"},
		{"no address matches", rs, ips("203.0.113.1"), ""},
		{"no addresses", rs, nil, ""},
		{"nil rule set", nil, ips("192.0.2.1"), ""},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.rs.MatchAddrs(tc.addrs)
			if tc.want == "" {
				assert.Nil(t, r)
				return
			}
			if assert.NotNil(t, r) {
				assert.Equal(t, tc.want, r.Name)
			}
		})
	}
}

func TestRuleSet_SetTranslator(t *testing.T) {
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	translator := nat64.NewTranslator([]nat64.Prefix{p})

	newSet := func(t *testing.T, tr *nat64.Translator, rules ...*config.Rule) *RuleSet {
		t.Helper()
		rs := NewRuleSet()
		rs.SetTranslator(tr)
		for _, r := range rules {
			require.NoError(t, rs.Add(r))
		}
		return rs
	}
	v4 := mkRule("v4", 10, nil, []string{"1.2.3.0/24"})
	nat64Range := mkRule("nat64", 20, nil, []string{"64:ff9b::/96"})
	nat64Low := mkRule("nat64-low", 5, nil, []string{"64:ff9b::/96"})
	nat64Tie := mkRule("nat64-tie", 10, nil, []string{"64:ff9b::/96"})
	addr := []netip.Addr{netip.MustParseAddr("64:ff9b::102:304")}

	tcs := []struct {
		name string
		rs   *RuleSet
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
			r := tc.rs.MatchAddrs(addr)
			if tc.want == "" {
				assert.Nil(t, r)
				return
			}
			if assert.NotNil(t, r) {
				assert.Equal(t, tc.want, r.Name)
			}
		})
	}
}

// ┌──────────┐
// │  Set[S]  │
// └──────────┘

type testSettings struct{ Value int }

func mkKindRule(
	t *testing.T, name string, priority uint16, domains []string, cidrs []string,
) *config.KindRule[testSettings] {
	r := &config.KindRule[testSettings]{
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
	t *testing.T, rules ...*config.KindRule[testSettings],
) *Set[testSettings] {
	t.Helper()
	s := NewSet[testSettings](testKind)
	for _, r := range rules {
		require.NoError(t, s.Add(r))
	}
	return s
}

func matchedName(r *config.KindRule[testSettings]) string {
	if r == nil {
		return ""
	}
	return r.Name
}

func TestSet_Add(t *testing.T) {
	t.Run("no domain or cidr", func(t *testing.T) {
		s := NewSet[testSettings](testKind)
		err := s.Add(&config.KindRule[testSettings]{Name: "bad"})
		if assert.Error(t, err) {
			assert.Contains(t, err.Error(), testKind)
		}
	})

	// Spellings of the same prefix are canonical by now, so they conflict as
	// the same prefix.
	patterns := []struct {
		name         string
		first, other func(string, uint16) *config.KindRule[testSettings]
		query        func(*Set[testSettings]) *config.KindRule[testSettings]
	}{
		{
			"domain",
			func(n string, p uint16) *config.KindRule[testSettings] {
				return mkKindRule(t, n, p, []string{"dup.com"}, nil)
			},
			nil,
			func(s *Set[testSettings]) *config.KindRule[testSettings] {
				return s.MatchName("dup.com")
			},
		},
		{
			"cidr",
			func(n string, p uint16) *config.KindRule[testSettings] {
				return mkKindRule(t, n, p, nil, []string{"10.0.0.0/8"})
			},
			func(n string, p uint16) *config.KindRule[testSettings] {
				return mkKindRule(t, n, p, nil, []string{"::ffff:10.0.0.1/104"})
			},
			func(s *Set[testSettings]) *config.KindRule[testSettings] {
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
		mkKindRule(t, "exact", 10, []string{"example.com"}, nil),
		mkKindRule(t, "wildcard", 20, []string{"*.google.com"}, nil),
		mkKindRule(t, "glob", 5, []string{"**.youtube.com"}, nil),
		mkKindRule(t, "mail", 30, []string{"mail.google.com"}, nil),
		mkKindRule(t, "cidr", 10, nil, []string{"192.0.2.0/24"}),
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
		mkKindRule(t, "low", 10, nil, []string{"192.0.2.0/24"}),
		mkKindRule(t, "high", 20, nil, []string{"198.51.100.0/24"}),
		mkKindRule(t, "wide", 5, nil, []string{"172.16.0.0/16"}),
		mkKindRule(t, "narrow", 4, nil, []string{"172.16.1.0/24"}),
		mkKindRule(t, "link-local", 5, nil, []string{"fe80::/10"}),
		mkKindRule(t, "mapped", 5, nil, []string{"::ffff:203.0.113.0/120"}),
		mkKindRule(t, "domain", 30, []string{"example.com"}, nil),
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
	s := newTestSet(t, mkKindRule(t, "r", 10, []string{"example.com"}, nil))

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
		t *testing.T, tr *nat64.Translator, rules ...*config.KindRule[testSettings],
	) *Set[testSettings] {
		s := newTestSet(t, rules...)
		s.SetTranslator(tr)
		return s
	}
	v4 := mkKindRule(t, "v4", 10, nil, []string{"1.2.3.0/24"})
	nat64Range := mkKindRule(t, "nat64", 20, nil, []string{"64:ff9b::/96"})
	nat64Low := mkKindRule(t, "nat64-low", 5, nil, []string{"64:ff9b::/96"})
	nat64Tie := mkKindRule(t, "nat64-tie", 10, nil, []string{"64:ff9b::/96"})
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

func TestHigherKindPriority(t *testing.T) {
	r10 := &config.KindRule[testSettings]{Priority: 10}
	r20 := &config.KindRule[testSettings]{Priority: 20}

	tcs := []struct {
		name string
		a, b *config.KindRule[testSettings]
		want *config.KindRule[testSettings]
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
			assert.Same(t, tc.want, HigherKindPriority(tc.a, tc.b))
		})
	}
}
