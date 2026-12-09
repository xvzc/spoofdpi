package rule

import (
	"fmt"
	"net/netip"
	"slices"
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
	t *testing.T, name string, domains []string, cidrs []string,
) config.Rule[testSettings] {
	r := config.Rule[testSettings]{
		Name:  name,
		Match: config.RuleMatch{Domains: domains},
	}
	for _, c := range cidrs {
		r.Match.CIDRs = append(r.Match.CIDRs, mustPrefix(t, c))
	}
	return r
}

const testKind = "desync.rules"

func newTestSet(
	t *testing.T, tr *nat64.Translator, rules ...config.Rule[testSettings],
) *Set[testSettings] {
	t.Helper()
	s, err := NewSet(testKind, rules, tr)
	require.NoError(t, err)
	return s
}

// matched returns each match of matches as "name pattern", with " name"
// added to a match by name.
func matched(matches []Match[testSettings]) []string {
	var out []string
	for _, m := range matches {
		s := m.Rule.Name + " " + m.Pattern
		if m.ByName {
			s += " name"
		}
		out = append(out, s)
	}
	return out
}

func ips(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, v := range ss {
		out[i] = netip.MustParseAddr(v)
	}
	return out
}

func TestNewSet(t *testing.T) {
	t.Run("no domain or cidr", func(t *testing.T) {
		_, err := NewSet(testKind, []config.Rule[testSettings]{{Name: "bad"}}, nil)
		if assert.Error(t, err) {
			assert.Contains(t, err.Error(), testKind)
		}
	})

	t.Run("no rules", func(t *testing.T) {
		s := newTestSet(t, nil)
		assert.Nil(t, s.Match("example.com", ips("192.0.2.1")))
	})

	// Spellings of the same prefix are canonical by now, so they are the
	// same pattern.
	t.Run("the same pattern in two rules", func(t *testing.T) {
		s := newTestSet(t, nil,
			mkRule(t, "a", []string{"dup.com"}, []string{"10.0.0.0/8"}),
			mkRule(t, "b", []string{"dup.com"}, []string{"::ffff:10.0.0.1/104"}),
		)
		assert.Equal(t, []string{"a dup.com name", "b dup.com name"},
			matched(s.Match("dup.com", nil)))
		assert.Equal(t, []string{"a 10.0.0.0/8", "b 10.0.0.0/8"},
			matched(s.Match("", ips("10.1.2.3"))))
	})
}

func TestSet_Match(t *testing.T) {
	tcs := []struct {
		name  string
		rules []config.Rule[testSettings]
		host  string
		addrs []netip.Addr
		want  []string
	}{
		{
			name: "exact beats *",
			rules: []config.Rule[testSettings]{
				mkRule(t, "exact", []string{"mail.google.com"}, nil),
				mkRule(t, "wildcard", []string{"*.google.com"}, nil),
			},
			host: "mail.google.com",
			want: []string{"wildcard *.google.com name", "exact mail.google.com name"},
		},
		{
			name: "* beats **",
			rules: []config.Rule[testSettings]{
				mkRule(t, "wildcard", []string{"*.google.com"}, nil),
				mkRule(t, "glob", []string{"**.google.com"}, nil),
			},
			host: "maps.google.com",
			want: []string{"glob **.google.com name", "wildcard *.google.com name"},
		},
		{
			name: "the apex: exact beats *, * beats **",
			rules: []config.Rule[testSettings]{
				mkRule(t, "glob", []string{"**.google.com"}, nil),
				mkRule(t, "exact", []string{"google.com"}, nil),
				mkRule(t, "wildcard", []string{"*.google.com"}, nil),
			},
			host: "google.com",
			want: []string{
				"glob **.google.com name",
				"wildcard *.google.com name",
				"exact google.com name",
			},
		},
		{
			name: "more literal labels beat a closer wildcard",
			rules: []config.Rule[testSettings]{
				mkRule(t, "b glob", []string{"**.b.example.com"}, nil),
				mkRule(t, "wildcard", []string{"*.example.com"}, nil),
			},
			host: "b.example.com",
			want: []string{"wildcard *.example.com name", "b glob **.b.example.com name"},
		},
		{
			name: "longer beats shorter",
			rules: []config.Rule[testSettings]{
				mkRule(t, "long", []string{"**.b.example.com"}, nil),
				mkRule(t, "short", []string{"**.example.com"}, nil),
			},
			host: "a.b.example.com",
			want: []string{"short **.example.com name", "long **.b.example.com name"},
		},
		{
			name: "domain beats cidr",
			rules: []config.Rule[testSettings]{
				mkRule(t, "domain", []string{"**"}, nil),
				mkRule(t, "cidr", nil, []string{"192.0.2.1/32"}),
			},
			host:  "example.com",
			addrs: ips("192.0.2.1"),
			want:  []string{"cidr 192.0.2.1/32", "domain ** name"},
		},
		{
			name: "longer prefix beats shorter",
			rules: []config.Rule[testSettings]{
				mkRule(t, "narrow", nil, []string{"172.16.1.0/24"}),
				mkRule(t, "wide", nil, []string{"172.16.0.0/16"}),
			},
			addrs: ips("172.16.1.5"),
			want:  []string{"wide 172.16.0.0/16", "narrow 172.16.1.0/24"},
		},
		{
			name: "an ipv4 prefix counts as its ipv4-mapped prefix",
			rules: []config.Rule[testSettings]{
				mkRule(t, "v4", nil, []string{"192.0.2.0/24"}),
				mkRule(t, "v6", nil, []string{"2001:db8::/32"}),
			},
			addrs: ips("2001:db8::1", "192.0.2.1"),
			want:  []string{"v6 2001:db8::/32", "v4 192.0.2.0/24"},
		},
		{
			name: "equal specificity: the later rule wins",
			rules: []config.Rule[testSettings]{
				mkRule(t, "first", []string{"*.example.com"}, nil),
				mkRule(t, "second", []string{"*.example.com"}, nil),
				mkRule(t, "third", []string{"a.example.com"}, nil),
			},
			host: "a.example.com",
			want: []string{
				"first *.example.com name",
				"second *.example.com name",
				"third a.example.com name",
			},
		},
		{
			name: "a rule counts by its most specific match and applies once",
			rules: []config.Rule[testSettings]{
				mkRule(t, "multi",
					[]string{"**.example.com", "a.example.com"}, []string{"192.0.2.0/24"}),
				mkRule(t, "wildcard", []string{"*.example.com"}, nil),
			},
			host:  "a.example.com",
			addrs: ips("192.0.2.1"),
			want:  []string{"wildcard *.example.com name", "multi a.example.com name"},
		},
		{
			name: "rules that match no destination are left out",
			rules: []config.Rule[testSettings]{
				mkRule(t, "other", []string{"example.org"}, []string{"198.51.100.0/24"}),
				mkRule(t, "deep", []string{"*.google.com"}, nil),
			},
			host:  "a.b.google.com",
			addrs: ips("192.0.2.1"),
			want:  nil,
		},
		{
			name: "an empty name matches no domain pattern",
			rules: []config.Rule[testSettings]{
				mkRule(t, "all", []string{"**"}, nil),
			},
			want: nil,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestSet(t, nil, tc.rules...)
			assert.Equal(t, tc.want, matched(s.Match(tc.host, tc.addrs)))
		})
	}

	t.Run("nil set", func(t *testing.T) {
		var s *Set[testSettings]
		assert.Nil(t, s.Match("example.com", ips("192.0.2.1")))
	})

	t.Run("the match points to the rule of the set", func(t *testing.T) {
		rules := []config.Rule[testSettings]{mkRule(t, "r", []string{"example.com"}, nil)}
		s := newTestSet(t, nil, rules...)
		got := s.Match("example.com", nil)
		require.Len(t, got, 1)
		assert.Equal(t, "r", got[0].Rule.Name)
	})
}

func TestSet_Match_Addrs(t *testing.T) {
	s := newTestSet(t, nil,
		mkRule(t, "doc", nil, []string{"192.0.2.0/24"}),
		mkRule(t, "link-local", nil, []string{"fe80::/10"}),
		mkRule(t, "mapped", nil, []string{"::ffff:203.0.113.0/120"}),
	)

	tcs := []struct {
		name  string
		addrs []netip.Addr
		want  []string
	}{
		{"address matches", ips("192.0.2.1"), []string{"doc 192.0.2.0/24"}},
		{
			"IPv4-mapped address matches the IPv4 CIDR",
			ips("::ffff:192.0.2.1"),
			[]string{"doc 192.0.2.0/24"},
		},
		{
			"mapped CIDR matches the IPv4 address",
			ips("203.0.113.9"),
			[]string{"mapped 203.0.113.0/24"},
		},
		{
			"zoned link-local address matches",
			ips("fe80::1%en0"),
			[]string{"link-local fe80::/10"},
		},
		{
			"every address is matched",
			ips("192.0.2.1", "203.0.113.9"),
			[]string{"doc 192.0.2.0/24", "mapped 203.0.113.0/24"},
		},
		{"no rule matches the address", ips("203.0.114.1"), nil},
		{"no addresses", nil, nil},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, matched(s.Match("", tc.addrs)))
		})
	}
}

// TestNewSet_cidrOrder pins the order in which NewSet adds CIDRs to the
// trie, so that builds are reproducible. Matching does not depend on it.
func TestNewSet_cidrOrder(t *testing.T) {
	var first, second, repeated []string
	for i := range 10 {
		first = append(first, fmt.Sprintf("10.%d.0.0/16", i))
		second = append(second, fmt.Sprintf("172.%d.0.0/16", 16+i))
	}
	// A prefix that a later rule lists again keeps its first position.
	repeated = append(repeated, first[3], "192.168.0.0/16", second[0])

	s := newTestSet(t, nil,
		mkRule(t, "a", nil, first),
		mkRule(t, "b", nil, second),
		mkRule(t, "c", nil, repeated),
	)

	var got []string
	for _, p := range s.cidr.values {
		got = append(got, p.text)
	}
	want := slices.Concat(first, second, []string{"192.168.0.0/16"})
	assert.Equal(t, want, got)
}

func TestNewSet_Translator(t *testing.T) {
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	translator := nat64.NewTranslator([]nat64.Prefix{p})

	v4 := mkRule(t, "v4", nil, []string{"1.2.3.0/24"})
	nat64Range := mkRule(t, "nat64", nil, []string{"64:ff9b::/96"})
	v6 := mkRule(t, "v6", nil, []string{"2001:db8::/32"})

	tcs := []struct {
		name  string
		set   *Set[testSettings]
		addrs []netip.Addr
		want  []string
	}{
		{
			"NAT64 address matches the IPv4 rule",
			newTestSet(t, translator, v4),
			ips("64:ff9b::102:304"),
			[]string{"v4 1.2.3.0/24"},
		},
		{
			"NAT64 address does not match the NAT64 prefix rule",
			newTestSet(t, translator, nat64Range),
			ips("64:ff9b::102:304"),
			nil,
		},
		{
			"NAT64 address matches the IPv4 rule only",
			newTestSet(t, translator, v4, nat64Range),
			ips("64:ff9b::102:304"),
			[]string{"v4 1.2.3.0/24"},
		},
		{
			"IPv4 address matches the IPv4 rule",
			newTestSet(t, translator, v4),
			ips("1.2.3.4"),
			[]string{"v4 1.2.3.0/24"},
		},
		{
			"IPv4 address does not match the NAT64 prefix rule",
			newTestSet(t, translator, nat64Range),
			ips("1.2.3.4"),
			nil,
		},
		{
			"plain IPv6 address matches as itself",
			newTestSet(t, translator, v6, v4),
			ips("2001:db8::1"),
			[]string{"v6 2001:db8::/32"},
		},
		{
			"nil translator: IPv4 rule does not match the NAT64 address",
			newTestSet(t, nil, v4),
			ips("64:ff9b::102:304"),
			nil,
		},
		{
			"nil translator: NAT64 prefix rule matches the NAT64 address",
			newTestSet(t, nil, nat64Range),
			ips("64:ff9b::102:304"),
			[]string{"nat64 64:ff9b::/96"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, matched(tc.set.Match("", tc.addrs)))
		})
	}
}

func TestCompareDomainPatterns(t *testing.T) {
	tcs := []struct {
		name string
		a, b string
		want int
	}{
		{"exact beats *", "a.example.com", "*.example.com", 1},
		{"end beats *", "example.com", "*.example.com", 1},
		{"* beats **", "*.example.com", "**.example.com", 1},
		{"a literal label beats *", "**.b.example.com", "*.example.com", 1},
		{"a literal label beats the end", "a.example.com", "example.com", 1},
		{"less specific", "**", "*.com", -1},
		{"same pattern", "*.example.com", "*.example.com", 0},
		{"different literals", "a.com", "b.com", 0},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, compareDomainPatterns(tc.a, tc.b))
			assert.Equal(t, -tc.want, compareDomainPatterns(tc.b, tc.a))
		})
	}
}
