package serve

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/dns64"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// answerLookup returns a lookup that answers with addrs.
func answerLookup(addrs ...string) dns64.LookupFunc {
	return func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

func mustNAT64Prefixes(t *testing.T, ss ...string) []nat64.Prefix {
	t.Helper()
	var out []nat64.Prefix
	for _, s := range ss {
		p, err := nat64.ParsePrefix(s)
		require.NoError(t, err)
		out = append(out, p)
	}
	return out
}

func TestDiscoverNAT64(t *testing.T) {
	nxdomain := func(context.Context, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}

	tcs := []struct {
		name    string
		lookup  dns64.LookupFunc
		want    []string
		wantLog string
	}{
		{
			name:   "prefix found",
			lookup: answerLookup("64:ff9b::c000:aa", "64:ff9b::c000:ab"),
			want:   []string{"64:ff9b::/96"},
		},
		{
			name:    "unusable prefix ignored",
			lookup:  answerLookup("fe80::c000:aa"),
			wantLog: `"message":"nat64 prefix ignored"`,
		},
		{
			name:    "no DNS64",
			lookup:  nxdomain,
			wantLog: `"message":"no nat64 prefix found"`,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.DebugLevel)

			got := discoverNAT64(context.Background(), logger, tc.lookup)

			var want []nat64.Prefix
			if tc.want != nil {
				want = mustNAT64Prefixes(t, tc.want...)
			}
			assert.Equal(t, want, got)
			assert.Contains(t, buf.String(), tc.wantLog)
			assert.NotContains(t, buf.String(), `"level":"info"`,
				"the consumers log the prefixes they use")
		})
	}
}

// countingDiscover returns a nat64Discovery that logs to logger, whose
// discovery counts its calls in n and returns prefixes.
func countingDiscover(
	logger zerolog.Logger,
	n *int,
	prefixes []nat64.Prefix,
) *nat64Discovery {
	return newNAT64Discovery(logger, func() []nat64.Prefix {
		*n++
		return prefixes
	})
}

// nat64Line is the log line of a NAT64 prefix in use.
func nat64Line(prefix string) string {
	return `{"level":"info","prefix":"` + prefix + `","source":"ipv4only.arpa","message":"nat64"}`
}

func TestNewNAT64Translator(t *testing.T) {
	wkp := func(t *testing.T) []nat64.Prefix { return mustNAT64Prefixes(t, "64:ff9b::/96") }
	ipv6Only := startupNet{Kind: netIPv6Only, V6: egress6(directEgress)}
	both := config.IPFamilyIPv4 | config.IPFamilyIPv6

	// Without an IPv6-only network, or without ipv6 in use, there is no
	// translator and no discovery: ipv4 alone dials IPv4 as it is.
	noTranslator := []struct {
		name    string
		startup startupNet
		inUse   config.IPFamily
	}{
		{"dual-stack", startupNet{V4: directEgress}, both},
		{"ipv6-only with ipv4 alone in use", ipv6Only, config.IPFamilyIPv4},
	}
	for _, tc := range noTranslator {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got := newNAT64Translator(
				zerolog.Nop(),
				tc.startup,
				countingDiscover(zerolog.Nop(), &calls, wkp(t)),
				tc.inUse,
			)
			assert.Nil(t, got)
			assert.Zero(t, calls)
		})
	}

	for _, inUse := range []config.IPFamily{config.IPFamilyIPv6, both} {
		t.Run("ipv6-only with "+strings.Join(inUse.Strings(), ","), func(t *testing.T) {
			calls := 0
			var buf bytes.Buffer
			got := newNAT64Translator(
				zerolog.New(&buf),
				ipv6Only,
				countingDiscover(zerolog.New(&buf), &calls, wkp(t)),
				inUse,
			)
			require.True(t, got.Active())
			assert.Equal(t, 1, calls)
			assert.Equal(
				t,
				"64:ff9b::808:808",
				got.DialAddr(netip.MustParseAddr("8.8.8.8")).String(),
			)
			assert.Equal(t, nat64Line("64:ff9b::/96")+"\n", buf.String())
		})
	}

	t.Run("ipv6-only without a prefix warns", func(t *testing.T) {
		calls := 0
		var buf bytes.Buffer
		got := newNAT64Translator(
			zerolog.New(&buf),
			ipv6Only,
			countingDiscover(zerolog.Nop(), &calls, nil),
			both,
		)
		assert.Nil(t, got)
		assert.Equal(t, 1, calls)
		assert.Equal(t, []string{
			"warn: no NAT64 prefix found (ipv4only.arpa) on this IPv6-only network; " +
				"IPv4-only destinations are unreachable",
		}, logLines(t, &buf))
	})
}

func TestTUNNAT64Prefixes(t *testing.T) {
	t.Run("captured", func(t *testing.T) {
		calls := 0
		found := mustNAT64Prefixes(t, "64:ff9b::/96")
		got := tunNAT64Prefixes(
			zerolog.Nop(),
			true,
			countingDiscover(zerolog.Nop(), &calls, found),
		)
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}, got)
		assert.Equal(t, 1, calls)
	})

	t.Run("not captured: no discovery", func(t *testing.T) {
		calls := 0
		got := tunNAT64Prefixes(
			zerolog.Nop(),
			false,
			countingDiscover(zerolog.Nop(), &calls, nil),
		)
		assert.Nil(t, got)
		assert.Zero(t, calls)
	})

	// createProxy gives the translator and TUN mode one discovery, which
	// looks the prefixes up once and logs each prefix in use once.
	t.Run("shared with the translator", func(t *testing.T) {
		lookups := 0
		var buf bytes.Buffer
		logger := zerolog.New(&buf)
		lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
			lookups++
			return answerLookup("64:ff9b::c000:aa")(ctx, host)
		}
		discovery := newNAT64Discovery(logger, func() []nat64.Prefix {
			return discoverNAT64(context.Background(), logger, lookup)
		})

		translator := newNAT64Translator(
			logger,
			startupNet{Kind: netIPv6Only, V6: egress6(directEgress)},
			discovery,
			config.IPFamilyIPv6,
		)
		prefixes := tunNAT64Prefixes(logger, true, discovery)

		assert.True(t, translator.Active())
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}, prefixes)
		assert.Equal(t, 1, lookups)
		assert.Equal(t, nat64Line("64:ff9b::/96")+"\n", buf.String())
	})

	// A prefix that TUN mode leaves out is not logged when nothing else
	// uses it.
	t.Run("logs the prefixes TUN mode uses", func(t *testing.T) {
		var buf bytes.Buffer
		calls := 0
		found := mustNAT64Prefixes(t, "fd53:7064::/96", "64:ff9b::/96")
		discovery := countingDiscover(zerolog.New(&buf), &calls, found)

		prefixes := tunNAT64Prefixes(zerolog.Nop(), true, discovery)

		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}, prefixes)
		assert.Equal(t, nat64Line("64:ff9b::/96")+"\n", buf.String())
	})
}
