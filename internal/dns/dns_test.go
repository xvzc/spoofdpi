package dns

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

const bothFamilies = config.IPFamilyIPv4 | config.IPFamilyIPv6

func parseAddrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// wellKnownTranslator returns a Translator for 64:ff9b::/96.
func wellKnownTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}

// loopbackTranslator returns a Translator for ::/96, which turns 0.0.0.1
// into ::1, so that tests can reach a "NAT64 address" on loopback.
func loopbackTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}
