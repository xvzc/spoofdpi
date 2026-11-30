package http

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/rule"
	"github.com/xvzc/spoofdpi/internal/server"
)

// wellKnownTranslator returns a Translator for 64:ff9b::/96.
func wellKnownTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}

// The destination of a request for an IP literal keeps the host and port
// the client sent, while it is dialed at the address and with the zone
// that server.ResolveDestination gives.
func TestSelectDestination_Literal(t *testing.T) {
	tcs := []struct {
		name       string
		host       string
		translator bool
		wantAddr   string
		wantZone   string
	}{
		{"IPv4 translated", "1.2.3.4", true, "64:ff9b::102:304", ""},
		{"IPv4 unchanged", "1.2.3.4", false, "1.2.3.4", ""},
		{"zoned IPv6", "fe80::1%en0", false, "fe80::1", "en0"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var translator *nat64.Translator
			if tc.translator {
				translator = wellKnownTranslator(t)
			}
			resolver := &fakeResolver{}
			d := &proxyDeps{dests: &server.Destinations{
				Resolver:   resolver,
				Rules:      rule.NewRuleSet(),
				Translator: translator,
				Base:       &config.RuntimeConfig{},
			}}
			target := net.JoinHostPort(strings.ReplaceAll(tc.host, "%", "%25"), "443")
			req, err := proto.ReadHttpRequest(bufio.NewReader(strings.NewReader(
				"CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n",
			)))
			require.NoError(t, err)

			dst, _, _, ok := d.selectDestination(
				context.Background(), zerolog.Nop(), nil, req,
			)

			require.True(t, ok)
			assert.Equal(t, tc.host, dst.Host)
			assert.Equal(t, 443, dst.Port)
			require.Len(t, dst.Addrs, 1)
			assert.Equal(t, tc.wantAddr, dst.Addrs[0].String())
			assert.Equal(t, tc.wantZone, dst.Zone)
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
