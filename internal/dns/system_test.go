package dns

import (
	"context"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestSystemNetwork(t *testing.T) {
	tcs := []struct {
		qtype config.DNSQueryType
		want  string
	}{
		{config.DNSQueryIPv4, "ip4"},
		{config.DNSQueryIPv6, "ip6"},
		{config.DNSQueryAll, "ip"},
	}
	for _, tc := range tcs {
		t.Run(tc.qtype.String(), func(t *testing.T) {
			assert.Equal(t, tc.want, systemNetwork(parseQueryTypes(tc.qtype)))
		})
	}
	assert.Equal(t, "ip", systemNetwork([]uint16{dns.TypeA, dns.TypeAAAA}))
}

// The system resolver returns IPv4 addresses unmapped, like the others.
func TestSystemResolver_Localhost(t *testing.T) {
	sr := newSystemResolver(zerolog.Nop())
	addrs, ttl, err := sr.resolve(
		context.Background(),
		"",
		"localhost",
		parseQueryTypes(config.DNSQueryIPv4),
	)
	if err != nil {
		t.Skipf("localhost does not resolve here: %v", err)
	}
	assert.Zero(t, ttl)
	require.NotEmpty(t, addrs)
	for _, a := range addrs {
		assert.True(t, a.Is4(), a.String())
	}
}
