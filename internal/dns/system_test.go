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
		name     string
		families config.IPFamily
		want     string
	}{
		{"ipv4", config.IPFamilyIPv4, "ip4"},
		{"ipv6", config.IPFamilyIPv6, "ip6"},
		{"both", bothFamilies, "ip"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, systemNetwork(queryTypes(tc.families)))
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
		queryTypes(config.IPFamilyIPv4),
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
