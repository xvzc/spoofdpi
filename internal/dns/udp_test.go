package dns

import (
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
)

func TestUDPResolver_DialServer(t *testing.T) {
	tcs := []struct {
		name   string
		server string
		want   string
	}{
		{"IPv4 server", "8.8.8.8:53", "[64:ff9b::808:808]:53"},
		{"IPv6 server", "[2001:4860:4860::8888]:53", "[2001:4860:4860::8888]:53"},
		{"private IPv4 server", "192.168.1.1:53", "192.168.1.1:53"},
		{"not an address", "dns.test:53", "dns.test:53"},
	}
	ur := newUDPResolver(zerolog.Nop(), wellKnownTranslator(t))
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ur.dialServer(tc.server))
		})
	}

	t.Run("nil translator", func(t *testing.T) {
		ur := newUDPResolver(zerolog.Nop(), nil)
		assert.Equal(t, "8.8.8.8:53", ur.dialServer("8.8.8.8:53"))
	})
}
