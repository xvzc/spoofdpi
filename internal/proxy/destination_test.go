package proxy

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// ResolveDestination gives what HostResolver.Resolve gives.
func TestResolveDestination(t *testing.T) {
	t.Run("name", func(t *testing.T) {
		nameRule := selectionRule("name rule", 10, []string{"a.test"}, nil)
		resolver := &fakeResolver{addrs: ips("192.0.2.1")}

		res, err := ResolveDestination(
			context.Background(), zerolog.Nop(), newRuleSet(t, nameRule),
			resolver, nil, &config.RuntimeConfig{}, "a.test",
		)

		require.NoError(t, err)
		require.NotNil(t, res.Matched)
		assert.Equal(t, "name rule", res.Matched.Name)
		assert.Same(t, &res.Matched.Config, res.Config)
		assert.Equal(t, ips("192.0.2.1"), res.Addrs)
		assert.True(t, res.IsName)
	})

	t.Run("literal without a rule", func(t *testing.T) {
		base := &config.RuntimeConfig{}

		res, err := ResolveDestination(
			context.Background(), zerolog.Nop(), rule.NewRuleSet(),
			&fakeResolver{}, nil, base, "192.0.2.1",
		)

		require.NoError(t, err)
		assert.Nil(t, res.Matched)
		assert.Same(t, base, res.Config)
		assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, res.Addrs)
		assert.False(t, res.IsName)
	})

	t.Run("error", func(t *testing.T) {
		lookupErr := errors.New("lookup failed")

		res, err := ResolveDestination(
			context.Background(), zerolog.Nop(), rule.NewRuleSet(),
			&fakeResolver{err: lookupErr}, nil, &config.RuntimeConfig{}, "a.test",
		)

		require.ErrorIs(t, err, lookupErr)
		assert.Equal(t, Resolution{}, res)
	})
}
