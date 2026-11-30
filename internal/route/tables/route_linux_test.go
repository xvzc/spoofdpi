package tables

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// TestRouteScopes_MatchOS checks the route scopes against the Linux
// definitions.
func TestRouteScopes_MatchOS(t *testing.T) {
	assert.Equal(t, unix.RT_SCOPE_UNIVERSE, int(RouteScopeUniverse))
	assert.Equal(t, unix.RT_SCOPE_LINK, int(RouteScopeLink))
}
