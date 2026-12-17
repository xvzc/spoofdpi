//go:build !darwin && !freebsd && !linux

package ifinfo

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLookup_Stub(t *testing.T) {
	link, err := Lookup(3)
	require.NoError(t, err)
	assert.Equal(t, 3, link.Index)
	assert.Equal(t, Other, link.Kind)
}
