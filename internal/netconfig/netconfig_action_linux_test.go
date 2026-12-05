//go:build linux

package netconfig

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTUNFlagsPersistent(t *testing.T) {
	persistent, err := tunFlagsPersistent("0x1002\n")
	require.NoError(t, err)
	assert.False(t, persistent)

	persistent, err = tunFlagsPersistent("0x1802\n")
	require.NoError(t, err)
	assert.True(t, persistent)

	_, err = tunFlagsPersistent("garbage")
	assert.Error(t, err)
}
