package route

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLinkKind_String(t *testing.T) {
	assert.Equal(t, "other", LinkOther.String())
	assert.Equal(t, "physical", LinkPhysical.String())
	assert.Equal(t, "loopback", LinkLoopback.String())
}
