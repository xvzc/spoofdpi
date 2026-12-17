package ifinfo

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestKind_String(t *testing.T) {
	assert.Equal(t, "other", Other.String())
	assert.Equal(t, "physical", Physical.String())
	assert.Equal(t, "loopback", Loopback.String())
}
