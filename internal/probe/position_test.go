package probe

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestPositionWait(t *testing.T) {
	assert.Equal(t, minPositionWait, positionWait(time.Millisecond, 2*time.Second))
	assert.Equal(
		t,
		1200*time.Millisecond,
		positionWait(250*time.Millisecond, 2*time.Second),
	)
	assert.Equal(t, 2*time.Second, positionWait(time.Second, 2*time.Second))
	assert.Equal(
		t,
		300*time.Millisecond,
		positionWait(time.Millisecond, 300*time.Millisecond),
	)
}
