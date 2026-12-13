//go:build unix

package livetest

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFakePacketsWarning(t *testing.T) {
	if os.Geteuid() == 0 {
		assert.Empty(t, fakePacketsWarning(), "root sends fake packets")
		return
	}
	assert.Equal(t,
		"livetest: warning: not running as root; spoofdpi may not send fake packets",
		fakePacketsWarning())
}
