package livetest

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/windows"
)

func TestFakePacketsWarning(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		assert.Empty(t, fakePacketsWarning(), "an Administrator sends fake packets")
		return
	}
	assert.Equal(t,
		"livetest: warning: not running as Administrator; "+
			"spoofdpi may not send fake packets",
		fakePacketsWarning())
}
