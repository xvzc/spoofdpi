package netutil

import (
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBlockedIfReset(t *testing.T) {
	reset := &net.OpError{Op: "read", Err: syscall.ECONNRESET}
	other := errors.New("other")

	assert.NoError(t, BlockedIfReset(nil))
	assert.ErrorIs(t, BlockedIfReset([]error{other, reset}), ErrBlocked)
	assert.ErrorIs(t, BlockedIfReset([]error{other, errors.New("x")}), other)
}
