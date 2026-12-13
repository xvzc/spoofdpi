//go:build unix

package netutil

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsErrno(t *testing.T) {
	tcs := []struct {
		name   string
		err    error
		target syscall.Errno
		want   bool
	}{
		{"the errno", syscall.ECONNRESET, syscall.ECONNRESET, true},
		{"a wrapped errno", opErr(syscall.EPIPE), syscall.EPIPE, true},
		{"another errno", opErr(syscall.EPIPE), syscall.ECONNRESET, false},
		{"no errno", errors.New("other"), syscall.ECONNRESET, false},
		{"nil", nil, syscall.ECONNRESET, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsErrno(tc.err, tc.target))
		})
	}
}

func TestSocketErrno(t *testing.T) {
	errno, ok := SocketErrno(
		fmt.Errorf("dial: %w", os.NewSyscallError("socket", syscall.EMFILE)),
	)
	assert.True(t, ok)
	assert.Equal(t, syscall.EMFILE, errno)

	_, ok = SocketErrno(errors.New("other"))
	assert.False(t, ok)
}

func TestIsPortUnreachable(t *testing.T) {
	assert.True(t, IsPortUnreachable(opErr(syscall.ECONNREFUSED)))
	assert.False(t, IsPortUnreachable(opErr(syscall.ECONNRESET)))
	assert.False(t, IsPortUnreachable(errors.New("other")))
	assert.False(t, IsPortUnreachable(nil))
}
