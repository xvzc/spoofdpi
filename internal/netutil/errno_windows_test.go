package netutil

import (
	"errors"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/windows"
)

func TestIsErrno(t *testing.T) {
	tcs := []struct {
		name   string
		err    error
		target syscall.Errno
		want   bool
	}{
		{"the errno", syscall.ECONNRESET, syscall.ECONNRESET, true},
		{"a wrapped winsock error", opErr(windows.WSAECONNRESET), syscall.ECONNRESET, true},
		{
			"a reset of overlapped I/O",
			opErr(windows.ERROR_NETNAME_DELETED),
			syscall.ECONNRESET,
			true,
		},
		{"an aborted connection", opErr(windows.WSAECONNABORTED), syscall.EPIPE, true},
		{"refused", opErr(windows.WSAECONNREFUSED), syscall.ECONNREFUSED, true},
		{
			"another winsock error",
			opErr(windows.WSAECONNREFUSED),
			syscall.ECONNRESET,
			false,
		},
		{
			"an errno without a winsock error",
			opErr(windows.WSAEINVAL),
			syscall.ENFILE,
			false,
		},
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
	tcs := []struct {
		name   string
		err    error
		want   syscall.Errno
		wantOK bool
	}{
		{"a winsock error", opErr(windows.WSAEMFILE), syscall.EMFILE, true},
		{"a reset", opErr(windows.WSAECONNRESET), syscall.ECONNRESET, true},
		{"another errno", opErr(windows.WSAEINVAL), windows.WSAEINVAL, true},
		{"no errno", errors.New("other"), 0, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := SocketErrno(tc.err)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestIsPortUnreachable(t *testing.T) {
	assert.True(t, IsPortUnreachable(opErr(windows.WSAECONNRESET)))
	assert.True(t, IsPortUnreachable(opErr(syscall.ECONNREFUSED)))
	assert.False(t, IsPortUnreachable(opErr(windows.ERROR_NETNAME_DELETED)))
	assert.False(t, IsPortUnreachable(errors.New("other")))
	assert.False(t, IsPortUnreachable(nil))
}
