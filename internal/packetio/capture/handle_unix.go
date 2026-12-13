//go:build darwin || freebsd || linux

package capture

import (
	"errors"

	"golang.org/x/sys/unix"
)

// IsReadTimeout reports whether err is the error ReadPacketData returns
// when the read timeout of a handle from NewHandleWithReadTimeout expires.
func IsReadTimeout(err error) bool {
	return errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK)
}
