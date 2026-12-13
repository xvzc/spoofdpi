//go:build !darwin && !freebsd && !linux

package capture

import (
	"fmt"
	"net"
	"runtime"
	"time"
)

// NewHandle fails where spoofdpi cannot capture packets.
func NewHandle(_ *net.Interface) (Handle, error) {
	return nil, fmt.Errorf("open capture handle: not supported on %s", runtime.GOOS)
}

// NewHandleWithReadTimeout fails where spoofdpi cannot capture packets.
func NewHandleWithReadTimeout(_ *net.Interface, _ time.Duration) (Handle, error) {
	return nil, fmt.Errorf("open capture handle: not supported on %s", runtime.GOOS)
}

// IsReadTimeout reports false: no handle opens here to time out.
func IsReadTimeout(error) bool {
	return false
}
