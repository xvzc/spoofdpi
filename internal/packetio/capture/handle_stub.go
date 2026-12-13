//go:build !darwin && !freebsd && !linux

package capture

import (
	"fmt"
	"net"
	"runtime"
	"time"
)

// errUnsupported is the error of every handle open here. A variable,
// unlike an error built in the opening functions, does not let static
// analysis conclude that the callers' error checks, written for every
// system, always hold.
var errUnsupported = fmt.Errorf(
	"open capture handle: not supported on %s",
	runtime.GOOS,
)

// NewHandle fails where spoofdpi cannot capture packets.
func NewHandle(_ *net.Interface) (Handle, error) {
	return nil, errUnsupported
}

// NewHandleWithReadTimeout fails where spoofdpi cannot capture packets.
func NewHandleWithReadTimeout(_ *net.Interface, _ time.Duration) (Handle, error) {
	return nil, errUnsupported
}

// IsReadTimeout reports false: no handle opens here to time out.
func IsReadTimeout(error) bool {
	return false
}
