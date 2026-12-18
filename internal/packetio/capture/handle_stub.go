//go:build !darwin && !freebsd && !linux && !(windows && amd64)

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

// newHandle fails where spoofdpi cannot capture packets.
func newHandle(_ *net.Interface) (Handle, error) {
	return nil, errUnsupported
}

// newHandleWithReadTimeout fails where spoofdpi cannot capture packets.
func newHandleWithReadTimeout(_ *net.Interface, _ time.Duration) (Handle, error) {
	return nil, errUnsupported
}

// isReadTimeout reports false: no handle opens here to time out.
func isReadTimeout(error) bool {
	return false
}
