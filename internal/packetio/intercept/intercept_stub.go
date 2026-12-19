//go:build !linux

package intercept

import "syscall"

// openPump fails: the system has no pump.
func openPump(Options) (pump, error) {
	return nil, ErrUnsupported
}

// senderControl returns nil: no pump would read the mark.
func senderControl(uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}
