//go:build !darwin && !freebsd && !linux

package netutil

import "syscall"

// disableAutoFlowLabel does nothing where spoofdpi sends no fake packets.
func disableAutoFlowLabel(string, syscall.RawConn) error { return nil }
