//go:build freebsd && !(amd64 || arm64 || riscv64)

package netif

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
)

// addAddress6 fails with errors.ErrUnsupported: the IPv6 address ioctls are
// implemented only for 64-bit FreeBSD.
func addAddress6(name string, local netip.Prefix) error {
	return fmt.Errorf("add address %s to %s: IPv6 addresses on freebsd/%s: %w",
		local, name, runtime.GOARCH, errors.ErrUnsupported)
}

// deleteAddress6 fails with errors.ErrUnsupported: the IPv6 address ioctls are
// implemented only for 64-bit FreeBSD.
func deleteAddress6(name string, addr netip.Addr) error {
	return fmt.Errorf("delete address %s from %s: IPv6 addresses on freebsd/%s: %w",
		addr, name, runtime.GOARCH, errors.ErrUnsupported)
}
