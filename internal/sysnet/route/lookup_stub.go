//go:build !darwin && !freebsd && !linux && !windows

package route

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
)

func routeTo(dst netip.Addr) (kernelRoute, error) {
	return kernelRoute{}, fmt.Errorf(
		"route lookup %s: not supported on %s", dst, runtime.GOOS,
	)
}

func routePrefixTo(dst netip.Addr) (netip.Prefix, error) {
	return netip.Prefix{}, fmt.Errorf(
		"route lookup %s: not supported on %s", dst, runtime.GOOS,
	)
}

func lookupDefaultV4() (*Path, error) {
	return nil, errors.ErrUnsupported
}
