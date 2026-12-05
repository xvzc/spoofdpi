//go:build freebsd && !(amd64 || arm64 || riscv64)

package netif

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAddrs6_Unsupported(t *testing.T) {
	local := netip.MustParsePrefix("fd53:7064::1/128")

	assert.ErrorIs(t, AddAddr6("tun0", local), errors.ErrUnsupported)
	assert.ErrorIs(t, DelAddr6("tun0", local.Addr()), errors.ErrUnsupported)
}
