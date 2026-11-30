//go:build freebsd && !(amd64 || arm64 || riscv64)

package netif

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAddresses6_Unsupported(t *testing.T) {
	a := Address{Name: "tun0", Local: netip.MustParsePrefix("fd53:7064::1/128")}

	assert.ErrorIs(t, AddAddress(a), errors.ErrUnsupported)
	assert.ErrorIs(t, DeleteAddress(a), errors.ErrUnsupported)
}
