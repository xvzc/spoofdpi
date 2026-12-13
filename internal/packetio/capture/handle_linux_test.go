//go:build linux

package capture

import (
	"net"
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// AF_PACKET frames on lo carry a fake Ethernet header, though lo has no
// hardware address.
func TestLinuxHandleLinkType_Loopback(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	require.NoError(t, err)

	h := &LinuxHandle{fd: -1, ifIndex: lo.Index, buf: nil}
	assert.Equal(t, layers.LinkTypeEthernet, h.LinkType())
}
