//go:build network && (darwin || freebsd)

package capture

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/testutil"
)

// TestBSDHandle_ReadPacketData_RequireRoot captures UDP datagrams sent on
// lo0 with a real BPF device, so it needs root. The datagrams are sent
// before the first read, so one read can return several records.
func TestBSDHandle_ReadPacketData_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)

	lo, err := net.InterfaceByName("lo0")
	require.NoError(t, err)
	h, err := NewHandleWithReadTimeout(lo, 100*time.Millisecond)
	require.NoError(t, err)
	t.Cleanup(h.Close)
	require.Equal(t, layers.LinkTypeNull, h.LinkType())
	prog, err := UDPFilter(h.LinkType(), netutil.NewFamilySet(netutil.FamilyV4))
	require.NoError(t, err)
	require.NoError(t, h.SetBPFRawInstructionFilter(prog))

	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	clientPort := uint16(client.LocalAddr().(*net.UDPAddr).Port)

	const sent = 20
	for i := range sent {
		_, err := fmt.Fprintf(client, "datagram %d", i)
		require.NoError(t, err)
	}
	seen := 0
	for deadline := time.Now().Add(3 * time.Second); seen < sent &&
		time.Now().Before(deadline); {
		data, ci, err := h.ReadPacketData()
		if IsReadTimeout(err) {
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, len(data), ci.CaptureLength)
		assert.Equal(t, lo.Index, ci.InterfaceIndex)
		if loopbackUDPSrcPort(data) == clientPort {
			seen++
		}
	}
	assert.Equal(t, sent, seen, "datagrams captured")
}

// loopbackUDPSrcPort returns the source port of data, a DLT_NULL frame,
// or 0 if it is no UDP datagram. It does not use ParseUDP, which drops a
// packet from an address to itself, as every datagram on 127.0.0.1 is.
func loopbackUDPSrcPort(data []byte) uint16 {
	p := gopacket.NewPacket(data, layers.LinkTypeNull, gopacket.Default)
	udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if !ok {
		return 0
	}
	return uint16(udp.SrcPort)
}
