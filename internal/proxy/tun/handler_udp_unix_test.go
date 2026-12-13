//go:build darwin || freebsd || linux

package tun

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
)

// The UDP handler dials an IPv6 destination with the automatic flow label
// off, set after the control of Bind. flowLabelBinder is declared in
// handler_tcp_unix_test.go.
func TestUDPHandler_Handle_NoAutoFlowLabel(t *testing.T) {
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("listen udp6 [::1]: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	binder := &flowLabelBinder{}
	h := NewUDPHandler(
		zerolog.Nop(),
		desync.NewUDPDesyncer(zerolog.Nop(), nil, nil, nil),
		newPolicy(t, &config.RuntimeConfig{}, config.RuleSets{}),
		binder.BindDialer,
	)
	lConn, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	addr := pc.LocalAddr().(*net.UDPAddr)
	dst := netip.AddrPortFrom(addr.AddrPort().Addr().Unmap(), uint16(addr.Port))

	done := make(chan struct{})
	go func() {
		h.Handle(context.Background(), lConn, dst)
		close(done)
	}()
	go func() { _, _ = peer.Write([]byte("ping")) }()

	require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, _, err = pc.ReadFrom(make([]byte, 16))
	require.NoError(t, err, "the handler must relay the datagram")
	assert.Equal(t, 0, binder.autoFlowLabel(t))

	_ = peer.Close()
	<-done
}
