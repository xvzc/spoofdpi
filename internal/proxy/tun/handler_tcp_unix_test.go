//go:build darwin || freebsd || linux

package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/proxy"
	"golang.org/x/sys/unix"
)

// flowLabelBinder binds each dial with a control that turns
// IPV6_AUTOFLOWLABEL on, as a kernel default may, and keeps the socket of
// the dial, so a test can read the option the socket ends up with.
type flowLabelBinder struct {
	mu   sync.Mutex
	sock syscall.RawConn
}

func (s *flowLabelBinder) BindDialer(d *net.Dialer, _ string, _ net.IP) error {
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(
				int(fd),
				unix.IPPROTO_IPV6,
				unix.IPV6_AUTOFLOWLABEL,
				1,
			)
		})
		s.mu.Lock()
		s.sock = c
		s.mu.Unlock()
		return errors.Join(err, sockErr)
	}
	return nil
}

// autoFlowLabel returns IPV6_AUTOFLOWLABEL of the socket of the dial.
func (s *flowLabelBinder) autoFlowLabel(t *testing.T) int {
	t.Helper()
	s.mu.Lock()
	sock := s.sock
	s.mu.Unlock()
	require.NotNil(t, sock, "the dial must run the control of Bind")
	var v int
	var sockErr error
	require.NoError(t, sock.Control(func(fd uintptr) {
		v, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_AUTOFLOWLABEL)
	}))
	require.NoError(t, sockErr)
	return v
}

// The TCP handler dials an IPv6 destination with the automatic flow label
// off, set after the control of Bind.
func TestTCPHandler_Handle_NoAutoFlowLabel(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("listen tcp6 [::1]: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	binder := &flowLabelBinder{}
	h := NewTCPHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
		proxy.NewTLSAlertWatcher(),
		newPolicy(t, &config.RuntimeConfig{}, config.RuleSets{}),
		binder.BindDialer,
	)
	lConn, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	addr := ln.Addr().(*net.TCPAddr)
	dst := netip.AddrPortFrom(addr.AddrPort().Addr().Unmap(), uint16(addr.Port))

	rConn, err := h.Dial(context.Background(), dst)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		h.Handle(context.Background(), lConn, rConn, dst)
		close(done)
	}()
	go func() { _, _ = peer.Write([]byte("ping")) }()

	select {
	case conn := <-accepted:
		t.Cleanup(func() { _ = conn.Close() })
	case <-time.After(5 * time.Second):
		t.Fatal("the handler did not dial the destination")
	}
	assert.Equal(t, 0, binder.autoFlowLabel(t))

	_ = peer.Close()
	<-done
}
