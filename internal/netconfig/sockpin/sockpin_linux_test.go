//go:build linux

package sockpin

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/egress"
	"github.com/xvzc/spoofdpi/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestControl_Linux(t *testing.T) {
	assert.Nil(t, Control(nil, 0))
	assert.Nil(t, Control(&egress.Egress{}, 0))
	rt := &egress.Egress{Iface: net.Interface{Index: 2, Name: "eth0"}}
	assert.NotNil(t, Control(rt, 0))
}

func TestBindDialer_Linux(t *testing.T) {
	egress4 := &egress.Egress{
		Family: netutil.FamilyV4,
		Iface:  net.Interface{Index: 999, Name: "eth999"},
	}
	egress6 := &egress.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 998, Name: "eth998"},
	}

	t.Run("ipv6", func(t *testing.T) {
		n := &Binder{egress4: egress4, egress6: egress6}
		var d net.Dialer
		require.NoError(t, n.BindDialer(&d, "tcp", net.ParseIP("2001:db8::1")))
		assert.Nil(t, d.LocalAddr, "the kernel picks the source address")
		assert.NotNil(t, d.Control)
	})

	t.Run("no ipv6 egress", func(t *testing.T) {
		n := &Binder{egress4: egress4}
		var d net.Dialer
		err := n.BindDialer(&d, "tcp", net.ParseIP("2001:db8::1"))
		require.EqualError(t, err, "no ipv6 egress for target 2001:db8::1")
		assert.Nil(t, d.Control)
	})
}

// TestControlLive_Mark_RequireRoot opens a socket with Control
// pinned to lo and checks that its SO_MARK, read back, is Fwmark, the
// mark that lets TUN mode's own sockets pass its capture rule.
func TestControlLive_Mark_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	lo, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	control := Control(&egress.Egress{Iface: *lo}, 0)
	require.NotNil(t, control)

	lc := net.ListenConfig{Control: control}
	conn, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	sc, ok := conn.(syscall.Conn)
	require.True(t, ok)
	raw, err := sc.SyscallConn()
	require.NoError(t, err)
	var mark int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		mark, sockErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK)
	}))
	require.NoError(t, sockErr)
	assert.Equal(t, Fwmark, mark, "SO_MARK of the socket")
}

// TestControlLive_IPv6_RequireRoot opens an IPv6 socket with
// Control pinned to lo and checks that its SO_BINDTODEVICE and
// SO_MARK, read back, are lo and Fwmark.
func TestControlLive_IPv6_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	lo, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	control := Control(&egress.Egress{Family: netutil.FamilyV6, Iface: *lo}, 0)
	require.NotNil(t, control)

	lc := net.ListenConfig{Control: control}
	conn, err := lc.ListenPacket(context.Background(), "udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 on lo: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	raw, err := conn.(syscall.Conn).SyscallConn()
	require.NoError(t, err)
	var device string
	var mark int
	var devErr, markErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		device, devErr = unix.GetsockoptString(
			int(fd),
			unix.SOL_SOCKET,
			unix.SO_BINDTODEVICE,
		)
		mark, markErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}))
	require.NoError(t, devErr)
	require.NoError(t, markErr)
	assert.Equal(t, "lo", device, "SO_BINDTODEVICE of the socket")
	assert.Equal(t, Fwmark, mark, "SO_MARK of the socket")
}
