//go:build freebsd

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
	"golang.org/x/sys/unix"
)

func TestSetFIBError(t *testing.T) {
	err := setFIBError(3, unix.EINVAL)
	assert.ErrorIs(t, err, unix.EINVAL)
	assert.ErrorContains(t, err, "failed to set SO_SETFIB to 3")
	assert.ErrorContains(t, err,
		"FIB 3 may not exist: raise net.fibs to at least 4, "+
			"inside the jail when spoofdpi runs in a VNET jail")
	assert.NotContains(t, err.Error(), "(")

	err = setFIBError(3, unix.EPERM)
	assert.ErrorIs(t, err, unix.EPERM)
	assert.EqualError(t, err, "failed to set SO_SETFIB to 3: "+unix.EPERM.Error())
}

func TestControl_FreeBSD(t *testing.T) {
	rt := &egress.Egress{Iface: net.Interface{Index: 1, Name: "em0"}}
	assert.Nil(t, Control(rt, 0), "no FIB, nothing to pin to")
	assert.Nil(t, Control(rt, -1))
	assert.NotNil(t, Control(rt, 2))
	assert.NotNil(t, Control(nil, 2), "only the FIB matters")
}

func TestBindDialer_FreeBSD(t *testing.T) {
	egress4 := &egress.Egress{
		Family: netutil.FamilyV4,
		Iface:  net.Interface{Index: 999, Name: "em999"},
	}
	egress6 := &egress.Egress{
		Family: netutil.FamilyV6,
		Iface:  net.Interface{Index: 998, Name: "em998"},
	}

	t.Run("ipv6", func(t *testing.T) {
		n := &Binder{egress4: egress4, egress6: egress6, fibID: 2}
		var d net.Dialer
		require.NoError(t, n.BindDialer(&d, "tcp", net.ParseIP("2001:db8::1")))
		assert.Nil(t, d.LocalAddr, "the kernel picks the source address")
		assert.NotNil(t, d.Control)
	})

	t.Run("no ipv6 egress", func(t *testing.T) {
		n := &Binder{egress4: egress4, fibID: 2}
		var d net.Dialer
		err := n.BindDialer(&d, "tcp", net.ParseIP("2001:db8::1"))
		require.EqualError(t, err, "no ipv6 egress for target 2001:db8::1")
		assert.Nil(t, d.Control)
	})
}

// TestControlLive_IPv6 opens an IPv6 socket with Control and
// checks that its SO_SETFIB, read back, is the FIB: the FIB pins IPv6
// sockets as it pins IPv4 ones.
func TestControlLive_IPv6(t *testing.T) {
	fibs, err := unix.SysctlUint32("net.fibs")
	require.NoError(t, err)
	if fibs < 2 {
		t.Skip("the kernel has one FIB (net.fibs)")
	}
	fib := int(fibs) - 1
	control := Control(nil, fib)
	require.NotNil(t, control)

	lc := net.ListenConfig{Control: control}
	conn, err := lc.ListenPacket(context.Background(), "udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 on lo0: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	raw, err := conn.(syscall.Conn).SyscallConn()
	require.NoError(t, err)
	var got int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		got, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SETFIB)
	}))
	require.NoError(t, sockErr)
	assert.Equal(t, fib, got, "SO_SETFIB of the socket")
}
