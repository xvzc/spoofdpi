package netutil

import (
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wrappedConn embeds a conn, so that SyscallConn is promoted from it.
type wrappedConn struct{ *net.TCPConn }

func TestSetTTL(t *testing.T) {
	ttlOf := func(t *testing.T, conn syscall.Conn) int {
		t.Helper()
		raw, err := conn.SyscallConn()
		require.NoError(t, err)
		ttl, err := RawConnTTL(raw, true)
		require.NoError(t, err)
		return ttl
	}

	t.Run("tcp conn", func(t *testing.T) {
		client, _ := tcpPair(t)
		require.NoError(t, SetTTL(client, true, 7))
		assert.Equal(t, 7, ttlOf(t, client))
	})

	t.Run("conn that embeds a tcp conn", func(t *testing.T) {
		client, _ := tcpPair(t)
		require.NoError(t, SetTTL(wrappedConn{client}, true, 9))
		assert.Equal(t, 9, ttlOf(t, client))
	})

	t.Run("conn without a socket", func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close(); _ = server.Close() }()
		assert.Error(t, SetTTL(client, true, 7))
	})
}

func TestSetRawConnTTL(t *testing.T) {
	conn, err := net.DialUDP(
		"udp4",
		nil,
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9},
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	raw, err := conn.SyscallConn()
	require.NoError(t, err)

	require.NoError(t, SetRawConnTTL(raw, true, 5))
	ttl, err := RawConnTTL(raw, true)
	require.NoError(t, err)
	assert.Equal(t, 5, ttl)
}

func TestTTL(t *testing.T) {
	t.Run("ttl set by SetTTL", func(t *testing.T) {
		client, _ := tcpPair(t)
		require.NoError(t, SetTTL(client, true, 7))
		ttl, err := TTL(client, true)
		require.NoError(t, err)
		assert.Equal(t, 7, ttl)
	})

	t.Run("default ttl of the socket", func(t *testing.T) {
		client, _ := tcpPair(t)
		ttl, err := TTL(client, true)
		require.NoError(t, err)
		assert.Positive(t, ttl)
	})

	t.Run("ipv4 remote with isIPv4 false", func(t *testing.T) {
		client, _ := tcpPair(t)
		require.NoError(t, SetTTL(client, false, 9))
		ttl, err := TTL(wrappedConn{client}, false)
		require.NoError(t, err)
		assert.Equal(t, 9, ttl)
	})

	t.Run("conn without a socket", func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close(); _ = server.Close() }()
		_, err := TTL(client, true)
		assert.Error(t, err)
	})
}

func TestRestoreTTL(t *testing.T) {
	// restoreAfterLowering reads the TTL of conn, lowers it to 1, restores
	// it, and returns the values read before and after.
	restoreAfterLowering := func(t *testing.T, conn net.Conn, isIPv4 bool) (int, int) {
		t.Helper()
		before, err := TTL(conn, isIPv4)
		require.NoError(t, err)
		require.NoError(t, SetTTL(conn, isIPv4, 1))
		lowered, err := TTL(conn, isIPv4)
		require.NoError(t, err)
		require.Equal(t, 1, lowered)
		require.NoError(t, RestoreTTL(conn, isIPv4, before))
		after, err := TTL(conn, isIPv4)
		require.NoError(t, err)
		return before, after
	}

	t.Run("ipv4 default", func(t *testing.T) {
		client, _ := tcpPair(t)
		before, after := restoreAfterLowering(t, client, true)
		assert.Equal(t, before, after)
	})

	t.Run("ipv6 default", func(t *testing.T) {
		ln, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Skipf("no IPv6 loopback: %v", err)
		}
		defer func() { _ = ln.Close() }()
		client, err := net.DialTCP("tcp6", nil, ln.Addr().(*net.TCPAddr))
		require.NoError(t, err)
		defer func() { _ = client.Close() }()

		before, after := restoreAfterLowering(t, client, false)
		t.Logf("hop limit read before lowering: %d", before)
		assert.Equal(t, before, after)
	})

	t.Run("conn without a socket", func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close(); _ = server.Close() }()
		assert.Error(t, RestoreTTL(client, true, 64))
	})
}
