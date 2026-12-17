package netutil

import (
	"bytes"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dialLoopbackUDP returns a UDP socket connected to a local listener.
func dialLoopbackUDP(t *testing.T) net.Conn {
	t.Helper()

	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	conn, err := net.DialUDP("udp", nil, ln.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	return conn
}

func TestIdleTimeoutConn_SetTimeout(t *testing.T) {
	t.Run("shorter timeout expires sooner", func(t *testing.T) {
		conn := NewIdleTimeoutConn(dialLoopbackUDP(t), time.Hour)
		conn.SetTimeout(50 * time.Millisecond)

		assert.Equal(t, 50*time.Millisecond, conn.Timeout())
		_, err := conn.Read(make([]byte, 1))
		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
		assert.True(t, conn.IsExpired(time.Now()))
	})

	t.Run("longer timeout restarts the idle period", func(t *testing.T) {
		conn := NewIdleTimeoutConn(dialLoopbackUDP(t), 50*time.Millisecond)
		conn.SetTimeout(time.Hour)

		time.Sleep(100 * time.Millisecond)
		assert.False(t, conn.IsExpired(time.Now()))
	})

	t.Run("zero timeout never expires", func(t *testing.T) {
		conn := NewIdleTimeoutConn(dialLoopbackUDP(t), 50*time.Millisecond)
		conn.SetTimeout(0)

		time.Sleep(100 * time.Millisecond)
		assert.False(t, conn.IsExpired(time.Now()))
		_, err := conn.Write([]byte{0})
		assert.NoError(t, err)
	})

	t.Run("expired connection stays expired", func(t *testing.T) {
		conn := NewIdleTimeoutConn(dialLoopbackUDP(t), 50*time.Millisecond)

		time.Sleep(100 * time.Millisecond)
		conn.SetTimeout(time.Hour)

		assert.True(t, conn.IsExpired(time.Now()))
	})

	t.Run("unblocks a pending read", func(t *testing.T) {
		conn := NewIdleTimeoutConn(dialLoopbackUDP(t), time.Hour)

		readErr := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 1))
			readErr <- err
		}()

		// Let the read block before the deadline moves.
		time.Sleep(50 * time.Millisecond)
		conn.SetTimeout(50 * time.Millisecond)

		select {
		case err := <-readErr:
			assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
		case <-time.After(5 * time.Second):
			t.Fatal("read outlived the shorter timeout")
		}
	})
}

func TestBufferedConn_WriteBufferedTo(t *testing.T) {
	t.Run("writes the buffered bytes and reads no more", func(t *testing.T) {
		upstream, conn := net.Pipe()
		defer func() { _ = upstream.Close() }()
		b := NewBufferedConn(conn)
		go func() {
			_, _ = upstream.Write([]byte("hello"))
			_, _ = upstream.Write([]byte("world"))
		}()
		_, err := b.Peek(1)
		require.NoError(t, err)

		var w bytes.Buffer
		n, err := b.writeBufferedTo(&w)
		require.NoError(t, err)
		assert.Equal(t, 5, n)
		assert.Equal(t, "hello", w.String())
		assert.Zero(t, b.r.Buffered())

		rest := make([]byte, 5)
		_, err = io.ReadFull(conn, rest)
		require.NoError(t, err)
		assert.Equal(t, "world", string(rest), "the conn goes on after them")
	})

	t.Run("nothing buffered writes nothing", func(t *testing.T) {
		_, conn := net.Pipe()
		var w bytes.Buffer
		n, err := NewBufferedConn(conn).writeBufferedTo(&w)
		assert.NoError(t, err)
		assert.Zero(t, n)
		assert.Zero(t, w.Len())
	})

	t.Run("a short write keeps the rest buffered", func(t *testing.T) {
		upstream, conn := net.Pipe()
		defer func() { _ = upstream.Close() }()
		b := NewBufferedConn(conn)
		go func() { _, _ = upstream.Write([]byte("hello")) }()
		_, err := b.Peek(5)
		require.NoError(t, err)

		n, err := b.writeBufferedTo(&shortWriter{max: 2})
		assert.ErrorIs(t, err, io.ErrShortWrite)
		assert.Equal(t, 2, n)
		rest, err := b.Peek(3)
		require.NoError(t, err)
		assert.Equal(t, "llo", string(rest))
	})
}

// shortWriter takes at most max bytes of each write, without an error.
type shortWriter struct{ max int }

func (w *shortWriter) Write(p []byte) (int, error) { return min(len(p), w.max), nil }
