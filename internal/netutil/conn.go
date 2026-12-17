package netutil

import (
	"bufio"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// BufferedConn wraps a net.Conn with a bufio.Reader to support peeking.
type BufferedConn struct {
	r *bufio.Reader
	net.Conn
}

func NewBufferedConn(c net.Conn) *BufferedConn {
	return &BufferedConn{
		r:    bufio.NewReader(c),
		Conn: c,
	}
}

func (b *BufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *BufferedConn) Peek(n int) ([]byte, error) {
	return b.r.Peek(n)
}

// Reader returns the reader that b reads through. A parser that needs a
// *bufio.Reader reads with it, so that the bytes it reads ahead are still
// read from b.
func (b *BufferedConn) Reader() *bufio.Reader {
	return b.r
}

// writeBufferedTo writes the bytes that b's reader holds to w, and drops
// those that w took from the reader. It does not read from the conn, so
// after it returns without an error, the next byte of b is the next byte
// of the conn it wraps.
func (b *BufferedConn) writeBufferedTo(w io.Writer) (int, error) {
	buffered := b.r.Buffered()
	if buffered == 0 {
		return 0, nil
	}
	// Peek of no more than Buffered bytes neither reads nor fails.
	p, _ := b.r.Peek(buffered)
	n, err := w.Write(p)
	_, _ = b.r.Discard(n)
	if err == nil && n < buffered {
		err = io.ErrShortWrite
	}
	return n, err
}

// IdleTimeoutConn wraps a net.Conn to extend the deadline on every Read/Write call.
// This is useful for sessions which should stay alive as long as there is activity.
type IdleTimeoutConn struct {
	net.Conn

	timeout   int64 // time.Duration atomic
	expiredAt int64 // UnixNano atomic

	// deadlineMu serializes deadline updates, so an extension computed
	// with an old timeout can't overwrite the deadline SetTimeout set.
	deadlineMu sync.Mutex
}

// NewIdleTimeoutConn wraps a net.Conn and securely initializes its internal atomic deadlines.
func NewIdleTimeoutConn(conn net.Conn, timeout time.Duration) *IdleTimeoutConn {
	c := &IdleTimeoutConn{
		Conn:    conn,
		timeout: int64(timeout),
	}

	if timeout > 0 {
		c.setDeadline(time.Now().Add(timeout))
	}

	return c
}

func (c *IdleTimeoutConn) Read(b []byte) (int, error) {
	c.ExtendDeadline()
	return c.Conn.Read(b)
}

func (c *IdleTimeoutConn) Write(b []byte) (int, error) {
	c.ExtendDeadline()
	return c.Conn.Write(b)
}

// Timeout returns the idle timeout; 0 means the connection never expires.
func (c *IdleTimeoutConn) Timeout() time.Duration {
	return time.Duration(atomic.LoadInt64(&c.timeout))
}

// SetTimeout changes the idle timeout. When it changes, the idle period
// restarts with the new timeout, which later reads and writes extend; an
// already expired connection is left expired.
func (c *IdleTimeoutConn) SetTimeout(timeout time.Duration) {
	if c.Timeout() == timeout {
		// Unchanged: skip the lock and deadline syscalls on the hot path.
		return
	}

	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()

	now := time.Now()
	if c.IsExpired(now) {
		return
	}

	atomic.StoreInt64(&c.timeout, int64(timeout))
	if timeout > 0 {
		c.setDeadline(now.Add(timeout))
	} else {
		c.setDeadline(time.Time{})
	}
}

// ExtendDeadline attempts to extend the connection's deadline.
// Returns false if the connection was already expired.
func (c *IdleTimeoutConn) ExtendDeadline() bool {
	now := time.Now()
	nowUnix := now.UnixNano()

	// 1. Check if already expired (Thread-safe atomic read)
	expUnix := atomic.LoadInt64(&c.expiredAt)
	if expUnix != 0 && nowUnix > expUnix {
		return false
	}

	// 2. Throttle SetDeadline overhead (System Call)
	// Extends only if remaining time is under 70% of timeout
	timeout := c.Timeout()
	if timeout > 0 {
		if expUnix == 0 || (expUnix-nowUnix) < (timeout.Nanoseconds()*7/10) {
			c.deadlineMu.Lock()
			// SetTimeout may have changed the timeout since it was loaded.
			if timeout = c.Timeout(); timeout > 0 {
				c.setDeadline(now.Add(timeout))
			}
			c.deadlineMu.Unlock()
		}
	}

	return true
}

// setDeadline sets the expiry and the read and write deadlines to t; the
// zero t means no expiry.
func (c *IdleTimeoutConn) setDeadline(t time.Time) {
	var expUnix int64
	if !t.IsZero() {
		expUnix = t.UnixNano()
	}
	atomic.StoreInt64(&c.expiredAt, expUnix)
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
}

// IsExpired safely checks if the connection has surpassed its calculated expiration time.
func (c *IdleTimeoutConn) IsExpired(now time.Time) bool {
	expUnix := atomic.LoadInt64(&c.expiredAt)
	return expUnix != 0 && now.UnixNano() > expUnix
}
