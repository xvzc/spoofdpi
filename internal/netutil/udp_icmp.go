package netutil

import (
	"net"
	"syscall"
)

// maxICMPErrors bounds how many ICMP-induced errors in a row a
// ICMPTolerantConn skips before returning one, so that a socket that keeps
// failing cannot spin forever.
const maxICMPErrors = 64

// isICMPError reports whether err is an error a connected UDP socket
// reports after receiving an ICMP message for an earlier datagram.
func isICMPError(err error) bool {
	return IsErrno(err, syscall.ECONNREFUSED) ||
		IsErrno(err, syscall.EHOSTUNREACH) ||
		IsErrno(err, syscall.ENETUNREACH)
}

// ReportPortUnreachable makes conn, a connected UDP socket, fail a read or
// write with an error for which IsPortUnreachable is true after an ICMP
// port unreachable came back for a datagram it sent. Unix systems do that
// by default; Go turns it off on Windows when it connects the socket, so
// a net.Dialer's Control cannot turn it back on.
func ReportPortUnreachable(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = enableUDPConnReset(fd)
	}); err != nil {
		return err
	}
	return sockErr
}

// ICMPTolerantConn wraps a connected UDP socket and skips the errors it
// reports for ICMP messages.
//
// Fake packets are sent on the same flow as the real datagrams but with a
// low TTL, so routers answer them with ICMP Time Exceeded. Some systems
// (macOS among them) report that to the socket as "no route to host" on
// the next read or write, which would otherwise end a healthy flow. UDP
// flows end on their idle timeout anyway, so skipping these errors loses
// nothing but an early close.
type ICMPTolerantConn struct {
	net.Conn
}

// NewICMPTolerantConn wraps conn, a connected UDP socket.
func NewICMPTolerantConn(conn net.Conn) *ICMPTolerantConn {
	return &ICMPTolerantConn{Conn: conn}
}

func (c *ICMPTolerantConn) Read(b []byte) (int, error) {
	for i := 0; ; i++ {
		n, err := c.Conn.Read(b)
		if err == nil || !isICMPError(err) || i >= maxICMPErrors {
			return n, err
		}
	}
}

func (c *ICMPTolerantConn) Write(b []byte) (int, error) {
	for i := 0; ; i++ {
		// A pending ICMP error is returned instead of sending; retry so the
		// datagram still goes out.
		n, err := c.Conn.Write(b)
		if err == nil || !isICMPError(err) || i >= maxICMPErrors {
			return n, err
		}
	}
}
