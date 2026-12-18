package netutil

import "syscall"

// IsErrno reports whether err is, or wraps, the socket error target, such
// as syscall.ECONNRESET.
//
// On Windows, it also reports the Windows error that stands for target. The
// syscall package gives Windows its own values for errnos such as
// syscall.ECONNRESET, which no system call returns, and its Errno.Is does
// not match the WSAE errors to them.
func IsErrno(err error, target syscall.Errno) bool {
	return isErrno(err, target)
}

// SocketErrno returns the first errno that err is or wraps.
//
// On Windows, it returns the errno that a Windows error of winsockErrnos
// stands for, such as syscall.ECONNRESET for WSAECONNRESET.
func SocketErrno(err error) (syscall.Errno, bool) {
	return socketErrno(err)
}

// IsPortUnreachable reports whether err is, or wraps, the error a connected
// UDP socket fails with after an ICMP port unreachable came back for a
// datagram it sent.
//
// On unix systems, that is syscall.ECONNREFUSED. On Windows, it is
// WSAECONNRESET, once ReportPortUnreachable has set the socket up. It also
// matches syscall.ECONNREFUSED for portable callers and tests: on Windows
// that is a value Go invents, which no system call returns.
func IsPortUnreachable(err error) bool {
	return isPortUnreachable(err)
}
