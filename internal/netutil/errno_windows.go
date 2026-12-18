package netutil

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

// winsockErrnos maps the errnos spoofdpi classifies socket errors by to
// the errors Windows sockets fail with in their place. The syscall package
// gives Windows its own values for errnos such as syscall.ECONNRESET, which
// no system call returns, and its Errno.Is does not match the WSAE errors
// to them.
var winsockErrnos = map[syscall.Errno][]syscall.Errno{
	// Overlapped I/O on a reset connection can also fail with
	// ERROR_NETNAME_DELETED; internal/poll treats it as a reset too.
	syscall.ECONNRESET:   {windows.WSAECONNRESET, windows.ERROR_NETNAME_DELETED},
	syscall.ECONNREFUSED: {windows.WSAECONNREFUSED},
	syscall.EHOSTUNREACH: {windows.WSAEHOSTUNREACH},
	syscall.ENETUNREACH:  {windows.WSAENETUNREACH},
	// A send on a connection the stack has dropped fails with
	// WSAECONNABORTED where unix systems return EPIPE. Windows also returns
	// it when its own stack gives up on a connection, after retransmissions
	// or keepalives go unanswered, which unix systems report as ETIMEDOUT,
	// so the verdicts of measure and livetest may need to tell the two apart.
	syscall.EPIPE:         {windows.WSAECONNABORTED},
	syscall.EACCES:        {windows.WSAEACCES},
	syscall.EMSGSIZE:      {windows.WSAEMSGSIZE},
	syscall.EMFILE:        {windows.WSAEMFILE},
	syscall.ENOBUFS:       {windows.WSAENOBUFS},
	syscall.EADDRNOTAVAIL: {windows.WSAEADDRNOTAVAIL},
	syscall.EADDRINUSE:    {windows.WSAEADDRINUSE},
}

func isErrno(err error, target syscall.Errno) bool {
	if errors.Is(err, target) {
		return true
	}
	for _, winErrno := range winsockErrnos[target] {
		if errors.Is(err, winErrno) {
			return true
		}
	}
	return false
}

func socketErrno(err error) (syscall.Errno, bool) {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return 0, false
	}
	for portable, winErrnos := range winsockErrnos {
		for _, winErrno := range winErrnos {
			if errno == winErrno {
				return portable, true
			}
		}
	}
	return errno, true
}

func isPortUnreachable(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, syscall.ECONNREFUSED)
}
