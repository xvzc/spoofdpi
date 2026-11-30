//go:build darwin || freebsd

package rtsock

import (
	"errors"
	"fmt"
	"os"
	"time"

	xroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// The rtm names in this file follow the routing socket API, route(4): a
// request or reply is a routing message (struct rt_msghdr) whose type is
// an RTM_* constant. Get sends RTM_GET, which asks the kernel for its
// route to an address, as `route -n get` does.

// ErrNotFound is returned by Get when the kernel has no matching route.
var ErrNotFound = errors.New("not in table")

// rtmReplyTimeout bounds the wait for the kernel's reply to RTM_GET.
const rtmReplyTimeout = 2 * time.Second

// Get sends one RTM_GET request with flags and addrs over a routing
// socket of addressFamily and returns the kernel's reply to it. The
// whole exchange is bounded by rtmReplyTimeout.
func Get(addressFamily, flags int, addrs []xroute.Addr) (*xroute.RouteMessage, error) {
	deadline := time.Now().Add(rtmReplyTimeout)
	// The protocol addressFamily limits the messages the socket receives
	// to that family; the reply is of it too.
	fd, err := Socket(addressFamily)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	defer func() { _ = unix.Close(fd) }()

	pid, seq := os.Getpid(), NextSequence()
	req := &xroute.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    unix.RTM_GET,
		Flags:   flags,
		ID:      uintptr(pid),
		Seq:     seq,
		Addrs:   addrs,
	}
	b, err := req.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal RTM_GET: %w", err)
	}
	// The kernel reports a failed request as the error of the write. The
	// reply's rtm_errno is not used: x/net/route reads RouteMessage.Err
	// from the wrong offset.
	if _, err := unix.Write(fd, b); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil, ErrNotFound
		}
		return nil, os.NewSyscallError("write", err)
	}

	buf := make([]byte, os.Getpagesize())
	var parseErr error
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, rtmTimeoutError(parseErr)
		}
		// SO_RCVTIMEO bounds one read only, so it is set to what is left
		// of the deadline before each. A zero timeout would mean none.
		tv := unix.NsecToTimeval(max(remaining, time.Millisecond).Nanoseconds())
		err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		if err != nil {
			return nil, os.NewSyscallError("setsockopt", err)
		}

		n, err := unix.Read(fd, buf)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EAGAIN):
			return nil, rtmTimeoutError(parseErr)
		case err != nil:
			return nil, os.NewSyscallError("read", err)
		}
		// The socket also carries the other routing messages of the
		// system. One that does not parse is skipped, and its error is
		// reported if the reply never comes.
		msgs, err := xroute.ParseRIB(xroute.RIBTypeRoute, buf[:n])
		if err != nil {
			parseErr = err
			continue
		}
		if m := MatchReply(msgs, pid, seq); m != nil {
			return m, nil
		}
	}
}

// rtmTimeoutError returns the error for an RTM_GET reply that did not come
// in time. parseErr is the last message that failed to parse, if any.
func rtmTimeoutError(parseErr error) error {
	err := fmt.Errorf(
		"no RTM_GET reply from the routing socket within %s",
		rtmReplyTimeout,
	)
	if parseErr != nil {
		return fmt.Errorf("%w (last unparsable message: %w)", err, parseErr)
	}
	return err
}

// MatchReply returns the reply to the RTM_GET request of pid and seq
// among msgs, or nil if there is none.
func MatchReply(msgs []xroute.Message, pid, seq int) *xroute.RouteMessage {
	for _, msg := range msgs {
		m, ok := msg.(*xroute.RouteMessage)
		if ok && m.Type == unix.RTM_GET && m.ID == uintptr(pid) && m.Seq == seq {
			return m
		}
	}
	return nil
}
