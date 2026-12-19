package intercept

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
	"github.com/rs/zerolog"
	"golang.org/x/sys/unix"
)

// nfqueuePump takes packets off their path through an NFQUEUE queue, fed
// by the nftables table of rules.
type nfqueuePump struct {
	queue    *nfqueue.Nfqueue
	queueNum uint16
	rules    *installedRules
	logger   zerolog.Logger

	// mu makes the calls of fn serial, whatever goroutines the library
	// calls the hook on, and guards fn.
	mu sync.Mutex
	// fn is the function of the active run, nil while none is.
	fn func(data []byte, inbound bool) Verdict

	// failed is closed once failErr holds the error that stopped the
	// library's receive loop.
	failed   chan struct{}
	failErr  error
	failOnce sync.Once
	// closed is closed by close.
	closed    chan struct{}
	closeOnce sync.Once
}

// openPump binds the queue opts.QueueNum, then installs the nftables table
// that feeds it, and closes the queue again if that fails.
func openPump(opts Options) (pump, error) {
	root := os.Geteuid() == 0
	q, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      opts.QueueNum,
		MaxPacketLen: 0xffff,
		MaxQueueLen:  1024,
		Copymode:     nfqueue.NfQnlCopyPacket,
		// Fail-open accepts the packets that do not fit in the queue. The
		// GSO flag stays off, so that the kernel segments a GSO packet
		// before queueing it, and each queued packet is at most one MSS.
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
		WriteTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		return nil, openError(fmt.Sprintf("open nfqueue %d", opts.QueueNum), err, root)
	}
	p := &nfqueuePump{
		queue:    q,
		queueNum: opts.QueueNum,
		logger:   opts.Logger,
		failed:   make(chan struct{}),
		closed:   make(chan struct{}),
	}
	// A queue message that does not fit in the socket buffer is accepted
	// by fail-open; the receive loop need not hear of it.
	if err := q.SetOption(netlink.NoENOBUFS, true); err != nil {
		_ = q.Close()
		return nil, fmt.Errorf("set NETLINK_NO_ENOBUFS on nfqueue: %w", err)
	}
	// The receive loop stops on close, which cancels the context.
	err = q.RegisterWithErrorFunc(context.Background(), p.hook, p.receiveFailed)
	if err != nil {
		_ = q.Close()
		return nil, openError(fmt.Sprintf("bind nfqueue %d", opts.QueueNum), err, root)
	}

	p.rules, err = installRules(buildRuleset(opts), root)
	if err != nil {
		_ = q.Close()
		return nil, err
	}
	return p, nil
}

func (p *nfqueuePump) run(
	ctx context.Context,
	fn func(data []byte, inbound bool) Verdict,
) error {
	// A failure takes precedence over a done ctx, so that every run after
	// it returns it.
	select {
	case <-p.failed:
		return p.failure()
	default:
	}

	p.mu.Lock()
	p.fn = fn
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.fn = nil
		p.mu.Unlock()
	}()

	select {
	case <-ctx.Done():
		return nil
	case <-p.closed:
		return nil
	case <-p.failed:
		return p.failure()
	}
}

// failure returns the error that stopped the receive loop, once failed is
// closed.
func (p *nfqueuePump) failure() error {
	return fmt.Errorf("receive from %s: %w", p, p.failErr)
}

// close deletes the table first, so that no packet is queued any more, and
// then closes the queue.
func (p *nfqueuePump) close() error {
	var err error
	p.closeOnce.Do(func() {
		close(p.closed)
		err = errors.Join(p.rules.remove(), p.queue.Close())
	})
	return err
}

func (p *nfqueuePump) String() string {
	return fmt.Sprintf("nfqueue %d", p.queueNum)
}

// hook decides one queued packet with the fn of the active run, or accepts
// it while no run is active.
func (p *nfqueuePump) hook(a nfqueue.Attribute) int {
	if a.PacketID == nil {
		return 0
	}
	verdict := Accept
	if a.Payload != nil {
		inbound := a.Hook != nil && *a.Hook == unix.NF_INET_LOCAL_IN
		p.mu.Lock()
		if p.fn != nil {
			verdict = p.fn(*a.Payload, inbound)
		}
		p.mu.Unlock()
	}

	nfVerdict := nfqueue.NfAccept
	if verdict == Drop {
		nfVerdict = nfqueue.NfDrop
	}
	if err := p.queue.SetVerdict(*a.PacketID, nfVerdict); err != nil {
		// The kernel holds the packet until the queue closes.
		p.logger.Warn().Err(err).Msgf("failed to set a verdict on %s", p)
	}
	return 0
}

// receiveFailed decides whether the library's receive loop goes on after
// err: it does after a timeout, and stops on close or on any other error,
// which every run from then on returns.
func (p *nfqueuePump) receiveFailed(err error) int {
	select {
	case <-p.closed:
		return 1
	default:
	}
	var opErr *netlink.OpError
	if errors.As(err, &opErr) && opErr.Timeout() {
		return 0
	}
	p.failOnce.Do(func() {
		p.failErr = err
		close(p.failed)
	})
	return 1
}

// openError names what failed to open in err. It wraps ErrNeedsRoot when
// the kernel refused a process that is not root, and ErrBusy when it
// refused root, or said the resource is busy: the kernel refuses root a
// queue or an owned table that another process holds.
func openError(what string, err error, root bool) error {
	switch {
	case errors.Is(err, unix.EPERM) && !root:
		return fmt.Errorf("%s: %w: %w", what, ErrNeedsRoot, err)
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EBUSY):
		return fmt.Errorf("%s: %w: %w", what, ErrBusy, err)
	default:
		return fmt.Errorf("%s: %w", what, err)
	}
}

// senderControl marks a socket with mark through SO_MARK.
func senderControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var markErr error
		err := c.Control(func(fd uintptr) {
			markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		})
		if err != nil {
			return fmt.Errorf("failed to control socket: %w", err)
		}
		if markErr != nil {
			return fmt.Errorf("failed to set SO_MARK: %w", markErr)
		}
		return nil
	}
}
