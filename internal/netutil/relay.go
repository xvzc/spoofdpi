package netutil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog"
)

// relayDir is the direction of one half of a relay.
type relayDir int

const (
	relayDirOut relayDir = iota // client -> remote
	relayDirIn                  // remote -> client
)

// relayResult holds the result of one direction of a relay.
type relayResult struct {
	Written int64
	Dir     relayDir
	Err     error
}

// bufferPool is a package-level pool of 32KB buffers that the stream
// relays copy with, to reduce memory allocations and GC pressure in the hot
// path. A relay between two *net.TCPConns doesn't use it (see copyConns).
var bufferPool = sync.Pool{
	New: func() any {
		// We allocate a pointer to a byte slice.
		// 32KB is the default buffer size for io.Copy.
		b := make([]byte, 32*1024)
		return &b
	},
}

// maxDatagram is the size of the largest UDP datagram: its length field
// is 16 bits. The payload of a datagram is always smaller, so a read into
// a buffer of this size gets the whole datagram.
const maxDatagram = 65535

// datagramPool is the pool of buffers that the datagram relays copy with.
var datagramPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxDatagram)
		return &b
	},
}

// copier copies from src to dst until src ends or an error, and returns
// the number of bytes it wrote.
type copier func(dst io.Writer, src io.Reader) (int64, error)

// streamCopy returns the copier of a stream relay. When onFirst is not
// nil, it hands the bytes of the first read from src to onFirst, before it
// writes them to dst; onFirst must not change or keep them. It copies the
// rest between the conns that src and dst wrap, when they are
// BufferedConns, so that on Linux a TCP src and dst keep the kernel
// splice.
func streamCopy(onFirst func(first []byte)) copier {
	return func(dst io.Writer, src io.Reader) (int64, error) {
		bufPtr := bufferPool.Get().(*[]byte)
		defer bufferPool.Put(bufPtr)
		if onFirst == nil {
			return copyConns(dst, src, *bufPtr)
		}
		return copyAfterFirstRead(dst, src, *bufPtr, onFirst)
	}
}

// datagramCopy returns the copier of a datagram relay: each read from src
// is one datagram, which it writes to dst in one write, whole. A datagram
// that dst fails to take, such as one too large for it, is dropped and
// handed to onDrop with the error; the copy goes on, as a datagram may be
// lost anyway. A closed conn or a timeout still ends the copy.
func datagramCopy(onDrop func(size int, err error)) copier {
	return func(dst io.Writer, src io.Reader) (int64, error) {
		bufPtr := datagramPool.Get().(*[]byte)
		defer datagramPool.Put(bufPtr)
		buf := *bufPtr

		var written int64
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				nw, werr := dst.Write(buf[:n])
				switch {
				case werr == nil:
					written += int64(nw)
				case errors.Is(werr, net.ErrClosed) ||
					errors.Is(werr, io.ErrClosedPipe) || os.IsTimeout(werr):
					return written, werr
				default:
					onDrop(n, werr)
				}
			}
			if rerr != nil {
				if rerr == io.EOF {
					rerr = nil
				}
				return written, rerr
			}
		}
	}
}

// relayOneWay copies data from src to dst with cp, and sends the result to
// resCh upon completion.
// It filters out benign errors like EOF, pipe closed, or read timeouts (for UDP).
func relayOneWay(
	ctx context.Context,
	resCh chan<- relayResult,
	src net.Conn,
	dst net.Conn,
	dir relayDir,
	cp copier,
) {
	var once sync.Once
	closeOnce := func() {
		once.Do(func() {
			CloseConns(src, dst)
		})
	}

	stop := context.AfterFunc(ctx, closeOnce)

	defer func() {
		stop()
		closeOnce()
	}()

	n, err := cp(dst, src)

	// A reset is passed on: both conns are closed with an RST, so that the
	// peer of the other side sees the reset too, not a clean close. The
	// reset may have come from reading src or from writing to dst.
	if IsConnectionResetByPeer(err) {
		abortOnClose(src)
		abortOnClose(dst)
	}

	// Filter benign errors.
	// os.IsTimeout is checked to handle UDP idle timeouts gracefully.
	if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) &&
		!IsErrno(err, syscall.EPIPE) && !os.IsTimeout(err) {
		resCh <- relayResult{Written: n, Dir: dir, Err: err}
		return
	}

	resCh <- relayResult{Written: n, Dir: dir, Err: nil}
}

// abortOnClose makes the close of conn send an RST, not a FIN, when conn
// is a TCP socket, or a BufferedConn of one.
func abortOnClose(conn net.Conn) {
	if b, ok := conn.(*BufferedConn); ok {
		conn = b.Conn
	}
	if c, ok := conn.(*net.TCPConn); ok {
		_ = c.SetLinger(0)
	}
}

// copyAfterFirstRead does the first read from src itself, so that onFirst
// sees it, then copies the rest like copyConns. The first read's bytes
// are in the count it returns. It returns what a read or write error of
// the first read would make io.CopyBuffer return.
func copyAfterFirstRead(
	dst io.Writer,
	src io.Reader,
	buf []byte,
	onFirst func(first []byte),
) (int64, error) {
	nr, rerr := src.Read(buf)
	var written int64
	if nr > 0 {
		onFirst(buf[:nr])
		nw, werr := dst.Write(buf[:nr])
		written = int64(nw)
		if werr == nil && nw < nr {
			werr = io.ErrShortWrite
		}
		if werr != nil {
			return written, werr
		}
	}
	if rerr != nil {
		if rerr == io.EOF {
			rerr = nil
		}
		return written, rerr
	}

	n, err := copyConns(dst, src, buf)
	return written + n, err
}

// copyConns copies from src to dst until EOF or an error. A BufferedConn src
// first gives the bytes its reader holds; then, like a BufferedConn dst, it
// is replaced by the conn it wraps.
//
// Between two *net.TCPConns, it leaves the copy to them: on Linux they
// splice in the kernel; on macOS and FreeBSD they allocate a buffer of
// their own for each direction. Any other pair copies with buf, and never
// through a ReadFrom or WriteTo of either conn, which could not splice and
// would allocate a buffer of its own.
func copyConns(dst io.Writer, src io.Reader, buf []byte) (int64, error) {
	var written int64
	if b, ok := src.(*BufferedConn); ok {
		n, err := b.writeBufferedTo(dst)
		written = int64(n)
		if err != nil {
			return written, err
		}
		src = b.Conn
	}
	if b, ok := dst.(*BufferedConn); ok {
		dst = b.Conn
	}

	_, srcIsTCP := src.(*net.TCPConn)
	_, dstIsTCP := dst.(*net.TCPConn)
	var n int64
	var err error
	if srcIsTCP && dstIsTCP {
		n, err = io.Copy(dst, src)
	} else {
		n, err = io.CopyBuffer(writerOnly{dst}, readerOnly{src}, buf)
	}
	return written + n, err
}

// readerOnly and writerOnly hide every method but Read and Write, so that
// io.CopyBuffer copies with its buffer instead of a ReadFrom or WriteTo.
type (
	readerOnly struct{ io.Reader }
	writerOnly struct{ io.Writer }
)

// RelayOptions are the optional hooks of RelayBidirectional.
type RelayOptions struct {
	// OnFirstReply receives the bytes of the first read from the remote,
	// before they are written to the client. It must not change or keep them.
	OnFirstReply func(first []byte)

	// HandleErrs turns the errors of the two directions into the error
	// RelayBidirectional returns. When nil, it returns the first error.
	HandleErrs func(errs []error) error
}

// RelayBidirectional copies the streams between client and remote in both
// directions until either side ends, then waits for both directions, logs a
// summary at trace level and returns the error opts.HandleErrs makes of the
// directions' errors, or the first one. Each direction closes both conns
// when it ends, and so does the cancellation of ctx. When a direction fails
// with a connection reset, both conns that are TCP sockets are closed with
// an RST, so that the peer of the other side sees the reset too.
func RelayBidirectional(
	ctx context.Context,
	logger zerolog.Logger,
	client, remote net.Conn,
	opts RelayOptions,
) error {
	return relayWith(
		ctx, logger, client, remote,
		streamCopy(nil), streamCopy(opts.OnFirstReply), opts.HandleErrs,
	)
}

// RelayUDPBidirectional relays the datagrams between client and remote,
// which read and write one datagram at a time, as RelayBidirectional relays
// streams. Each datagram is relayed whole, and one that cannot be sent is
// dropped with a debug log; the relay goes on until a conn is closed or
// times out, or ctx is canceled.
func RelayUDPBidirectional(
	ctx context.Context,
	logger zerolog.Logger,
	client, remote net.Conn,
) error {
	onDrop := func(dir string) func(int, error) {
		return func(size int, err error) {
			logger.Debug().
				Str("dir", dir).
				Int("size", size).
				Err(err).
				Msg("dropped a datagram")
		}
	}
	return relayWith(
		ctx, logger, client, remote,
		datagramCopy(onDrop("out")), datagramCopy(onDrop("in")), nil,
	)
}

// relayWith runs the two directions of a relay between client and remote with
// out and in, and returns the error handleErrs makes of their errors, or
// the first one.
func relayWith(
	ctx context.Context,
	logger zerolog.Logger,
	client, remote net.Conn,
	out, in copier,
	handleErrs func(errs []error) error,
) error {
	resCh := make(chan relayResult, 2)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	route := DescribeRoute(client, remote)

	startedAt := time.Now()
	go relayOneWay(ctx, resCh, client, remote, relayDirOut, out)
	go relayOneWay(ctx, resCh, remote, client, relayDirIn, in)

	var (
		outBytes int64
		inBytes  int64
		errs     []error
	)

	// Wait for exactly 2 results.
	for range 2 {
		res := <-resCh

		switch res.Dir {
		case relayDirOut:
			outBytes = res.Written
		case relayDirIn:
			inBytes = res.Written
		}

		if res.Err != nil {
			errs = append(errs, res.Err)
		}
	}

	duration := float64(time.Since(startedAt).Microseconds()) / 1000.0
	logger.Trace().
		Int64("out", outBytes).
		Int64("in", inBytes).
		Str("took", fmt.Sprintf("%.3fms", duration)).
		Str("route", route).
		Int("errs", len(errs)).
		Msg("tunnel closed")

	if handleErrs != nil {
		return handleErrs(errs)
	}

	if len(errs) > 0 {
		return errs[0]
	}

	return nil
}

func DescribeRoute(src, dst net.Conn) string {
	return fmt.Sprintf("%s(%s) -> %s(%s)",
		src.RemoteAddr(),
		src.RemoteAddr().Network(),
		dst.RemoteAddr(),
		dst.RemoteAddr().Network(),
	)
}

// CloseConns safely closes one or more io.Closer (like net.Conn).
// It is nil-safe and intentionally ignores errors from Close(),
// which is a common pattern in defer statements where handling the
// error is not feasible or desired.
func CloseConns(closers ...io.Closer) {
	for _, c := range closers {
		if c != nil {
			_ = c.Close()
		}
	}
}
