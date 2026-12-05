package livetest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTally_Failures(t *testing.T) {
	assert.Empty(t, tally{}.failures(), "no tries")
	assert.Empty(t, tallyOf(codeOK, codeOK).failures(), "all succeeded")
	assert.Equal(t, "RST(2) TLE(1)",
		tallyOf(codeRST, codeOK, codeRST, codeTLE).failures(),
		"codes in the order they first came, each with its count, without OK")

	got := tallyOf(codeOK, codeBRK, codeOK)
	assert.Equal(t, 3, got.tries)
	assert.Equal(t, 2, got.ok)
}

// timeoutError is a net.Error that timed out.
type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestOutcome_Code(t *testing.T) {
	get := func(err error) error { return &url.Error{Op: "Get", URL: "https://a.test/", Err: err} }
	opError := func(op string, err error) error {
		return &net.OpError{Op: op, Net: "tcp", Err: err}
	}
	tcs := []struct {
		name string
		o    outcome
		want string
	}{
		{name: "response", o: outcome{status: 403}, want: codeOK},
		{
			name: "reset",
			o: outcome{
				err: get(opError("read", os.NewSyscallError("read", syscall.ECONNRESET))),
			},
			want: codeRST,
		},
		{
			name: "broken pipe",
			o: outcome{
				err: get(opError("write", os.NewSyscallError("write", syscall.EPIPE))),
			},
			want: codeRST,
		},
		{name: "eof", o: outcome{err: get(io.EOF)}, want: codeEOF},
		{name: "unexpected eof", o: outcome{err: get(io.ErrUnexpectedEOF)}, want: codeEOF},
		{
			name: "proxy closed the connect",
			o:    outcome{err: get(opError("proxyconnect", io.EOF))},
			want: codeEOF,
		},
		{
			name: "context deadline",
			o:    outcome{err: get(context.DeadlineExceeded)},
			want: codeTLE,
		},
		{name: "i/o deadline", o: outcome{err: get(os.ErrDeadlineExceeded)}, want: codeTLE},
		{name: "net timeout", o: outcome{err: get(timeoutError{})}, want: codeTLE},
		{
			name: "alert",
			o: outcome{
				err: get(opError("remote error", errors.New("tls: handshake failure"))),
			},
			want: codeBRK,
		},
		{
			name: "not tls",
			o: outcome{err: get(tls.RecordHeaderError{
				Msg: "first record does not look like a TLS handshake",
			})},
			want: codeBRK,
		},
		{name: "http page", o: outcome{err: get(http.ErrSchemeMismatch)}, want: codeBRK},
		{
			name: "certificate",
			o: outcome{err: get(&tls.CertificateVerificationError{
				Err: x509.UnknownAuthorityError{},
			})},
			want: codeCRT,
		},
		{
			name: "proxy refused",
			o:    outcome{err: get(opError("proxyconnect", syscall.ECONNREFUSED))},
			want: codeUNK,
		},
		{name: "other", o: outcome{err: errors.New("boom")}, want: codeUNK},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.o.code())
		})
	}
}

// tunnelBehavior is what tunnelProxy does once the tunnel is open: it
// stands for the server, or for a DPI on the way to it.
type tunnelBehavior func(t *testing.T, conn net.Conn, br *bufio.Reader)

// tunnelProxy serves SOCKS5 CONNECT requests on a local port until the
// test ends and returns its address. It opens every tunnel,
// unless refuse is set, then hands the client's connection to behave.
func tunnelProxy(t *testing.T, refuse bool, behave tunnelBehavior) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = conn.Close() }()
				// The client gives up at its timeout, but its dial may
				// go on; this bounds a behavior that waits for it.
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				br := bufio.NewReader(conn)
				if !socks5Connect(conn, br, refuse) {
					return
				}
				behave(t, conn, br)
			})
		}
	})
	return ln.Addr().String()
}

// TestRequest_ErrorCodes checks the outcome codes of the errors that Go's
// http client returns through spoofdpi's SOCKS5 proxy.
func TestRequest_ErrorCodes(t *testing.T) {
	// readClientHello waits for the start of the client's ClientHello.
	readClientHello := func(t *testing.T, br *bufio.Reader) bool {
		_, err := br.Peek(1)
		return err == nil
	}
	// untilClosed waits for the client to give up.
	untilClosed := func(br *bufio.Reader) { _, _ = io.Copy(io.Discard, br) }
	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certServer.Close)

	tcs := []struct {
		name   string
		refuse bool
		behave tunnelBehavior
		want   string
	}{
		{
			name: "reset",
			behave: func(t *testing.T, conn net.Conn, br *bufio.Reader) {
				if readClientHello(t, br) {
					_ = conn.(*net.TCPConn).SetLinger(0)
				}
			},
			want: codeRST,
		},
		{
			name: "closed",
			behave: func(t *testing.T, _ net.Conn, br *bufio.Reader) {
				readClientHello(t, br)
			},
			want: codeEOF,
		},
		{
			name: "silent",
			behave: func(_ *testing.T, _ net.Conn, br *bufio.Reader) {
				untilClosed(br)
			},
			want: codeTLE,
		},
		{
			name: "alert",
			behave: func(t *testing.T, conn net.Conn, br *bufio.Reader) {
				if readClientHello(t, br) {
					// A fatal handshake_failure alert.
					_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
					untilClosed(br)
				}
			},
			want: codeBRK,
		},
		{
			name: "http page",
			behave: func(t *testing.T, conn net.Conn, br *bufio.Reader) {
				if readClientHello(t, br) {
					_, _ = io.WriteString(conn, "HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n")
					untilClosed(br)
				}
			},
			want: codeBRK,
		},
		{
			name: "not tls",
			behave: func(t *testing.T, conn net.Conn, br *bufio.Reader) {
				if readClientHello(t, br) {
					_, _ = io.WriteString(conn, "\x00\x01\x02\x03\x04\x05\x06\x07")
					untilClosed(br)
				}
			},
			want: codeBRK,
		},
		{
			name: "untrusted certificate",
			behave: func(_ *testing.T, conn net.Conn, br *bufio.Reader) {
				_ = tls.Server(bufConn{conn, br}, certServer.TLS).Handshake()
			},
			want: codeCRT,
		},
		{
			name:   "proxy refuses",
			refuse: true,
			want:   codeUNK,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				listen:    tunnelProxy(t, tc.refuse, tc.behave),
				Timeout:   time.Second,
				UserAgent: DefaultUserAgent,
			}
			o := request(context.Background(), opts, "https://a.test/")
			require.Error(t, o.err)
			assert.Equal(t, tc.want, o.code(), "%v", o.err)
		})
	}
}

func TestProxyURL(t *testing.T) {
	assert.Equal(
		t,
		"socks5://127.0.0.1:1",
		proxyURL(Options{listen: "127.0.0.1:1"}).String(),
	)
}

func TestRun_RedirectsAreNotFollowed(t *testing.T) {
	var followed atomic.Int64
	listen, _ := newProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "target.test" {
			followed.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "https://target.test/", http.StatusMovedPermanently)
	})

	opts := testOptions(fakeSpoofdpi(t), listen)
	opts.Hosts = []string{"redirect.test"}

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Regexp(
		t,
		`(?m)^  redirect\.test\s+https\s+2/2\s`,
		stdout.String(),
	)
	assert.Zero(t, followed.Load(), "the Location is not requested")
}

func TestRun_NewConnectionPerRequest(t *testing.T) {
	listen, conns := newProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	opts := testOptions(fakeSpoofdpi(t), listen)
	opts.Repeat = 3
	opts.Hosts = []string{"a.test", "b.test"}

	var stdout, stderr bytes.Buffer
	require.NoError(t, Run(context.Background(), opts, &stdout, &stderr), stderr.String())
	assert.Equal(
		t,
		int64(12),
		conns.Load(),
		"the baseline and case 1, 2 hosts, 3 requests",
	)
}
