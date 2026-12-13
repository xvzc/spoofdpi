package livetest

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// outcome is the result of one request.
type outcome struct {
	status int   // HTTP status, if a response arrived
	err    error // otherwise, why not
}

// request sends one GET request for target through spoofdpi. Every request
// uses a new connection, so each one goes through a new TLS handshake.
// Redirects are not followed: any response means the handshake passed.
func request(ctx context.Context, opts Options, target string) outcome {
	client := &http.Client{
		Timeout: opts.Timeout,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL(opts)),
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: opts.rootCAs},
			// A TLSClientConfig turns HTTP/2 off unless it is forced.
			ForceAttemptHTTP2: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return outcome{err: err}
	}
	req.Header.Set("User-Agent", opts.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return outcome{err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return outcome{status: resp.StatusCode}
}

// proxyURL is the address of spoofdpi's SOCKS5 proxy.
func proxyURL(opts Options) *url.URL {
	return &url.URL{Scheme: "socks5", Host: opts.listen}
}

// The outcome codes of a request, or of a QUIC try, in the report.
const (
	// codeOK: an HTTP response, or a QUIC v1 answer, arrived.
	codeOK = "OK"
	// codeRST: the connection was reset.
	codeRST = "RST"
	// codeEOF: the peer closed the connection.
	codeEOF = "EOF"
	// codeTLE: nothing arrived within the timeout.
	codeTLE = "TLE"
	// codeBRK: the TLS handshake failed, with an alert or a record that
	// is not TLS.
	codeBRK = "BRK"
	// codeCRT: the server's certificate did not verify.
	codeCRT = "CRT"
	// codeUNK: any other failure.
	codeUNK = "UNK"
)

// result is the outcome of every request and QUIC try for one case and
// site.
type result struct {
	caseID string
	// caseName is the name of the case's rule, if it has one.
	caseName string
	site     site
	// https counts the requests and quic the QUIC tries; a protocol the
	// case does not try for the site has none.
	https, quic tally
	// warns and errs count the warnings and errors spoofdpi logged during
	// the case.
	warns, errs int
}

// tally counts the outcome codes of the tries of one protocol.
type tally struct {
	tries, ok int
	counts    map[string]int
	// order lists the codes in the order they first came.
	order []string
}

// count counts a try with the outcome code.
func (t *tally) count(code string) {
	t.tries++
	if code == codeOK {
		t.ok++
	}
	if t.counts == nil {
		t.counts = map[string]int{}
	}
	if t.counts[code] == 0 {
		t.order = append(t.order, code)
	}
	t.counts[code]++
}

// failures formats the codes of the tries that did not succeed with
// their counts, for example "RST(8) EOF(1)", or "" if all succeeded.
func (t tally) failures() string {
	var parts []string
	for _, code := range t.order {
		if code != codeOK {
			parts = append(parts, fmt.Sprintf("%s(%d)", code, t.counts[code]))
		}
	}
	return strings.Join(parts, " ")
}

// code returns the outcome code of o.
func (o outcome) code() string {
	if o.err == nil {
		return codeOK
	}
	return requestErrorCode(o.err)
}

// requestErrorCode returns the outcome code of a request that failed with
// err, as the http client returns it through spoofdpi's SOCKS5 proxy.
func requestErrorCode(err error) string {
	var (
		certErr   *tls.CertificateVerificationError
		recordErr tls.RecordHeaderError
		opErr     *net.OpError
		netErr    net.Error
	)
	switch {
	// crypto/tls wraps every failed verification of the server's
	// certificate, x509's errors included, in a CertificateVerificationError.
	case errors.As(err, &certErr):
		return codeCRT
	// crypto/tls returns an alert from the server as a *net.OpError with
	// the Op "remote error", and a record that is not TLS as a
	// RecordHeaderError, which the http client turns into
	// ErrSchemeMismatch when the record starts like an HTTP response.
	case errors.As(err, &opErr) && opErr.Op == "remote error",
		errors.As(err, &recordErr), errors.Is(err, http.ErrSchemeMismatch):
		return codeBRK
	// A write after a reset fails with EPIPE.
	case netutil.IsErrno(err, syscall.ECONNRESET), netutil.IsErrno(err, syscall.EPIPE):
		return codeRST
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return codeEOF
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return codeTLE
	}
	return codeUNK
}
