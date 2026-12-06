package dns

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"syscall"
	"testing"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNAT64DialContext(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	tr := loopbackTranslator(t)

	lookupOf := func(addrs ...string) lookupNetIPFunc {
		return func(_ context.Context, network, _ string) ([]netip.Addr, error) {
			assert.Equal(t, "ip", network)
			return parseAddrs(addrs...), nil
		}
	}

	t.Run("IPv4 literal dialed at its NAT64 address", func(t *testing.T) {
		dial := nat64DialContext(tr, lookupOf("0.0.0.1"))
		conn, err := dial(context.Background(), "tcp", net.JoinHostPort("0.0.0.1", port))
		require.NoError(t, err)
		assert.Equal(t, "::1", conn.RemoteAddr().(*net.TCPAddr).IP.String())
		_ = conn.Close()
	})

	t.Run("no address", func(t *testing.T) {
		dial := nat64DialContext(tr, lookupOf())
		_, err := dial(context.Background(), "tcp", "dns.test:443")
		assert.Error(t, err)
	})

	t.Run("lookup fails", func(t *testing.T) {
		lookup := func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, errors.New("no such host")
		}
		_, err := nat64DialContext(tr, lookup)(context.Background(), "tcp", "dns.test:443")
		assert.Error(t, err)
	})
}

func TestNAT64DialAddrs(t *testing.T) {
	tr := wellKnownTranslator(t)
	got := nat64DialAddrs(tr, parseAddrs(
		"64:ff9b::808:808", "8.8.8.8", "2001:db8::1", "10.0.0.1", "::ffff:8.8.8.8",
	))
	var strs []string
	for _, ip := range got {
		strs = append(strs, ip.String())
	}
	assert.Equal(t, []string{"64:ff9b::808:808", "2001:db8::1", "10.0.0.1"}, strs,
		"translated, deduplicated, untranslatable IPv4 kept")
}

// Each address keeps its zone only when it is link-local.
func TestNAT64DialAddrs_Zones(t *testing.T) {
	got := nat64DialAddrs(wellKnownTranslator(t), parseAddrs(
		"fe80::1%en0", "fe80::1%en1", "2001:db8::1%en0", "2001:db8::1",
	))
	assert.Equal(t, parseAddrs("fe80::1%en0", "fe80::1%en1", "2001:db8::1"), got)
}

// A DoH server given by an IPv4 literal is reached at its NAT64 address,
// here ::1 through a translator for ::/96, while the request keeps the
// literal as its host and the TLS handshake sends no SNI, as for any IP
// literal.
func TestHTTPSResolver_NAT64Literal(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	hosts := make(chan string, 1)
	snis := make(chan string, 1)
	srv := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hosts <- r.Host
			snis <- r.TLS.ServerName
			body, _ := io.ReadAll(r.Body)
			req := new(dns.Msg)
			if err := req.Unpack(body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60,
				},
				A: net.IPv4(1, 2, 3, 4),
			})
			out, _ := resp.Pack()
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(out)
		}),
	)
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.StartTLS()
	t.Cleanup(srv.Close)
	port := ln.Addr().(*net.TCPAddr).Port

	hr := newHTTPSResolver(zerolog.Nop(), loopbackTranslator(t))
	// The test server's certificate does not name 0.0.0.1.
	hr.client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true

	url := "https://" + net.JoinHostPort("0.0.0.1", strconv.Itoa(port)) + "/dns-query"
	msg := new(dns.Msg)
	msg.SetQuestion("example.test.", dns.TypeA)
	resp, err := hr.exchange(context.Background(), msg, url)

	require.NoError(t, err)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, net.JoinHostPort("0.0.0.1", strconv.Itoa(port)), <-hosts)
	assert.Empty(t, <-snis)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func dohReplyResponse(t *testing.T, rcode int) *http.Response {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion("example.test.", dns.TypeA)
	msg.Response = true
	msg.Rcode = rcode
	if rcode == dns.RcodeSuccess {
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{
				Name:   "example.test.",
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    60,
			},
			A: net.IPv4(1, 2, 3, 4),
		})
	}
	body, err := msg.Pack()
	require.NoError(t, err)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func TestHTTPSResolver_Exchange(t *testing.T) {
	tcs := []struct {
		name         string
		roundTrip    func(t *testing.T, attempt int, cancel context.CancelFunc) (*http.Response, error)
		wantAttempts int
		wantErr      string
		wantRcode    int
	}{
		{
			name: "succeeds on first attempt",
			roundTrip: func(t *testing.T, _ int, _ context.CancelFunc) (*http.Response, error) {
				return dohReplyResponse(t, dns.RcodeSuccess), nil
			},
			wantAttempts: 1,
			wantRcode:    dns.RcodeSuccess,
		},
		{
			name: "retries once on EOF",
			roundTrip: func(t *testing.T, attempt int, _ context.CancelFunc) (*http.Response, error) {
				if attempt == 1 {
					return nil, io.EOF
				}
				return dohReplyResponse(t, dns.RcodeSuccess), nil
			},
			wantAttempts: 2,
			wantRcode:    dns.RcodeSuccess,
		},
		{
			name: "retries once on unexpected EOF",
			roundTrip: func(t *testing.T, attempt int, _ context.CancelFunc) (*http.Response, error) {
				if attempt == 1 {
					return nil, io.ErrUnexpectedEOF
				}
				return dohReplyResponse(t, dns.RcodeSuccess), nil
			},
			wantAttempts: 2,
			wantRcode:    dns.RcodeSuccess,
		},
		{
			name: "retries once on connection reset",
			roundTrip: func(t *testing.T, attempt int, _ context.CancelFunc) (*http.Response, error) {
				if attempt == 1 {
					return nil, &net.OpError{
						Op:  "read",
						Net: "tcp",
						Err: syscall.ECONNRESET,
					}
				}
				return dohReplyResponse(t, dns.RcodeSuccess), nil
			},
			wantAttempts: 2,
			wantRcode:    dns.RcodeSuccess,
		},
		{
			name: "retries once on broken pipe",
			roundTrip: func(t *testing.T, attempt int, _ context.CancelFunc) (*http.Response, error) {
				if attempt == 1 {
					return nil, &net.OpError{
						Op:  "write",
						Net: "tcp",
						Err: syscall.EPIPE,
					}
				}
				return dohReplyResponse(t, dns.RcodeSuccess), nil
			},
			wantAttempts: 2,
			wantRcode:    dns.RcodeSuccess,
		},
		{
			name: "stops after max retries on persistent retryable error",
			roundTrip: func(_ *testing.T, _ int, _ context.CancelFunc) (*http.Response, error) {
				return nil, io.ErrUnexpectedEOF
			},
			wantAttempts: 2,
			wantErr:      "unexpected EOF",
		},
		{
			name: "does not retry on non-retryable error",
			roundTrip: func(_ *testing.T, _ int, _ context.CancelFunc) (*http.Response, error) {
				return nil, &net.OpError{
					Op:  "dial",
					Net: "tcp",
					Err: syscall.ECONNREFUSED,
				}
			},
			wantAttempts: 1,
			wantErr:      syscall.ECONNREFUSED.Error(),
		},
		{
			name: "does not retry on context canceled",
			roundTrip: func(_ *testing.T, _ int, _ context.CancelFunc) (*http.Response, error) {
				return nil, context.Canceled
			},
			wantAttempts: 1,
			wantErr:      context.Canceled.Error(),
		},
		{
			name: "does not retry when context is canceled during retryable error",
			roundTrip: func(_ *testing.T, _ int, cancel context.CancelFunc) (*http.Response, error) {
				cancel()
				return nil, io.ErrUnexpectedEOF
			},
			wantAttempts: 1,
			wantErr:      "unexpected EOF",
		},
		{
			name: "returns error on non-200 HTTP status",
			roundTrip: func(_ *testing.T, _ int, _ context.CancelFunc) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Body:       io.NopCloser(bytes.NewReader(nil)),
				}, nil
			},
			wantAttempts: 1,
			wantErr:      "status code(503)",
		},
		{
			name: "returns error on failing DNS rcode",
			roundTrip: func(t *testing.T, _ int, _ context.CancelFunc) (*http.Response, error) {
				return dohReplyResponse(t, dns.RcodeServerFailure), nil
			},
			wantAttempts: 1,
			wantErr:      "Rcode(2)",
		},
		{
			name: "accepts NXDOMAIN rcode",
			roundTrip: func(t *testing.T, _ int, _ context.CancelFunc) (*http.Response, error) {
				return dohReplyResponse(t, dns.RcodeNameError), nil
			},
			wantAttempts: 1,
			wantRcode:    dns.RcodeNameError,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			attempts := 0
			hr := &httpsResolver{
				logger: zerolog.Nop(),
				client: &http.Client{
					Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						attempts++
						assert.Equal(t, http.MethodPost, req.Method)
						assert.Equal(t, "application/dns-message", req.Header.Get("Content-Type"))
						assert.Equal(t, "application/dns-message", req.Header.Get("Accept"))
						return tc.roundTrip(t, attempts, cancel)
					}),
				},
			}

			query := new(dns.Msg)
			query.SetQuestion("example.test.", dns.TypeA)

			resp, err := hr.exchange(ctx, query, "https://dns.test/dns-query")
			assert.Equal(t, tc.wantAttempts, attempts)

			if tc.wantErr != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, tc.wantErr)
				assert.Nil(t, resp)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Equal(t, tc.wantRcode, resp.Rcode)
		})
	}
}
