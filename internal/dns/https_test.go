package dns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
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
