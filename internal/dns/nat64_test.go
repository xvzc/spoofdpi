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
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// fixedResolver is a backend that answers every lookup with addrs.
type fixedResolver struct {
	addrs   []netip.Addr
	lookups int
}

func (r *fixedResolver) resolve(
	_ context.Context,
	_, _ string,
	_ []uint16,
) ([]netip.Addr, uint32, error) {
	r.lookups++
	return r.addrs, 60, nil
}

func parseAddrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// wellKnownTranslator returns a Translator for 64:ff9b::/96.
func wellKnownTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("64:ff9b::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}

// newFixedClient returns a Client with translator whose udp backend
// answers with addrs.
func newFixedClient(
	translator *nat64.Translator,
	addrs ...string,
) (*Client, *fixedResolver) {
	c := NewClient(zerolog.Nop(), &config.DNSOptions{}, translator)
	backend := &fixedResolver{addrs: parseAddrs(addrs...)}
	c.udp = backend
	return c, backend
}

func udpLookupOptions() *config.DNSOptions {
	return &config.DNSOptions{
		Mode:  config.DNSModeUDP,
		Addr:  config.MustParseTCPAddr("192.0.2.53:53"),
		QType: config.DNSQueryAll,
	}
}

// With a translator, answers are returned, and cached, as the server gave
// them: the callers synthesize the addresses to dial.
func TestClient_Resolve_NAT64(t *testing.T) {
	answer := []string{"2001:db8::1", "1.2.3.4", "10.0.0.1"}
	for _, tc := range []struct {
		name       string
		translator *nat64.Translator
	}{
		{"translator", wellKnownTranslator(t)},
		{"nil translator", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, backend := newFixedClient(tc.translator, answer...)
			opts := udpLookupOptions()

			for range 2 {
				got, err := c.Resolve(context.Background(), opts, "example.test")
				require.NoError(t, err)
				assert.Equal(t, parseAddrs(answer...), got)
			}
			assert.Equal(t, 1, backend.lookups, "the second answer is cached")
		})
	}
}

// The cache is consulted with the configured server, not the NAT64 one.
func TestClient_Resolve_NAT64CacheKey(t *testing.T) {
	c, _ := newFixedClient(wellKnownTranslator(t), "1.2.3.4")
	opts := udpLookupOptions()
	opts.Addr = config.MustParseTCPAddr("8.8.8.8:53")

	_, err := c.Resolve(context.Background(), opts, "example.test")
	require.NoError(t, err)

	_, ok := c.cache.Get(cacheKey{
		domain: "example.test",
		mode:   opts.Mode,
		server: "8.8.8.8:53",
		qtype:  opts.QType,
	})
	assert.True(t, ok)
}

func TestUDPResolver_DialServer(t *testing.T) {
	tcs := []struct {
		name   string
		server string
		want   string
	}{
		{"IPv4 server", "8.8.8.8:53", "[64:ff9b::808:808]:53"},
		{"IPv6 server", "[2001:4860:4860::8888]:53", "[2001:4860:4860::8888]:53"},
		{"private IPv4 server", "192.168.1.1:53", "192.168.1.1:53"},
		{"not an address", "dns.test:53", "dns.test:53"},
	}
	ur := newUDPResolver(zerolog.Nop(), wellKnownTranslator(t))
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ur.dialServer(tc.server))
		})
	}

	t.Run("nil translator", func(t *testing.T) {
		ur := newUDPResolver(zerolog.Nop(), nil)
		assert.Equal(t, "8.8.8.8:53", ur.dialServer("8.8.8.8:53"))
	})
}

// loopbackTranslator returns a Translator for ::/96, which turns 0.0.0.1
// into ::1, so that tests can reach a "NAT64 address" on loopback.
func loopbackTranslator(t *testing.T) *nat64.Translator {
	t.Helper()
	p, err := nat64.ParsePrefix("::/96")
	require.NoError(t, err)
	return nat64.NewTranslator([]nat64.Prefix{p})
}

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
