package nat64

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testAAAA = "64:ff9b::c000:aa"

// startDNSServer serves handler over UDP and TCP on one port of ip, and
// returns the port.
func startDNSServer(t *testing.T, ip string, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", net.JoinHostPort(ip, "0"))
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(pc.LocalAddr().String())
	require.NoError(t, err)
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, port))
	require.NoError(t, err)
	for _, s := range []*dns.Server{
		{PacketConn: pc, Handler: handler},
		{Listener: ln, Handler: handler},
	} {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go func() { _ = s.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	return port
}

func writeResolvConf(t *testing.T, servers ...string) string {
	t.Helper()
	var content string
	for _, s := range servers {
		content += "nameserver " + s + "\n"
	}
	path := filepath.Join(t.TempDir(), "resolv.conf")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func aaaaRR(name, addr string) dns.RR {
	return &dns.AAAA{
		Hdr: dns.RR_Header{
			Name:   name,
			Rrtype: dns.TypeAAAA,
			Class:  dns.ClassINET,
			Ttl:    60,
		},
		AAAA: net.ParseIP(addr),
	}
}

func answering(rrs ...dns.RR) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = rrs
		_ = w.WriteMsg(m)
	}
}

func TestLookupResolvConf_Answer(t *testing.T) {
	port := startDNSServer(t, "127.0.0.1", answering(aaaaRR("ipv4only.arpa.", testAAAA)))
	path := writeResolvConf(t, "127.0.0.1")

	addrs, server, err := lookupResolvConf(
		context.Background(),
		path,
		"ipv4only.arpa.",
		samePort(port),
		time.Second,
		time.Second,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(testAAAA)}, addrs)
	assert.Equal(t, "127.0.0.1", server)
}

func TestLookupResolvConf_IPv6Server(t *testing.T) {
	ln, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback is unavailable")
	}
	_ = ln.Close()
	port := startDNSServer(t, "::1", answering(aaaaRR("ipv4only.arpa.", testAAAA)))
	path := writeResolvConf(t, "::1")

	addrs, server, err := lookupResolvConf(
		context.Background(),
		path,
		"ipv4only.arpa.",
		samePort(port),
		time.Second,
		time.Second,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(testAAAA)}, addrs)
	assert.Equal(t, "::1", server)
}

func TestLookupResolvConf_CNAMEThenAAAA(t *testing.T) {
	port := startDNSServer(t, "127.0.0.1", answering(
		aaaaRR("other.example.", "2001:db8::1"),
		aaaaRR("target.example.", testAAAA),
		&dns.CNAME{
			Hdr: dns.RR_Header{
				Name:   "ipv4only.arpa.",
				Rrtype: dns.TypeCNAME,
				Class:  dns.ClassINET,
			},
			Target: "target.example.",
		},
		&dns.A{
			Hdr: dns.RR_Header{
				Name:   "target.example.",
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
			},
			A: net.ParseIP("192.0.0.170"),
		},
	))
	path := writeResolvConf(t, "127.0.0.1")

	addrs, _, err := lookupResolvConf(
		context.Background(),
		path,
		"ipv4only.arpa.",
		samePort(port),
		time.Second,
		time.Second,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(testAAAA)}, addrs)
}

func TestLookupResolvConf_NXDOMAIN(t *testing.T) {
	port := startDNSServer(t, "127.0.0.1", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeNameError)
		_ = w.WriteMsg(m)
	})
	path := writeResolvConf(t, "127.0.0.1")

	_, _, err := lookupResolvConf(
		context.Background(),
		path,
		"ipv4only.arpa.",
		samePort(port),
		time.Second,
		time.Second,
	)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "NXDOMAIN")
}

func samePort(port string) func(int) string {
	return func(int) string { return port }
}

func TestLookupResolvConf_SecondServerAnswersAfterFirstTimesOut(t *testing.T) {
	// A UDP socket that never answers stands for a dead server.
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	_, silentPort, err := net.SplitHostPort(silent.LocalAddr().String())
	require.NoError(t, err)
	answeringPort := startDNSServer(
		t,
		"127.0.0.1",
		answering(aaaaRR("ipv4only.arpa.", testAAAA)),
	)
	ports := []string{silentPort, answeringPort}
	path := writeResolvConf(t, "127.0.0.1", "127.0.0.1")

	addrs, _, err := lookupResolvConf(
		context.Background(), path, "ipv4only.arpa.",
		func(i int) string { return ports[i] }, 100*time.Millisecond, time.Second,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(testAAAA)}, addrs)
}

func TestLookupResolvConf_DeadServersLeaveTimeForFallback(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	_, port, err := net.SplitHostPort(silent.LocalAddr().String())
	require.NoError(t, err)
	path := writeResolvConf(t, "127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	start := time.Now()
	_, _, err = lookupResolvConf(
		ctx, path, "ipv4only.arpa.", samePort(port), 300*time.Millisecond, time.Second,
	)

	require.Error(t, err)
	// The budget is 60% of the second, so 400 ms remain for a fallback.
	assert.Less(t, time.Since(start), 700*time.Millisecond)
	assert.NoError(t, ctx.Err())
}

func TestLookupResolvConf_RejectsBadReplies(t *testing.T) {
	tests := map[string]dns.HandlerFunc{
		"other question": func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetQuestion("example.com.", dns.TypeAAAA)
			m.Id = r.Id
			m.Response = true
			m.Answer = []dns.RR{aaaaRR("example.com.", testAAAA)}
			_ = w.WriteMsg(m)
		},
		"truncated over TCP": func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Truncated = true
			m.Answer = []dns.RR{aaaaRR("ipv4only.arpa.", testAAAA)}
			_ = w.WriteMsg(m)
		},
	}
	for name, handler := range tests {
		t.Run(name, func(t *testing.T) {
			port := startDNSServer(t, "127.0.0.1", handler)
			path := writeResolvConf(t, "127.0.0.1")

			_, _, err := lookupResolvConf(
				context.Background(), path, "ipv4only.arpa.", samePort(port),
				time.Second, time.Second,
			)

			require.Error(t, err)
		})
	}
}

func TestLookupResolvConf_TruncatedRetriesOverTCP(t *testing.T) {
	handler := func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
			m.Truncated = true
		} else {
			m.Answer = []dns.RR{aaaaRR("ipv4only.arpa.", testAAAA)}
		}
		_ = w.WriteMsg(m)
	}
	port := startDNSServer(t, "127.0.0.1", handler)
	path := writeResolvConf(t, "127.0.0.1")

	addrs, _, err := lookupResolvConf(
		context.Background(),
		path,
		"ipv4only.arpa.",
		samePort(port),
		time.Second,
		time.Second,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(testAAAA)}, addrs)
}

func TestLookupResolvConf_NoNameserver(t *testing.T) {
	path := writeResolvConf(t)

	_, _, err := LookupResolvConf(context.Background(), path, DiscoveryHost)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no nameserver")
}

func TestFirstLookup(t *testing.T) {
	want := []netip.Addr{netip.MustParseAddr(testAAAA)}
	fail := func(context.Context, string) ([]netip.Addr, error) {
		return nil, assert.AnError
	}
	succeed := func(context.Context, string) ([]netip.Addr, error) { return want, nil }

	t.Run("falls back to the next lookup", func(t *testing.T) {
		addrs, err := FirstLookup(fail, succeed)(context.Background(), DiscoveryHost)
		require.NoError(t, err)
		assert.Equal(t, want, addrs)
	})
	t.Run("empty resolv.conf falls back to the system lookup", func(t *testing.T) {
		path := writeResolvConf(t)
		addrs, err := FirstLookup(ResolvConfLookup(path), succeed)(
			context.Background(), DiscoveryHost,
		)
		require.NoError(t, err)
		assert.Equal(t, want, addrs)
	})
	t.Run("fails when all fail", func(t *testing.T) {
		_, err := FirstLookup(fail, fail)(context.Background(), DiscoveryHost)
		require.ErrorIs(t, err, assert.AnError)
	})
}
