package dns64

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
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
	pc, ln, port := listenUDPAndTCP(t, ip)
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

// listenUDPAndTCP listens on UDP and TCP on the same free port of ip. The
// UDP port comes from the kernel, and the TCP port of that number may
// already be taken by another socket, so it tries again with a new port.
func listenUDPAndTCP(t *testing.T, ip string) (net.PacketConn, net.Listener, string) {
	t.Helper()
	const attempts = 20
	var lastErr error
	for range attempts {
		pc, err := net.ListenPacket("udp", net.JoinHostPort(ip, "0"))
		require.NoError(t, err)
		_, port, err := net.SplitHostPort(pc.LocalAddr().String())
		require.NoError(t, err)
		ln, err := net.Listen("tcp", net.JoinHostPort(ip, port))
		if err == nil {
			return pc, ln, port
		}
		_ = pc.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			require.NoError(t, err)
		}
		lastErr = err
	}
	t.Fatalf("no port free for both UDP and TCP after %d attempts: %v", attempts, lastErr)
	return nil, nil, ""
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

	addrs, servers, err := lookupResolvConf(
		context.Background(),
		path,
		"ipv4only.arpa.",
		samePort(port),
		time.Second,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(testAAAA)}, addrs)
	assert.Equal(t, []string{"127.0.0.1"}, servers)
}

func TestLookupResolvConf_IPv6Server(t *testing.T) {
	ln, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback is unavailable")
	}
	_ = ln.Close()
	port := startDNSServer(t, "::1", answering(aaaaRR("ipv4only.arpa.", testAAAA)))
	path := writeResolvConf(t, "::1")

	addrs, servers, err := lookupResolvConf(
		context.Background(),
		path,
		"ipv4only.arpa.",
		samePort(port),
		time.Second,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(testAAAA)}, addrs)
	assert.Equal(t, []string{"::1"}, servers)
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
	)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "NXDOMAIN")
}

func samePort(port string) func(int) string {
	return func(int) string { return port }
}

// startSilentServer returns the port of a UDP socket that never answers.
func startSilentServer(t *testing.T) string {
	t.Helper()
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	_, port, err := net.SplitHostPort(silent.LocalAddr().String())
	require.NoError(t, err)
	return port
}

func portsByIndex(ports ...string) func(int) string {
	return func(i int) string { return ports[i] }
}

func TestLookupResolvConf_UnionInResolvConfOrder(t *testing.T) {
	// The first server is slower, so the order does not follow the replies.
	slow := func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(100 * time.Millisecond)
		answering(
			aaaaRR("ipv4only.arpa.", "64:ff9b::c000:aa"),
			aaaaRR("ipv4only.arpa.", "64:ff9b::c000:ab"),
		)(w, r)
	}
	first := startDNSServer(t, "127.0.0.1", slow)
	second := startDNSServer(t, "127.0.0.1", answering(
		aaaaRR("ipv4only.arpa.", "64:ff9b::c000:ab"),
		aaaaRR("ipv4only.arpa.", "2001:db8:64::c000:aa"),
	))
	path := writeResolvConf(t, "127.0.0.1", "127.0.0.1")

	addrs, servers, err := lookupResolvConf(
		context.Background(), path, "ipv4only.arpa.",
		portsByIndex(first, second), time.Second,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("64:ff9b::c000:aa"),
		netip.MustParseAddr("64:ff9b::c000:ab"),
		netip.MustParseAddr("2001:db8:64::c000:aa"),
	}, addrs)
	assert.Equal(t, []string{"127.0.0.1", "127.0.0.1"}, servers)
}

func TestLookupResolvConf_SilentServerEndsAtBudget(t *testing.T) {
	silent := startSilentServer(t)
	answeringPort := startDNSServer(
		t, "127.0.0.1", answering(aaaaRR("ipv4only.arpa.", testAAAA)),
	)
	path := writeResolvConf(t, "127.0.0.1", "127.0.0.1")
	const budget = 300 * time.Millisecond

	start := time.Now()
	addrs, servers, err := lookupResolvConf(
		context.Background(), path, "ipv4only.arpa.",
		portsByIndex(silent, answeringPort), budget,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(testAAAA)}, addrs)
	assert.Equal(t, []string{"127.0.0.1"}, servers)
	assert.GreaterOrEqual(t, time.Since(start), budget)
	assert.Less(t, time.Since(start), budget+time.Second)
}

func TestLookupResolvConf_AnsweringServersDoNotWaitForBudget(t *testing.T) {
	port := startDNSServer(t, "127.0.0.1", answering(aaaaRR("ipv4only.arpa.", testAAAA)))
	path := writeResolvConf(t, "127.0.0.1", "127.0.0.1")

	start := time.Now()
	_, servers, err := lookupResolvConf(
		context.Background(), path, "ipv4only.arpa.", samePort(port), 5*time.Second,
	)

	require.NoError(t, err)
	assert.Len(t, servers, 2)
	assert.Less(t, time.Since(start), time.Second)
}

func TestLookupResolvConf_FailureDoesNotShortCircuit(t *testing.T) {
	nodata := startDNSServer(t, "127.0.0.1", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})
	slowAnswer := startDNSServer(t, "127.0.0.1", func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(150 * time.Millisecond)
		answering(aaaaRR("ipv4only.arpa.", testAAAA))(w, r)
	})
	path := writeResolvConf(t, "127.0.0.1", "127.0.0.1")

	addrs, _, err := lookupResolvConf(
		context.Background(), path, "ipv4only.arpa.",
		portsByIndex(nodata, slowAnswer), time.Second,
	)

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(testAAAA)}, addrs)
}

func TestLookupResolvConf_AllFailFallsBack(t *testing.T) {
	nxdomain := startDNSServer(t, "127.0.0.1", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeNameError)
		_ = w.WriteMsg(m)
	})
	silent := startSilentServer(t)
	path := writeResolvConf(t, "127.0.0.1", "127.0.0.1")
	want := []netip.Addr{netip.MustParseAddr(testAAAA)}
	direct := func(ctx context.Context, host string) ([]netip.Addr, error) {
		addrs, _, err := lookupResolvConf(
			ctx, path, dns.Fqdn(host), portsByIndex(nxdomain, silent), 200*time.Millisecond,
		)
		return addrs, err
	}
	system := func(context.Context, string) ([]netip.Addr, error) { return want, nil }

	_, _, err := lookupResolvConf(
		context.Background(), path, "ipv4only.arpa.",
		portsByIndex(nxdomain, silent), 200*time.Millisecond,
	)
	addrs, fallbackErr := FirstLookup(direct, system)(context.Background(), DiscoveryHost)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "NXDOMAIN")
	require.NoError(t, fallbackErr)
	assert.Equal(t, want, addrs)
}

func TestLookupResolvConf_DeadServersLeaveTimeForFallback(t *testing.T) {
	port := startSilentServer(t)
	path := writeResolvConf(t, "127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	start := time.Now()
	_, _, err := lookupResolvConf(
		ctx,
		path,
		"ipv4only.arpa.",
		samePort(port),
		3*time.Second,
	)

	require.Error(t, err)
	// The budget is 60% of the 3 seconds, so 1.2 seconds remain for a
	// fallback.
	assert.Less(t, time.Since(start), 2700*time.Millisecond)
	assert.NoError(t, ctx.Err())
}

func TestLookupResolvConf_NoGoroutineLeak(t *testing.T) {
	silent := startSilentServer(t)
	path := writeResolvConf(t, "127.0.0.1", "127.0.0.1", "127.0.0.1")
	before := runtime.NumGoroutine()

	_, _, err := lookupResolvConf(
		context.Background(),
		path,
		"ipv4only.arpa.",
		samePort(silent),
		100*time.Millisecond,
	)

	require.Error(t, err)
	// assert.Eventually runs its condition in a goroutine of its own, which
	// would count as a leak, so the test polls itself.
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		if runtime.NumGoroutine() <= before {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	assert.LessOrEqual(t, runtime.NumGoroutine(), before)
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
				time.Second,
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
		addrs, err := FirstLookup(resolvConfLookup(path), succeed)(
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
