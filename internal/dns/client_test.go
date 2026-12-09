package dns

import (
	"context"
	"math"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
)

// startUDPServer runs a DNS server on loopback that answers every A query
// with 192.0.2.1 after delay. A negative delay means it never answers.
func startUDPServer(t *testing.T, delay time.Duration) net.TCPAddr {
	t.Helper()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if delay < 0 {
				continue
			}

			req := new(dns.Msg)
			if err := req.Unpack(buf[:n]); err != nil {
				continue
			}
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name:   req.Question[0].Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				A: net.IPv4(192, 0, 2, 1),
			})
			out, err := resp.Pack()
			if err != nil {
				continue
			}

			go func() {
				time.Sleep(delay)
				_, _ = conn.WriteTo(out, from)
			}()
		}
	}()

	addr := conn.LocalAddr().(*net.UDPAddr)
	return net.TCPAddr{IP: addr.IP, Port: addr.Port}
}

func udpOptions(addr net.TCPAddr, timeout time.Duration) *config.DNSOptions {
	opts := config.DefaultConfig().DNS
	opts.Mode = config.DNSModeUDP
	opts.Addr = addr
	opts.Timeout = timeout
	return &opts
}

func TestResolve_UDPWaitsUpToTimeout(t *testing.T) {
	t.Parallel()

	// The answer arrives after both the 2s default of dns.Client and 3s,
	// but within the configured timeout.
	opts := udpOptions(startUDPServer(t, 3200*time.Millisecond), 5*time.Second)
	c := NewClient(zerolog.Nop(), nil)

	addrs, err := c.Resolve(
		context.Background(),
		"example.com",
		config.IPFamilyIPv4,
		opts,
	)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, addrs)
}

func TestResolve_UDPStopsAtTimeout(t *testing.T) {
	t.Parallel()

	opts := udpOptions(startUDPServer(t, -1), 200*time.Millisecond)
	c := NewClient(zerolog.Nop(), nil)

	start := time.Now()
	_, err := c.Resolve(context.Background(), "example.com", config.IPFamilyIPv4, opts)
	assert.Error(t, err)
	assert.Less(t, time.Since(start), time.Second)
}

func TestResolve_IPLiteral(t *testing.T) {
	t.Parallel()

	opts := udpOptions(net.TCPAddr{}, time.Second)
	c := NewClient(zerolog.Nop(), nil)

	addrs, err := c.Resolve(
		context.Background(),
		"2001:db8::1",
		config.IPFamilyIPv4,
		opts,
	)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::1")}, addrs)
}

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

// newFixedClient returns a Client with translator whose udp backend
// answers with addrs.
func newFixedClient(
	translator *nat64.Translator,
	addrs ...string,
) (*Client, *fixedResolver) {
	c := NewClient(zerolog.Nop(), translator)
	backend := &fixedResolver{addrs: parseAddrs(addrs...)}
	c.udp = backend
	return c, backend
}

func udpLookupOptions() *config.DNSOptions {
	return &config.DNSOptions{
		Mode: config.DNSModeUDP,
		Addr: config.MustParseTCPAddr("192.0.2.53:53"),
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
				got, err := c.Resolve(context.Background(), "example.test", bothFamilies, opts)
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

	_, err := c.Resolve(context.Background(), "example.test", bothFamilies, opts)
	require.NoError(t, err)

	_, ok := c.cache.Get(cacheKey{
		domain:   "example.test",
		mode:     opts.Mode,
		server:   "8.8.8.8:53",
		families: bothFamilies,
	})
	assert.True(t, ok)
}

// countingResolver is a backend that counts its lookups and answers each
// with a new address, so that answers of different lookups differ.
type countingResolver struct {
	ttl     uint32
	lookups atomic.Int32
}

func (r *countingResolver) resolve(
	_ context.Context,
	_, _ string,
	_ []uint16,
) ([]netip.Addr, uint32, error) {
	n := r.lookups.Add(1)
	addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(n)})
	return []netip.Addr{addr}, r.ttl, nil
}

// newCountingClient returns a Client whose three backends are fakes.
// The udp and https fakes report ttl.
func newCountingClient(
	ttl uint32,
) (c *Client, udp, https, system *countingResolver) {
	c = NewClient(zerolog.Nop(), nil)
	udp = &countingResolver{ttl: ttl}
	https = &countingResolver{ttl: ttl}
	system = &countingResolver{}
	c.udp, c.https, c.system = udp, https, system
	return c, udp, https, system
}

func TestClient_CacheKeyedByOptions(t *testing.T) {
	c, udp, https, system := newCountingClient(60)

	base := config.DNSOptions{
		Mode:     config.DNSModeUDP,
		Addr:     config.MustParseTCPAddr("192.0.2.53:53"),
		HTTPSURL: "https://dns.test/dns-query",
	}
	otherServer := base
	otherServer.Addr = config.MustParseTCPAddr("192.0.2.54:53")
	doh := base
	doh.Mode = config.DNSModeHTTPS
	sys := base
	sys.Mode = config.DNSModeSystem

	// Each set of options is looked up: none is served another's answer.
	all := []*config.DNSOptions{&base, &otherServer, &doh, &sys}
	first := map[*config.DNSOptions]netip.Addr{}
	for _, opts := range all {
		addrs, err := c.Resolve(context.Background(), "example.test", bothFamilies, opts)
		require.NoError(t, err)
		first[opts] = addrs[0]
	}
	assert.Equal(t, int32(2), udp.lookups.Load())
	assert.Equal(t, int32(1), https.lookups.Load())
	assert.Equal(t, int32(1), system.lookups.Load())

	// Asked again, each is answered from the cache with its own answer.
	for _, opts := range all {
		addrs, err := c.Resolve(context.Background(), "example.test", bothFamilies, opts)
		require.NoError(t, err)
		assert.Equal(t, first[opts], addrs[0])
	}
	assert.Equal(t, int32(2), udp.lookups.Load())
	assert.Equal(t, int32(1), https.lookups.Load())
	assert.Equal(t, int32(1), system.lookups.Load())
}

// A lookup for some families is not served the answer of a lookup for
// others of the same name, in either order.
func TestClient_CacheKeyedByFamilies(t *testing.T) {
	opts := &config.DNSOptions{
		Mode: config.DNSModeUDP,
		Addr: config.MustParseTCPAddr("192.0.2.53:53"),
	}
	for _, tc := range []struct {
		name          string
		first, second config.IPFamily
	}{
		{"ipv4 then both", config.IPFamilyIPv4, bothFamilies},
		{"both then ipv4", bothFamilies, config.IPFamilyIPv4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, udp, _, _ := newCountingClient(60)

			firstAddrs, err := c.Resolve(context.Background(), "example.test", tc.first, opts)
			require.NoError(t, err)
			secondAddrs, err := c.Resolve(
				context.Background(),
				"example.test",
				tc.second,
				opts,
			)
			require.NoError(t, err)

			assert.Equal(t, int32(2), udp.lookups.Load(), "each set of families is looked up")
			assert.NotEqual(t, firstAddrs, secondAddrs)

			_, err = c.Resolve(context.Background(), "example.test", tc.first, opts)
			require.NoError(t, err)
			assert.Equal(t, int32(2), udp.lookups.Load(), "the same families are cached")
		})
	}
}

func TestClient_Resolve_EmptyFamilies(t *testing.T) {
	c, udp, _, _ := newCountingClient(60)
	opts := &config.DNSOptions{Mode: config.DNSModeUDP}

	_, err := c.Resolve(context.Background(), "example.test", 0, opts)

	assert.Error(t, err)
	assert.Zero(t, udp.lookups.Load())
}

func TestClient_CacheHonoursTTL(t *testing.T) {
	opts := &config.DNSOptions{
		Mode: config.DNSModeUDP,
		Addr: config.MustParseTCPAddr("192.0.2.53:53"),
	}

	t.Run("cached for the record TTL", func(t *testing.T) {
		c, udp, _, _ := newCountingClient(1)
		for range 2 {
			_, err := c.Resolve(
				context.Background(),
				"example.test",
				config.IPFamilyIPv4,
				opts,
			)
			require.NoError(t, err)
		}
		assert.Equal(t, int32(1), udp.lookups.Load())

		time.Sleep(1100 * time.Millisecond)
		_, err := c.Resolve(context.Background(), "example.test", config.IPFamilyIPv4, opts)
		require.NoError(t, err)
		assert.Equal(t, int32(2), udp.lookups.Load())
	})

	t.Run("a TTL above 2^31-1 is not cached", func(t *testing.T) {
		c, udp, _, _ := newCountingClient(math.MaxUint32)
		for range 2 {
			_, err := c.Resolve(
				context.Background(),
				"example.test",
				config.IPFamilyIPv4,
				opts,
			)
			require.NoError(t, err)
		}
		assert.Equal(t, int32(2), udp.lookups.Load())
	})

	t.Run("a zero TTL is not cached", func(t *testing.T) {
		c, udp, _, _ := newCountingClient(0)
		for range 2 {
			_, err := c.Resolve(
				context.Background(),
				"example.test",
				config.IPFamilyIPv4,
				opts,
			)
			require.NoError(t, err)
		}
		assert.Equal(t, int32(2), udp.lookups.Load())
	})
}

func TestClient_SystemCachedForFixedTTL(t *testing.T) {
	assert.Equal(t, 30*time.Second, systemCacheTTL)

	c, _, _, system := newCountingClient(60)
	c.systemTTL = time.Second
	opts := &config.DNSOptions{Mode: config.DNSModeSystem}

	for range 2 {
		_, err := c.Resolve(context.Background(), "example.test", config.IPFamilyIPv4, opts)
		require.NoError(t, err)
	}
	assert.Equal(t, int32(1), system.lookups.Load())

	time.Sleep(c.systemTTL + 100*time.Millisecond)
	_, err := c.Resolve(context.Background(), "example.test", config.IPFamilyIPv4, opts)
	require.NoError(t, err)
	assert.Equal(t, int32(2), system.lookups.Load())
}

func TestRecordCacheTTL(t *testing.T) {
	tcs := []struct {
		ttl  uint32
		want time.Duration
	}{
		{0, 0},
		{60, time.Minute},
		{86400, 24 * time.Hour},
		{2 * 86400, 24 * time.Hour}, // capped at a day
		{math.MaxInt32, 24 * time.Hour},
		{math.MaxInt32 + 1, 0}, // RFC 2181, section 8
		{math.MaxUint32, 0},
	}
	for _, tc := range tcs {
		assert.Equal(t, tc.want, recordCacheTTL(tc.ttl), tc.ttl)
	}
}

// answerResolver is a backend that answers every lookup with the slice
// answer itself, as a backend does with the answer it hands to the cache.
type answerResolver struct{ answer []netip.Addr }

func (r *answerResolver) resolve(
	_ context.Context,
	_, _ string,
	_ []uint16,
) ([]netip.Addr, uint32, error) {
	return r.answer, 60, nil
}

func newAnswerClient(answer []netip.Addr) (*Client, *config.DNSOptions) {
	c := NewClient(zerolog.Nop(), nil)
	c.udp = &answerResolver{answer: answer}
	return c, &config.DNSOptions{
		Mode: config.DNSModeUDP,
		Addr: config.MustParseTCPAddr("192.0.2.53:53"),
	}
}

// The addresses of a name are unmapped and stripped of zones, on a cache
// miss and on a cache hit.
func TestResolve_AnswerForm(t *testing.T) {
	c, opts := newAnswerClient([]netip.Addr{
		netip.MustParseAddr("fe80::1%en0"),
		netip.MustParseAddr("::ffff:192.0.2.1"),
	})
	want := []netip.Addr{
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("192.0.2.1"),
	}

	for _, phase := range []string{"miss", "hit"} {
		got, err := c.Resolve(context.Background(), "a.test", config.IPFamilyIPv4, opts)

		require.NoError(t, err, phase)
		assert.Equal(t, want, got, phase)
	}
}

// A caller that changes its answer changes neither the cached answer nor
// the backend's slice.
func TestResolve_DoesNotAliasAnswer(t *testing.T) {
	answer := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	c, opts := newAnswerClient(answer)
	other := netip.MustParseAddr("198.51.100.1")

	for _, phase := range []string{"miss", "hit"} {
		got, err := c.Resolve(context.Background(), "a.test", config.IPFamilyIPv4, opts)
		require.NoError(t, err, phase)
		require.Len(t, got, 1, phase)
		got[0] = other
	}

	assert.Equal(t, netip.MustParseAddr("192.0.2.1"), answer[0])
	got, err := c.Resolve(context.Background(), "a.test", config.IPFamilyIPv4, opts)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, got)
}
