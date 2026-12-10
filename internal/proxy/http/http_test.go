package http

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/proto"
	"github.com/xvzc/spoofdpi/internal/proxy"
)

// clientHelloRecord returns a Client Hello record for www.google.com.
func clientHelloRecord(t *testing.T) []byte {
	t.Helper()
	raw, err := proto.NewTLSFakeClientHello("www.google.com", 0)
	require.NoError(t, err)
	return raw
}

func TestProxy_StopsWithIdleConnection(t *testing.T) {
	var logs bytes.Buffer
	logger := zerolog.New(zerolog.SyncWriter(&logs))
	listenAddr := net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
	p := &Proxy{
		logger:     logger,
		listenAddr: listenAddr,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, p.Start(ctx))

	served := make(chan error, 1)
	go func() { served <- p.Wait() }()

	// The client sends nothing, so its handler waits in the request read.
	client, err := net.Dial("tcp", p.listener.Addr().String())
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	require.Eventually(t, func() bool { return p.ActiveConns() == 1 },
		time.Second, 5*time.Millisecond)

	start := time.Now()
	cancel()

	select {
	case err := <-served:
		assert.NoError(t, err)
		assert.Less(t, time.Since(start), 2*time.Second)
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after ctx was cancelled")
	}

	require.NoError(t, client.SetReadDeadline(time.Now().Add(time.Second)))
	_, err = client.Read(make([]byte, 1))
	require.Error(t, err)
	var netErr net.Error
	if errors.As(err, &netErr) {
		assert.False(t, netErr.Timeout(), "the client must see the conn closed")
	}

	// Wait has returned, so every handler has finished logging.
	assert.Empty(t, logs.String(), "closing an idle conn at shutdown logs nothing")
}

func TestProxy_StartAddressInUse(t *testing.T) {
	taken, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer func() { _ = taken.Close() }()

	listenAddr := *taken.Addr().(*net.TCPAddr)
	p := &Proxy{
		logger:     zerolog.Nop(),
		listenAddr: listenAddr,
	}

	assert.Error(t, p.Start(context.Background()))
	assert.NoError(t, p.Wait(), "Wait returns at once after a failed Start")
}

// fakeResolver answers every lookup with addrs and err, and records the
// DNS options of each lookup.
type fakeResolver struct {
	addrs []netip.Addr
	err   error

	lookups []*config.DNSOptions
}

func (r *fakeResolver) Resolve(
	_ context.Context,
	_ string,
	_ config.IPFamily,
	opts *config.DNSOptions,
) ([]netip.Addr, error) {
	r.lookups = append(r.lookups, opts)
	return r.addrs, r.err
}

// newTestProxy returns a Proxy that resolves names with resolver and
// selects settings from rules over base. listenAddr is the address the
// proxy takes as its own when it checks a destination.
func newTestProxy(
	t *testing.T,
	logger zerolog.Logger,
	resolver proxy.NameResolver,
	rules config.RuleSets,
	base *config.RuntimeConfig,
	listenAddr net.TCPAddr,
) *Proxy {
	t.Helper()
	policy, err := proxy.NewPolicy(base, rules, nil)
	require.NoError(t, err)
	hosts := &proxy.HostResolver{Policy: policy, Names: resolver}
	return NewProxy(
		logger,
		NewHTTPHandler(logger, hosts, listenAddr),
		NewHTTPSHandler(
			logger,
			desync.NewTLSDesyncer(zerolog.Nop(), nil, nil, nil, nil),
			proxy.NewTLSAlertWatcher(),
			hosts,
			listenAddr,
		),
		listenAddr,
		0,
	)
}

// runConn runs p.handleNewConnection on one end of a pipe and returns the
// other end, and a channel that is closed when the handler returns.
func runConn(t *testing.T, p *Proxy) (net.Conn, <-chan struct{}) {
	t.Helper()

	client, srv := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))

	done := make(chan struct{})
	go func() {
		p.handleNewConnection(context.Background(), srv)
		close(done)
	}()

	return client, done
}

// startTCPEcho runs a loopback TCP server that echoes what it reads, and
// counts the connections it accepts.
func startTCPEcho(t *testing.T) (*net.TCPAddr, *atomic.Int32) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	return ln.Addr().(*net.TCPAddr), &accepted
}

// readStatus reads the head of one HTTP response from r and returns its
// status, such as "200 Connection Established".
func readStatus(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	res, err := http.ReadResponse(r, nil)
	require.NoError(t, err)
	return res.Status
}

// connectRequest returns a CONNECT request for host and port.
func connectRequest(host string, port int) string {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
}

// getRequest returns a proxy GET request for path on host and port.
func getRequest(host string, port int, path string) string {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	return "GET http://" + target + path + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
}

func TestProxy_HandleNewConnection_RuleSelection(t *testing.T) {
	rules := config.RuleSets{
		DNS: []config.Rule[config.DNSOptions]{
			kindRule("domain rule", []string{"rule.test"}, nil,
				config.DNSOptions{HTTPSURL: "rule"}),
		},
		Conn: []config.Rule[config.ConnOptions]{
			kindRule(
				"addr rule",
				nil,
				[]string{"127.0.0.0/8"},
				config.ConnOptions{IPFamilies: bothFamilies},
			),
		},
	}
	// Every request goes to the proxy's own port at a loopback address, so
	// it is refused with a 403 after its rules are selected, and nothing is
	// dialed. The trace "match" summary names the matched rules.
	self := net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}

	tcs := []struct {
		name        string
		host        string
		addrs       []netip.Addr // what the resolver answers
		lookupErr   error        // the resolver's error
		wantReply   string       // the head of the reply
		wantLookup  string       // HTTPSURL tag of the lookup's options, "" for none
		wantLogPart string
	}{
		{
			name:        "lookup error is a bad gateway",
			host:        "other.test",
			lookupErr:   errors.New("lookup failed"),
			wantReply:   "HTTP/1.1 502",
			wantLookup:  "base",
			wantLogPart: "dns lookup failed for other.test",
		},
		{
			name:        "domain rule is selected and sets the lookup options",
			host:        "rule.test",
			addrs:       []netip.Addr{netip.MustParseAddr("::1")},
			wantReply:   "HTTP/1.1 403",
			wantLookup:  "rule",
			wantLogPart: `"rules":[{"rule":"","name":"domain rule","by":"domain"`,
		},
		{
			name:        "address rule is selected for a resolved name",
			host:        "other.test",
			addrs:       []netip.Addr{netip.MustParseAddr("127.0.0.7")},
			wantReply:   "HTTP/1.1 403",
			wantLookup:  "base",
			wantLogPart: `"rules":[{"rule":"","name":"addr rule","by":"addr"`,
		},
		{
			name:        "empty host is a bad gateway",
			host:        "",
			wantReply:   "HTTP/1.1 502",
			wantLogPart: "dns lookup failed for ",
		},
		{
			name:        "ip literal is not looked up",
			host:        "127.0.0.1",
			wantReply:   "HTTP/1.1 403",
			wantLogPart: `skipping dns lookup for non-domain host \"127.0.0.1\"`,
		},
	}

	requests := []struct {
		method string
		build  func(host string) string
	}{
		{"CONNECT", func(host string) string { return connectRequest(host, self.Port) }},
		{"GET", func(host string) string { return getRequest(host, self.Port, "/") }},
	}

	for _, req := range requests {
		for _, tc := range tcs {
			t.Run(req.method+"/"+tc.name, func(t *testing.T) {
				base := baseWithFamily(bothFamilies)
				base.DNS.HTTPSURL = "base"
				resolver := &fakeResolver{addrs: tc.addrs, err: tc.lookupErr}

				var logs bytes.Buffer
				p := newTestProxy(
					t,
					zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.TraceLevel),
					resolver,
					rules,
					base,
					self,
				)

				client, done := runConn(t, p)
				_, err := client.Write([]byte(req.build(tc.host)))
				require.NoError(t, err)

				reply, _ := io.ReadAll(client)
				<-done

				assert.True(t, strings.HasPrefix(string(reply), tc.wantReply),
					"reply %q", reply)

				if tc.wantLookup == "" {
					assert.Empty(t, resolver.lookups)
				} else if assert.Len(t, resolver.lookups, 1) {
					assert.Equal(t, tc.wantLookup, resolver.lookups[0].HTTPSURL)
				}

				if tc.wantLogPart != "" {
					assert.Contains(t, logs.String(), tc.wantLogPart)
				}
			})
		}
	}
}

func TestProxy_HandleNewConnection_PlainHTTP(t *testing.T) {
	echo, accepted := startTCPEcho(t)
	resolver := &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	p := newTestProxy(
		t,
		zerolog.Nop(),
		resolver,
		config.RuleSets{},
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConn(t, p)
	_, err := client.Write([]byte(getRequest("origin.test", echo.Port, "/path")))
	require.NoError(t, err)

	// The upstream echoes back the request the proxy forwarded to it.
	fwd, err := http.ReadRequest(bufio.NewReader(client))
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, fwd.Method)
	assert.Equal(t, "/path", fwd.URL.Path)
	assert.Equal(t, net.JoinHostPort("origin.test", strconv.Itoa(echo.Port)), fwd.Host)

	_ = client.Close()
	<-done

	assert.Equal(t, int32(1), accepted.Load())
	assert.Len(t, resolver.lookups, 1)
}

func TestProxy_HandleNewConnection_Connect(t *testing.T) {
	echo, accepted := startTCPEcho(t)
	resolver := &fakeResolver{}
	p := newTestProxy(
		t,
		zerolog.Nop(),
		resolver,
		config.RuleSets{},
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConn(t, p)
	br := bufio.NewReader(client)
	_, err := client.Write([]byte(connectRequest(echo.IP.String(), echo.Port)))
	require.NoError(t, err)

	assert.Equal(t, "200 Connection Established", readStatus(t, br))

	// The ClientHello reaches the upstream, which echoes it back.
	hello := clientHelloRecord(t)
	_, err = client.Write(hello)
	require.NoError(t, err)
	got := make([]byte, len(hello))
	_, err = io.ReadFull(br, got)
	require.NoError(t, err)
	assert.Equal(t, hello, got)

	// Then the conns are tunneled.
	_, err = client.Write([]byte("ping"))
	require.NoError(t, err)
	got = make([]byte, 4)
	_, err = io.ReadFull(br, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got))

	_ = client.Close()
	<-done

	assert.Equal(t, int32(1), accepted.Load())
	assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
}

// A CONNECT to a link-local address with its zone, encoded as RFC 6874
// does, reaches the address through the interface the zone names.
func TestProxy_HandleNewConnection_ConnectLinkLocal(t *testing.T) {
	ln := listenLinkLocalLoopback(t)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	echo := ln.Addr().(*net.TCPAddr)

	resolver := &fakeResolver{err: errors.New("lookup failed")}
	p := newTestProxy(
		t,
		zerolog.Nop(),
		resolver,
		config.RuleSets{},
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConn(t, p)
	br := bufio.NewReader(client)
	host := echo.IP.String() + "%25" + echo.Zone
	_, err := client.Write([]byte(connectRequest(host, echo.Port)))
	require.NoError(t, err)
	assert.Equal(t, "200 Connection Established", readStatus(t, br))

	// The ClientHello reaches the upstream, which echoes it back.
	hello := clientHelloRecord(t)
	_, err = client.Write(hello)
	require.NoError(t, err)
	got := make([]byte, len(hello))
	_, err = io.ReadFull(br, got)
	require.NoError(t, err)
	assert.Equal(t, hello, got)

	_ = client.Close()
	<-done
	assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
}

// A destination at the proxy's own address gets a 403, and then the conn
// is closed without dialing anything.
func TestProxy_HandleNewConnection_ForbiddenSelf(t *testing.T) {
	requests := []struct {
		method string
		build  func(addr *net.TCPAddr) string
	}{
		{"CONNECT", func(addr *net.TCPAddr) string {
			return connectRequest(addr.IP.String(), addr.Port)
		}},
		{"GET", func(addr *net.TCPAddr) string {
			return getRequest(addr.IP.String(), addr.Port, "/")
		}},
	}

	for _, req := range requests {
		t.Run(req.method, func(t *testing.T) {
			echo, accepted := startTCPEcho(t)
			p := newTestProxy(
				t,
				zerolog.Nop(),
				&fakeResolver{},
				config.RuleSets{},
				baseWithFamily(bothFamilies),
				*echo, // the destination is the proxy itself
			)

			client, done := runConn(t, p)
			br := bufio.NewReader(client)
			_, err := client.Write([]byte(req.build(echo)))
			require.NoError(t, err)

			assert.Equal(t, "403 Forbidden", readStatus(t, br))
			rest, err := io.ReadAll(br)
			require.NoError(t, err, "the conn is closed after the 403")
			assert.Empty(t, rest)
			<-done

			assert.Equal(t, int32(0), accepted.Load(), "the upstream is not dialed")
		})
	}
}

// An unspecified destination, which Go dials as the local host, gets a 403
// on any port, and is not dialed.
func TestProxy_HandleNewConnection_ForbiddenUnspecified(t *testing.T) {
	echo, accepted := startTCPEcho(t)
	listens := []struct {
		name   string
		listen net.TCPAddr
	}{
		{"the listen port", *echo},
		{"another port", net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}},
	}

	for _, host := range []string{"0.0.0.0", "::"} {
		for _, l := range listens {
			for _, build := range []func(string, int) string{
				connectRequest,
				func(host string, port int) string { return getRequest(host, port, "/") },
			} {
				p := newTestProxy(
					t,
					zerolog.Nop(),
					&fakeResolver{},
					config.RuleSets{},
					baseWithFamily(bothFamilies),
					l.listen,
				)
				req := build(host, echo.Port)
				t.Run(host+" on "+l.name+": "+strings.Fields(req)[0], func(t *testing.T) {
					client, done := runConn(t, p)
					br := bufio.NewReader(client)
					_, err := client.Write([]byte(req))
					require.NoError(t, err)

					// require: a tunnel opened by mistake would keep done
					// open.
					require.Equal(t, "403 Forbidden", readStatus(t, br))
					<-done
				})
			}
		}
	}

	assert.Equal(t, int32(0), accepted.Load(), "the upstream is not dialed")
}

// startHTTPOrigin runs a loopback HTTP/1.1 server that answers every request
// with "200 OK" and sends each request it reads on the returned channel. It
// keeps a connection open between requests unless a request asks to close
// it, and counts the connections it accepts.
func startHTTPOrigin(t *testing.T) (*net.TCPAddr, *atomic.Int32, <-chan *http.Request) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	var accepted atomic.Int32
	reqs := make(chan *http.Request, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					reqs <- req
					res := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
					if req.Close {
						res += "Connection: close\r\n"
					}
					if _, err := io.WriteString(conn, res+"\r\nok"); err != nil || req.Close {
						return
					}
				}
			}()
		}
	}()

	return ln.Addr().(*net.TCPAddr), &accepted, reqs
}

// A bracketed IPv6 literal without a port is an address, not a name to
// look up.
func TestProxy_HandleNewConnection_BracketedHostWithoutPort(t *testing.T) {
	requests := []struct {
		req         string
		defaultPort int
	}{
		{"GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n", 80},
		{"CONNECT [::1] HTTP/1.1\r\nHost: [::1]\r\n\r\n", 443},
	}
	for _, r := range requests {
		t.Run(strings.Fields(r.req)[0], func(t *testing.T) {
			resolver := &fakeResolver{err: errors.New("lookup failed")}
			// The proxy listens on the request's default port, so the
			// loopback address ::1 at that port is the proxy itself: it is
			// refused before any dial, and the test reaches no local
			// service.
			p := newTestProxy(
				t,
				zerolog.Nop(),
				resolver,
				config.RuleSets{},
				baseWithFamily(bothFamilies),
				net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: r.defaultPort},
			)

			client, done := runConn(t, p)
			_, err := client.Write([]byte(r.req))
			require.NoError(t, err)

			// A 403 shows the host was taken as the address ::1; a 502
			// would mean it went to the resolver.
			reply, err := io.ReadAll(client)
			require.NoError(t, err)
			<-done

			assert.True(
				t,
				strings.HasPrefix(string(reply), "HTTP/1.1 403"),
				"reply %q",
				reply,
			)
			assert.Empty(t, resolver.lookups, "an ip literal is not looked up")
		})
	}
}

// A plain request is forwarded with "Connection: close", and the client conn
// is closed after the response, so a later request comes on a new conn and
// gets its own rule.
func TestProxy_HandleNewConnection_PlainRequestClosesConn(t *testing.T) {
	origin, accepted, reqs := startHTTPOrigin(t)
	resolver := &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	rules := config.RuleSets{Conn: []config.Rule[config.ConnOptions]{
		kindRule(
			"second",
			[]string{"second.test"},
			nil,
			config.ConnOptions{IPFamilies: bothFamilies},
		),
	}}
	var logs bytes.Buffer
	p := newTestProxy(
		t,
		zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.TraceLevel),
		resolver,
		rules,
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)
	// The trace "match" summary names the rule selected for a request.
	const secondMatched = `"name":"second"`

	first := net.JoinHostPort("first.test", strconv.Itoa(origin.Port))
	client, done := runConn(t, p)
	br := bufio.NewReader(client)
	_, err := client.Write([]byte("GET http://" + first + "/one HTTP/1.1\r\n" +
		"Host: " + first + "\r\n" +
		"Connection: keep-alive\r\n" +
		"Keep-Alive: timeout=5\r\n" +
		"Proxy-Connection: keep-alive\r\n\r\n"))
	require.NoError(t, err)

	res, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	assert.Equal(t, "200 OK", res.Status)
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	assert.Equal(t, "ok", string(body))

	rest, err := io.ReadAll(br)
	require.NoError(t, err, "the conn is closed after the response")
	assert.Empty(t, rest)
	<-done

	fwd := <-reqs
	assert.Equal(t, "/one", fwd.URL.Path)
	assert.Equal(t, []string{"close"}, fwd.Header.Values("Connection"))
	assert.Empty(t, fwd.Header.Values("Keep-Alive"))
	assert.Empty(t, fwd.Header.Values("Proxy-Connection"))
	assert.NotContains(t, logs.String(), secondMatched)

	// The second request comes on a new conn, where its rule is selected.
	client, done = runConn(t, p)
	br = bufio.NewReader(client)
	_, err = client.Write([]byte(getRequest("second.test", origin.Port, "/two")))
	require.NoError(t, err)
	res, err = http.ReadResponse(br, nil)
	require.NoError(t, err)
	assert.Equal(t, "200 OK", res.Status)
	_, err = io.ReadAll(br)
	require.NoError(t, err)
	<-done

	assert.Equal(t, "/two", (<-reqs).URL.Path)
	assert.Contains(t, logs.String(), secondMatched)
	assert.Equal(t, int32(2), accepted.Load())
	assert.Len(t, resolver.lookups, 2, "each request is looked up")
}

// A second request pipelined on the conn of a first one is not forwarded:
// it would reach its host on the first one's remote conn, without its own
// rule.
func TestProxy_HandleNewConnection_PipelinedRequestIsDropped(t *testing.T) {
	origin, accepted, reqs := startHTTPOrigin(t)
	resolver := &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	rules := config.RuleSets{Conn: []config.Rule[config.ConnOptions]{
		kindRule(
			"second",
			[]string{"second.test"},
			nil,
			config.ConnOptions{IPFamilies: bothFamilies},
		),
	}}
	var logs bytes.Buffer
	p := newTestProxy(
		t,
		zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.TraceLevel),
		resolver,
		rules,
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConn(t, p)
	_, err := client.Write([]byte(
		getRequest("first.test", origin.Port, "/one") +
			getRequest("second.test", origin.Port, "/two"),
	))
	require.NoError(t, err)

	_, err = io.ReadAll(client)
	require.NoError(t, err)
	<-done

	assert.Equal(t, "/one", (<-reqs).URL.Path)
	assert.Len(t, resolver.lookups, 1, "the second request is not looked up")
	assert.NotContains(t, logs.String(), `"name":"second"`,
		"no rule is selected for the second request")
	assert.Equal(t, int32(1), accepted.Load())
	select {
	case fwd := <-reqs:
		t.Fatalf("the second request reached the origin: %s", fwd.URL)
	default:
	}
}

// A request that upgrades the conn is forwarded as is, and then the conns
// are tunneled.
func TestProxy_HandleNewConnection_PlainUpgradeTunnels(t *testing.T) {
	echo, accepted := startTCPEcho(t)
	p := newTestProxy(
		t,
		zerolog.Nop(),
		&fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		config.RuleSets{},
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	target := net.JoinHostPort("origin.test", strconv.Itoa(echo.Port))
	client, done := runConn(t, p)
	br := bufio.NewReader(client)
	_, err := client.Write([]byte("GET http://" + target + "/ws HTTP/1.1\r\n" +
		"Host: " + target + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n\r\n"))
	require.NoError(t, err)

	// The upstream echoes back the request the proxy forwarded to it.
	fwd, err := http.ReadRequest(br)
	require.NoError(t, err)
	assert.Equal(t, []string{"Upgrade"}, fwd.Header.Values("Connection"))
	assert.Equal(t, "websocket", fwd.Header.Get("Upgrade"))

	_, err = client.Write([]byte("ping"))
	require.NoError(t, err)
	got := make([]byte, 4)
	_, err = io.ReadFull(br, got)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(got))

	_ = client.Close()
	<-done

	assert.Equal(t, int32(1), accepted.Load())
}

// startUnreachableTCP returns the address of a loopback listener that never
// accepts and whose backlog is full, so a connect to it does not complete,
// for longer than any timeout a test sets, until the connect is canceled.
func startUnreachableTCP(t *testing.T) *net.TCPAddr {
	t.Helper()

	// FreeBSD (syncookies on by default) completes or fails a connect to a
	// listener with a full backlog at once, so no connect hangs there.
	if runtime.GOOS == "freebsd" {
		t.Skip("a full listen backlog does not stall connects on FreeBSD")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	addr := ln.Addr().String()

	// Connect until one does not complete, which is when the backlog is full.
	const maxConns = 1 << 16
	for range maxConns {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return ln.Addr().(*net.TCPAddr)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	t.Fatal("the listener backlog did not fill up")
	return nil
}

// A plain request is dialed with the TCP timeout of its connection rule:
// against a target the connect never completes at, the rule's
// short timeout ends the dial with a prompt 502, while the base config,
// which has no timeout, keeps dialing.
func TestProxy_HandleNewConnection_PlainDialTimeoutFromRule(t *testing.T) {
	unreachable := startUnreachableTCP(t)
	const ruleTimeout = 100 * time.Millisecond
	rules := config.RuleSets{Conn: []config.Rule[config.ConnOptions]{
		kindRule("slow", []string{"slow.test"}, nil,
			config.ConnOptions{TCPTimeout: ruleTimeout, IPFamilies: bothFamilies}),
	}}
	p := newTestProxy(
		t,
		zerolog.Nop(),
		&fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		rules,
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	t.Run("rule timeout ends the dial", func(t *testing.T) {
		client, done := runConn(t, p)
		started := time.Now()
		_, err := client.Write([]byte(getRequest("slow.test", unreachable.Port, "/")))
		require.NoError(t, err)

		reply, err := io.ReadAll(client)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(string(reply), "HTTP/1.1 502"), "reply %q", reply)
		assert.GreaterOrEqual(t, time.Since(started), ruleTimeout)
		<-done
	})

	t.Run("base config keeps dialing", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		client, srv := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		done := make(chan struct{})
		go func() {
			p.handleNewConnection(ctx, srv)
			close(done)
		}()

		_, err := client.Write([]byte(getRequest("base.test", unreachable.Port, "/")))
		require.NoError(t, err)

		// Ten times the rule's timeout has passed without the dial ending.
		select {
		case <-done:
			t.Fatal("the dial without a timeout ended")
		case <-time.After(10 * ruleTimeout):
		}

		// Canceling the dial is what ends it, with the 502 the client reads.
		cancel()
		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		reply, err := io.ReadAll(client)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(string(reply), "HTTP/1.1 502"), "reply %q", reply)
		<-done
	})
}

// listenLinkLocalLoopback returns a TCP listener on the IPv6 link-local
// address of a loopback interface, such as fe80::1%lo0, or skips the test
// when the host has none.
func listenLinkLocalLoopback(t *testing.T) net.Listener {
	t.Helper()

	ifaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP.To4() != nil || !ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			host := ipNet.IP.String() + "%" + iface.Name
			ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err == nil {
				return ln
			}
		}
	}
	t.Skip("no IPv6 link-local address on a loopback interface")
	return nil
}

// A client that sends no complete request in time, such as a SOCKS5 client
// that waits for the reply to its greeting, is closed.
func TestProxy_HandleNewConnection_RequestTimeout(t *testing.T) {
	p := newTestProxy(
		t,
		zerolog.Nop(),
		&fakeResolver{},
		config.RuleSets{},
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)
	p.requestTimeout = 50 * time.Millisecond

	client, done := runConn(t, p)
	_, err := client.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)

	_, err = client.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
	<-done
}

// The request timeout bounds only the first request: a tunnel that stays
// idle for longer is kept.
func TestProxy_HandleNewConnection_RequestTimeoutSparesTunnel(t *testing.T) {
	echo, _ := startTCPEcho(t)
	p := newTestProxy(
		t,
		zerolog.Nop(),
		&fakeResolver{},
		config.RuleSets{},
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)
	// Long enough for the CONNECT request to arrive in time on a slow machine.
	p.requestTimeout = time.Second

	client, done := runConn(t, p)
	br := bufio.NewReader(client)
	_, err := client.Write([]byte(connectRequest(echo.IP.String(), echo.Port)))
	require.NoError(t, err)
	assert.Equal(t, "200 Connection Established", readStatus(t, br))

	time.Sleep(2 * p.requestTimeout)

	// The ClientHello, sent after the timeout, reaches the upstream, which
	// echoes it back.
	hello := clientHelloRecord(t)
	_, err = client.Write(hello)
	require.NoError(t, err)
	got := make([]byte, len(hello))
	_, err = io.ReadFull(br, got)
	require.NoError(t, err)
	assert.Equal(t, hello, got)

	_ = client.Close()
	<-done
}

// A client may send the ClientHello in the same write as the CONNECT
// request, without waiting for the 200; the proxy then holds it in the
// buffer it read the request with. It reaches the upstream intact.
func TestProxy_HandleNewConnection_ConnectWithEarlyData(t *testing.T) {
	echo, _ := startTCPEcho(t)
	p := newTestProxy(
		t,
		zerolog.Nop(),
		&fakeResolver{},
		config.RuleSets{},
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConn(t, p)
	br := bufio.NewReader(client)
	hello := clientHelloRecord(t)
	go func() {
		_, _ = client.Write(
			append([]byte(connectRequest(echo.IP.String(), echo.Port)), hello...),
		)
	}()

	assert.Equal(t, "200 Connection Established", readStatus(t, br))
	got := make([]byte, len(hello))
	_, err := io.ReadFull(br, got)
	require.NoError(t, err)
	assert.Equal(t, hello, got)

	_ = client.Close()
	<-done
}

// A CONNECT request selects its connection rule once, with the requested
// host, and the tls rule of its ClientHello's SNI, which wins over the rule
// of the requested host when the two differ.
func TestProxy_HandleNewConnection_ConnectTLSRuleBySNI(t *testing.T) {
	echo, _ := startTCPEcho(t)
	const host = "origin.test" // the SNI of clientHelloRecord is www.google.com
	rules := config.RuleSets{
		Conn: []config.Rule[config.ConnOptions]{
			kindRule(
				"conn",
				[]string{host},
				nil,
				config.ConnOptions{IPFamilies: bothFamilies},
			),
		},
		TLS: []config.Rule[config.DesyncOptions]{
			kindRule("host rule", []string{host}, nil, config.DesyncOptions{}),
			kindRule("sni rule", []string{"www.google.com"}, nil, config.DesyncOptions{}),
		},
	}
	var logs bytes.Buffer
	p := newTestProxy(
		t,
		zerolog.New(zerolog.SyncWriter(&logs)).Level(zerolog.TraceLevel),
		&fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		rules,
		baseWithFamily(bothFamilies),
		net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
	)

	client, done := runConn(t, p)
	br := bufio.NewReader(client)
	_, err := client.Write([]byte(connectRequest(host, echo.Port)))
	require.NoError(t, err)
	assert.Equal(t, "200 Connection Established", readStatus(t, br))
	hello := clientHelloRecord(t)
	_, err = client.Write(hello)
	require.NoError(t, err)
	_, err = io.ReadFull(br, make([]byte, len(hello)))
	require.NoError(t, err)
	_ = client.Close()
	<-done

	out := logs.String()
	assert.Contains(t, out, `"rules":[{"rule":"","name":"sni rule","by":"sni"`)
	assert.NotContains(t, out, `"name":"host rule"`)
	assert.Equal(t, 1, strings.Count(out, `"kind":"conn"`),
		"the connection rule is selected once")
}

// hopRegistrar records the addresses registered for hop-count learning.
type hopRegistrar struct {
	desync.HopRegistry
	mu         sync.Mutex
	registered [][]netip.Addr
}

func (r *hopRegistrar) Register(_ desync.Proto, addrs []netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registered = append(r.registered, addrs)
}

func (r *hopRegistrar) registrations() [][]netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.registered)
}

// startRegistrationEcho runs a loopback TCP echo server that sends, for
// each connection it accepts, the registrations of hops at that time, so a
// test sees what was registered before the dial.
func startRegistrationEcho(
	t *testing.T,
	hops *hopRegistrar,
) (*net.TCPAddr, <-chan [][]netip.Addr) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	atAccept := make(chan [][]netip.Addr, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			atAccept <- hops.registrations()
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	return ln.Addr().(*net.TCPAddr), atAccept
}

// A CONNECT request registers its destination for hop-count and sequence
// learning once, before the dial, whatever its tls settings: here they send
// no fakes.
func TestProxy_HandleNewConnection_ConnectPreparesPassiveLearning(t *testing.T) {
	hops := &hopRegistrar{}
	echo, atAccept := startRegistrationEcho(t, hops)
	base := baseWithFamily(bothFamilies)
	base.Desync.TLSSkip = true
	policy, err := proxy.NewPolicy(base, config.RuleSets{}, nil)
	require.NoError(t, err)
	listenAddr := net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	h := NewHTTPSHandler(
		zerolog.Nop(),
		desync.NewTLSDesyncer(zerolog.Nop(), nil, hops, nil, nil),
		proxy.NewTLSAlertWatcher(),
		&proxy.HostResolver{Policy: policy, Names: &fakeResolver{}},
		listenAddr,
	)
	p := NewProxy(zerolog.Nop(), NewHTTPHandler(zerolog.Nop(), nil, listenAddr), h,
		listenAddr, 0)

	client, done := runConn(t, p)
	br := bufio.NewReader(client)
	_, err = client.Write([]byte(connectRequest(echo.IP.String(), echo.Port)))
	require.NoError(t, err)
	assert.Equal(t, "200 Connection Established", readStatus(t, br))
	hello := clientHelloRecord(t)
	_, err = client.Write(hello)
	require.NoError(t, err)
	_, err = io.ReadFull(br, make([]byte, len(hello)))
	require.NoError(t, err)
	_ = client.Close()
	<-done

	want := [][]netip.Addr{{netip.MustParseAddr("127.0.0.1")}}
	assert.Equal(t, want, <-atAccept, "registered before the dial")
	assert.Equal(t, want, hops.registrations(), "registered once")
}

// startDualEcho runs TCP echo servers on 127.0.0.1 and [::1] at the same
// port, and counts the connections each accepts. It skips the test when the
// host has no IPv6 loopback or the port is taken on [::1].
func startDualEcho(t *testing.T) (port int, v4, v6 *atomic.Int32) {
	t.Helper()

	ln4, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln4.Close() })
	port = ln4.Addr().(*net.TCPAddr).Port

	ln6, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		t.Skipf("no IPv6 loopback at port %d: %v", port, err)
	}
	t.Cleanup(func() { _ = ln6.Close() })

	serve := func(ln net.Listener, accepted *atomic.Int32) {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}
	v4, v6 = new(atomic.Int32), new(atomic.Int32)
	go serve(ln4, v4)
	go serve(ln6, v6)

	return port, v4, v6
}

// kindRule returns a rule of settings s that matches domains and CIDRs and
// sets every option of its kind, so that it applies s whole.
func kindRule[S any](
	name string,
	domains, cidrs []string,
	s S,
) config.Rule[S] {
	match := config.RuleMatch{Domains: domains}
	for _, c := range cidrs {
		match.CIDRs = append(match.CIDRs, netip.MustParsePrefix(c))
	}
	return config.Rule[S]{Name: name, Match: match, Settings: s, Keys: allRuleKeys[S]()}
}

// allRuleKeys returns the key of every option of the rules of settings S.
func allRuleKeys[S any]() map[string]bool {
	var options [][]string
	switch any(*new(S)).(type) {
	case config.DNSOptions:
		options = append(options, optionKeys(config.DNSRuleOptions.Options))
	case config.ConnOptions:
		options = append(options, optionKeys(config.ConnRuleOptions.Options))
	case config.DesyncOptions:
		options = append(options,
			optionKeys(config.TLSRuleOptions.Options),
			optionKeys(config.QUICRuleOptions.Options),
			optionKeys(config.UDPRuleOptions.Options),
		)
	}
	set := map[string]bool{}
	for _, keys := range options {
		for _, key := range keys {
			set[key] = true
		}
	}
	return set
}

func optionKeys[S any](options []config.RuleOption[S]) []string {
	keys := make([]string, len(options))
	for i, opt := range options {
		keys[i] = opt.Key
	}
	return keys
}

// ipFamilyRule returns the rule sets of one connection rule matching
// domains and cidrs whose ip-families is families, nil when the rule inherits
// the global one.
func ipFamilyRule(domains, cidrs []string, families *config.IPFamily) config.RuleSets {
	var s config.ConnOptions
	if families != nil {
		s.IPFamilies = *families
	}
	r := kindRule("rule", domains, cidrs, s)
	if families == nil {
		delete(r.Keys, "ip-families")
	}
	return config.RuleSets{Conn: []config.Rule[config.ConnOptions]{r}}
}

// bothFamilies is the ip-families of both IPv4 and IPv6, the default.
const bothFamilies = config.IPFamilyIPv4 | config.IPFamilyIPv6

// baseWithFamily returns a base config whose ip-families is families, and is
// otherwise zero.
func baseWithFamily(families config.IPFamily) *config.RuntimeConfig {
	return &config.RuntimeConfig{Conn: config.ConnOptions{IPFamilies: families}}
}

// A connection uses only the addresses of its merged ip-families, whether its
// rule matches by name or by address, or it inherits the global one: an
// address literal of another family gets a 502, and the addresses of a name
// of another family are not dialed. An IPv4-mapped literal is IPv4.
func TestProxy_HandleNewConnection_IPFamily(t *testing.T) {
	ipv4, ipv6 := config.IPFamilyIPv4, config.IPFamilyIPv6
	both := ipv4 | ipv6
	port, v4, v6 := startDualEcho(t)

	loopback6 := []string{"::1/128"}
	loopback4 := []string{"127.0.0.0/8"}
	byName := []string{"dual.test"}
	dual := []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}
	only6 := []netip.Addr{netip.MustParseAddr("::1")}

	tcs := []struct {
		name     string
		base     config.IPFamily
		rules    config.RuleSets
		host     string
		answer   []netip.Addr
		wantFail bool
		wantV4   int32
		wantV6   int32
	}{
		{
			"ipv4 refuses an IPv6 literal",
			both,
			ipFamilyRule(nil, loopback6, &ipv4),
			"::1",
			nil,
			true,
			0,
			0,
		},
		{
			"ipv4 drops the IPv6 addresses of a name",
			both,
			ipFamilyRule(byName, nil, &ipv4),
			"dual.test",
			dual,
			false,
			1,
			0,
		},
		{
			"ipv4 refuses a name with IPv6 addresses only",
			both,
			ipFamilyRule(byName, nil, &ipv4),
			"dual.test",
			only6,
			true,
			0,
			0,
		},
		{
			"ipv6 drops the IPv4 addresses of a name",
			both,
			ipFamilyRule(byName, nil, &ipv6),
			"dual.test",
			dual,
			false,
			0,
			1,
		},
		{
			"ipv6 refuses an IPv4-mapped literal",
			both,
			ipFamilyRule(nil, loopback4, &ipv6),
			"::ffff:127.0.0.1",
			nil,
			true,
			0,
			0,
		},
		{
			"ipv4 proxies an IPv4-mapped literal",
			both,
			ipFamilyRule(nil, loopback4, &ipv4),
			"::ffff:127.0.0.1",
			nil,
			false,
			1,
			0,
		},
		{
			"an inherited ipv4 refuses an IPv6 literal",
			ipv4,
			ipFamilyRule(nil, loopback6, nil),
			"::1",
			nil,
			true,
			0,
			0,
		},
		{
			"an inherited both proxies an IPv6 literal",
			both,
			ipFamilyRule(nil, loopback6, nil),
			"::1",
			nil,
			false,
			0,
			1,
		},
		{
			"a rule's both widens the global ipv4",
			ipv4,
			ipFamilyRule(nil, loopback6, &both),
			"::1",
			nil,
			false,
			0,
			1,
		},
	}

	for _, tc := range tcs {
		for _, connect := range []bool{false, true} {
			method := "GET"
			if connect {
				method = "CONNECT"
			}
			t.Run(method+" "+tc.name, func(t *testing.T) {
				v4Before, v6Before := v4.Load(), v6.Load()

				p := newTestProxy(
					t,
					zerolog.Nop(),
					&fakeResolver{addrs: tc.answer},
					tc.rules,
					baseWithFamily(tc.base),
					net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1},
				)

				client, done := runConn(t, p)
				br := bufio.NewReader(client)
				req := getRequest(tc.host, port, "/")
				if connect {
					req = connectRequest(tc.host, port)
				}
				_, err := client.Write([]byte(req))
				require.NoError(t, err)

				switch {
				case tc.wantFail:
					assert.Equal(t, "502 Bad Gateway", readStatus(t, br))
				case connect:
					assert.Equal(t, "200 Connection Established", readStatus(t, br))
					// The ClientHello reaches the upstream, which echoes it.
					hello := clientHelloRecord(t)
					_, err = client.Write(hello)
					require.NoError(t, err)
					_, err = io.ReadFull(br, make([]byte, len(hello)))
					require.NoError(t, err)
				default:
					// The upstream echoes back the forwarded request.
					fwd, err := http.ReadRequest(br)
					require.NoError(t, err)
					assert.Equal(t, http.MethodGet, fwd.Method)
				}

				_ = client.Close()
				<-done

				assert.Equal(t, tc.wantV4, v4.Load()-v4Before, "IPv4 connections")
				assert.Equal(t, tc.wantV6, v6.Load()-v6Before, "IPv6 connections")
			})
		}
	}
}

// The proxy refuses its own address and an unspecified address before the
// ip-families filter applies, so a destination that is the proxy itself gets
// a 403 whether or not the filter would also refuse it, and the answers
// that the filter would drop still count.
func TestProxy_HandleNewConnection_SelfBeforeIPFamily(t *testing.T) {
	ipv4 := config.IPFamilyIPv4
	port, v4, v6 := startDualEcho(t)

	loopback6 := []string{"::1/128"}
	byName := []string{"dual.test"}
	unspecifiedAndV4 := []netip.Addr{
		netip.MustParseAddr("::"),
		netip.MustParseAddr("127.0.0.1"),
	}

	tcs := []struct {
		name       string
		rules      config.RuleSets
		host       string
		answer     []netip.Addr
		listenPort int
	}{
		{
			"ipv4 refuses the proxy's own IPv6 literal as self",
			ipFamilyRule(nil, loopback6, &ipv4),
			"::1",
			nil,
			port,
		},
		{
			"an inherited ipv4 refuses the proxy's own IPv6 literal as self",
			ipFamilyRule(nil, loopback6, nil),
			"::1",
			nil,
			port,
		},
		{
			"ipv4 refuses a name answered with :: as unspecified",
			ipFamilyRule(byName, nil, &ipv4),
			"dual.test",
			unspecifiedAndV4,
			1,
		},
		{
			"an inherited ipv4 refuses a name answered with :: as unspecified",
			ipFamilyRule(byName, nil, nil),
			"dual.test",
			unspecifiedAndV4,
			1,
		},
	}

	for _, tc := range tcs {
		for _, connect := range []bool{false, true} {
			method := "GET"
			if connect {
				method = "CONNECT"
			}
			t.Run(method+" "+tc.name, func(t *testing.T) {
				v4Before, v6Before := v4.Load(), v6.Load()

				p := newTestProxy(
					t,
					zerolog.Nop(),
					&fakeResolver{addrs: tc.answer},
					tc.rules,
					baseWithFamily(ipv4),
					net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tc.listenPort},
				)

				client, done := runConn(t, p)
				br := bufio.NewReader(client)
				req := getRequest(tc.host, port, "/")
				if connect {
					req = connectRequest(tc.host, port)
				}
				_, err := client.Write([]byte(req))
				require.NoError(t, err)

				assert.Equal(t, "403 Forbidden", readStatus(t, br))

				_ = client.Close()
				<-done

				assert.Equal(t, int32(0), v4.Load()-v4Before, "IPv4 connections")
				assert.Equal(t, int32(0), v6.Load()-v6Before, "IPv6 connections")
			})
		}
	}
}
