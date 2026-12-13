package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/cmd/livetest"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/measure"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

// hosts resolves the host names of a test to fixed addresses.
func hosts(m map[string]string) resolveFunc {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		a, ok := m[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
}

func noCapture(captureKind, []netip.Addr) (packetSource, error) {
	return nil, errors.New("permission denied")
}

var (
	pass  = measure.TLSAnswer{Kind: measure.TLSPass}
	rst   = measure.TLSAnswer{Kind: measure.TLSReset}
	drop  = measure.TLSAnswer{Kind: measure.TLSSilent}
	reply = measure.QUICAnswer{Kind: measure.QUICReply}
)

// clearPath answers every attempt of the DPI checks as a path without
// DPI.
func clearPath(netip.AddrPort, string) attemptFunc {
	return func(context.Context, attempt) measure.TLSAnswer { return pass }
}

// clearQUIC answers every attempt of the QUIC checks as a path without
// DPI.
func clearQUIC(netip.AddrPort) quicAttemptFunc {
	return func(context.Context, quicSend) measure.QUICAnswer { return reply }
}

// clearScans are the scans of a path without DPI.
func clearScans() scans {
	dpi := &fakeDPI{}
	quic := &scriptedQUIC{scan: measure.QUICCensorship{Verdict: measure.QUICClear}}
	return scans{
		scanTLS:  dpi.scanTLS,
		locate:   dpi.locate,
		waitTLS:  dpi.waitTLS,
		scanQUIC: quic.scanQUIC,
		waitQUIC: quic.waitQUIC,
	}
}

// useDPI makes the DPI checks of d answer, for each target, as the
// fakeDPI dpi returns for its host does, and its residual waits over TLS
// as the one of the last target checked at their server.
func useDPI(d *deps, dpi func(host string) *fakeDPI) {
	var mu sync.Mutex
	byHost := map[string]*fakeDPI{}
	byServer := map[netip.AddrPort]*fakeDPI{}
	get := func(server netip.AddrPort, host string) *fakeDPI {
		mu.Lock()
		defer mu.Unlock()
		f, ok := byHost[host]
		if !ok {
			f = dpi(host)
			byHost[host] = f
		}
		byServer[server] = f
		return f
	}
	d.attempts = func(server netip.AddrPort, host string) attemptFunc {
		return get(server, host).attempt
	}
	d.scanTLS = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.TLSCensorship, bool) {
		return get(server, host).scanTLS(ctx, cfg, server, host, residual)
	}
	d.locate = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		c measure.TLSCensorship, hops int, watch *capture.FlowWatch,
	) (measure.DPILocation, bool) {
		return get(server, host).locate(ctx, cfg, server, host, c, hops, watch)
	}
	d.waitTLS = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort,
	) (measure.TLSAnswer, time.Duration, bool) {
		mu.Lock()
		f := byServer[server]
		mu.Unlock()
		return f.waitTLS(ctx, cfg, server)
	}
}

// testDeps returns deps on a path without DPI. A nil dialUDP is a server
// whose UDP port is closed.
func testDeps(resolve resolveFunc, dialTCP, dialUDP dialFunc) deps {
	if dialUDP == nil {
		dialUDP = refusedUDP
	}
	return deps{
		resolve:      resolve,
		dialTCP:      dialTCP,
		dialUDP:      dialUDP,
		openCapture:  noCapture,
		learnWait:    100 * time.Millisecond,
		attempts:     clearPath,
		quicAttempts: clearQUIC,
		scans:        clearScans(),
		residual: residualWait{
			recheck: 10 * time.Millisecond,
			limit:   50 * time.Millisecond,
		},
		findSafeSNI: func(context.Context) (string, error) { return "safe.test", nil },
	}
}

func testOptions(targets ...string) Options {
	return Options{
		Hosts:  targets,
		Config: Config{MaxTTL: 16, Timeout: time.Second},
		DNS: config.DNSOptions{
			Mode: config.DNSModeUDP,
			Addr: net.TCPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 53},
		},
	}
}

const captureWarning = "probe: warning: packet capture unavailable (permission denied); " +
	"learned hop counts, the silent DPI position, and the fake and server checks " +
	"are skipped; run as root"

func TestRun(t *testing.T) {
	d := testDeps(
		hosts(map[string]string{"a.test": "203.0.113.1", "b.test": "203.0.113.2"}),
		fakeTCP(7, nil), refusedUDP)

	var stdout, stderr bytes.Buffer
	err := run(context.Background(),
		testOptions("a.test", "b.test", "missing.test"),
		d, &stdout, &stderr)
	require.NoError(t, err)

	block := func(url string) string {
		return "" +
			url + "\n" +
			"  https\n" +
			"    status      clear\n" +
			"    hops(tcp)   6 actual / -\n" +
			"    server      unknown (needs root)\n" +
			"  quic\n" +
			"    status      clear\n" +
			"    hops(udp)   0 actual / - (not learned)\n" +
			"    server      ok\n"
	}
	assert.Equal(t, ""+
		block("a.test (203.0.113.1)")+
		"\n"+
		block("b.test (203.0.113.2)")+
		"\n"+
		"missing.test (resolve failed: no such host)\n",
		stdout.String())

	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	assert.Equal(t, "probe: dns: udp (192.0.2.53:53)", lines[0])
	assert.Equal(t, "probe: safe-sni: safe.test", lines[1])
	assert.Equal(t, captureWarning, lines[2])
	assert.Len(t, lines, 3, "no per-target lines on stderr")
}

func TestRun_SafeSNI(t *testing.T) {
	tcs := []struct {
		name      string
		given     string
		found     string
		findErr   error
		wantLine  string
		wantFinds int
		wantSNI   string
	}{
		{
			name:      "found",
			found:     "found.test",
			wantLine:  "probe: safe-sni: found.test",
			wantFinds: 1,
			wantSNI:   "found.test",
		},
		{
			name:     "given",
			given:    "given.test",
			wantLine: "probe: safe-sni: given.test (given)",
			wantSNI:  "given.test",
		},
		{
			name:    "none verified",
			findErr: context.DeadlineExceeded,
			wantLine: "probe: warning: no safe-sni candidate verified; " +
				"using www.google.com",
			wantFinds: 1,
			wantSNI:   config.DefaultConfig().Desync.SafeSNI,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}),
				fakeTCP(3, nil), nil)
			finds := 0
			d.findSafeSNI = func(context.Context) (string, error) {
				finds++
				return tc.found, tc.findErr
			}
			chunkDPI(&d, map[string]int{"a.test": 8})
			lt := &livetestCall{}
			opts := testOptions("a.test")
			opts.MaxTTL = 4
			opts.SafeSNI = tc.given
			opts.DNSArgs = []string{"--dns-mode=https"}
			opts.TryRecommended = true
			opts.Livetest = lt.run

			var stdout, stderr bytes.Buffer
			require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
			assert.Equal(t, tc.wantFinds, finds)
			lines := strings.Split(stderr.String(), "\n")
			assert.Equal(t, tc.wantLine, lines[1], "after the dns line")
			assert.Equal(t, 1, strings.Count(stderr.String(), "safe-sni"))
			assert.Equal(t,
				[]string{"--dns-mode=https", "--desync-safe-sni=" + tc.wantSNI},
				lt.commonArgs, "livetest's spoofdpi uses the same safe-sni")
		})
	}
}

func TestRun_SafeSNIInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}), fakeTCP(3, nil), nil)
	d.findSafeSNI = func(ctx context.Context) (string, error) {
		cancel()
		<-ctx.Done()
		return "", ctx.Err()
	}
	var stdout, stderr bytes.Buffer
	err := run(ctx, testOptions("a.test"), d, &stdout, &stderr)
	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.Empty(t, stdout.String(), "nothing probed")
	assert.NotContains(t, stderr.String(), "safe-sni")
}

func TestRun_CaptureKinds(t *testing.T) {
	tcs := []struct {
		targets []string
		want    []captureKind
	}{
		{
			targets: []string{"a.test"},
			want:    []captureKind{captureSynAcks, captureUDP, captureTCPFlows},
		},
		{targets: []string{"missing.test"}},
	}
	for _, tc := range tcs {
		t.Run(strings.Join(tc.targets, ","), func(t *testing.T) {
			d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}),
				fakeTCP(1, nil), refusedUDP)
			var (
				opened  []captureKind
				sources []*fakeSource
			)
			d.openCapture = func(kind captureKind, _ []netip.Addr) (packetSource, error) {
				opened = append(opened, kind)
				src := newFakeSource(t)
				sources = append(sources, src)
				return src, nil
			}
			opts := testOptions(tc.targets...)
			opts.MaxTTL = 2
			var stdout, stderr bytes.Buffer
			require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
			assert.Equal(t, tc.want, opened)
			for _, src := range sources {
				assert.True(t, src.closed.Load(), "the capture is closed")
			}
			assert.NotContains(t, stderr.String(), "warning")
		})
	}
}

func TestRun_CaptureWarnsOnce(t *testing.T) {
	d := testDeps(hosts(map[string]string{
		"a.test": "203.0.113.1", "a-alias.test": "203.0.113.1",
	}), fakeTCP(5, nil), refusedUDP)
	tcpSrc := newFakeSource(t)
	d.openCapture = func(kind captureKind, _ []netip.Addr) (packetSource, error) {
		if kind == captureSynAcks {
			return tcpSrc, nil
		}
		return nil, errors.New("permission denied")
	}

	var stdout, stderr bytes.Buffer
	require.NoError(t, run(context.Background(),
		testOptions("a.test", "a-alias.test"), d, &stdout, &stderr))
	assert.Equal(t, 1, strings.Count(stderr.String(), "warning"))
	assert.Contains(t, stderr.String(), captureWarning+"\n")
	assert.True(t, tcpSrc.closed.Load(), "the capture that opened is closed")
	assert.NotContains(t, stdout.String(), "captured", "no learner is used")
}

// vnConn is a connected UDP socket to a server that answers every probe
// with a Version Negotiation packet.
type vnConn struct {
	net.Conn
	local *net.UDPAddr
	mu    sync.Mutex
	req   []byte
}

func (c *vnConn) LocalAddr() net.Addr               { return c.local }
func (c *vnConn) Close() error                      { return nil }
func (c *vnConn) SetReadDeadline(_ time.Time) error { return nil }

func (c *vnConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.req = bytes.Clone(b)
	return len(b), nil
}

func (c *vnConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return copy(b, answerVN(c.req)[1]), nil
}

// fakeUDP returns a dialFunc whose probes the server answers at the
// default TTL, and at TTL minTTL and above. Lower TTLs fail as macOS
// reports an ICMP time exceeded.
func fakeUDP(minTTL int) dialFunc {
	return func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		port := 50000 + int(localPorts.Add(1))
		conn := &vnConn{local: &net.UDPAddr{IP: localIP, Port: port}}
		if ttl != 0 && ttl < minTTL {
			return unreachableConn{conn}, nil
		}
		return conn, nil
	}
}

func TestRun_Learned(t *testing.T) {
	tcpSrc, udpSrc := newFakeSource(t), newFakeSource(t)
	d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}), nil, nil)
	d.openCapture = func(kind captureKind, _ []netip.Addr) (packetSource, error) {
		switch kind {
		case captureUDP:
			return udpSrc, nil
		case captureSynAcks:
			return tcpSrc, nil
		}
		return newFakeSource(t), nil
	}
	tcp := fakeTCP(5, nil)
	d.dialTCP = func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		conn, err := tcp(ctx, ttl, addr)
		if err == nil && ttl == 0 {
			tcpSrc.frames <- synAck(t, addr, uint16(conn.LocalAddr().(*net.TCPAddr).Port), 50)
		}
		return conn, err
	}
	udp := fakeUDP(7)
	d.dialUDP = func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		conn, err := udp(ctx, ttl, addr)
		if err == nil && ttl == 0 {
			udpSrc.frames <- udpFrame(t, addr, uint16(conn.LocalAddr().(*net.UDPAddr).Port), 58)
		}
		return conn, err
	}

	var stdout, stderr bytes.Buffer
	require.NoError(
		t,
		run(context.Background(), testOptions("a.test"), d, &stdout, &stderr),
	)
	assert.Contains(
		t,
		stdout.String(),
		"    hops(tcp)   4 actual / 14 learned (gap +10)\n",
	)
	assert.Contains(t, stdout.String(), "    hops(udp)   6 actual / 6 learned\n")
	assert.True(t, tcpSrc.closed.Load(), "the SYN/ACK capture is closed")
	assert.True(t, udpSrc.closed.Load(), "the UDP capture is closed")
	assert.NotContains(t, stderr.String(), "warning")
}

// slowDial delays every dial of inner long enough for the other targets
// to start.
func slowDial(inner dialFunc) dialFunc {
	return func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		time.Sleep(20 * time.Millisecond)
		return inner(ctx, ttl, addr)
	}
}

func TestRun_SameAddressRunsSerially(t *testing.T) {
	d := testDeps(hosts(map[string]string{
		"a.test": "203.0.113.1", "a-alias.test": "203.0.113.1", "b.test": "203.0.113.2",
	}), slowDial(fakeTCP(3, nil)), nil)
	var rec recordedStatus
	d.status = rec.start

	var stdout, stderr bytes.Buffer
	opts := testOptions("a.test", "b.test", "a-alias.test")
	opts.MaxTTL = 4
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))

	assert.Less(t, rec.index(0, "queued for checks"), rec.index(2, "hops"),
		"the hops of targets at the same address do not overlap")

	// Blocks stay in input order.
	out := stdout.String()
	assert.Less(t, strings.Index(out, "a.test ("), strings.Index(out, "b.test ("))
	assert.Less(t, strings.Index(out, "b.test ("), strings.Index(out, "a-alias.test ("))
}

func TestRun_AtMostFourTargetsAtOnce(t *testing.T) {
	var (
		mu         sync.Mutex
		active     = map[netip.Addr]int{}
		maxTargets int
	)
	tcp := fakeTCP(1, nil)
	addrs := map[string]string{}
	var targets []string
	for i := range 8 {
		host := fmt.Sprintf("t%d.test", i)
		addrs[host] = fmt.Sprintf("203.0.113.%d", i+1)
		targets = append(targets, host)
	}
	d := testDeps(
		hosts(addrs),
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			mu.Lock()
			active[addr.Addr()]++
			maxTargets = max(maxTargets, len(active))
			mu.Unlock()
			defer func() {
				mu.Lock()
				if active[addr.Addr()]--; active[addr.Addr()] == 0 {
					delete(active, addr.Addr())
				}
				mu.Unlock()
			}()
			// Long enough for the other targets to start.
			time.Sleep(20 * time.Millisecond)
			return tcp(ctx, ttl, addr)
		},
		nil,
	)

	opts := testOptions(targets...)
	opts.MaxTTL = 2
	var stdout, stderr bytes.Buffer
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))

	assert.LessOrEqual(t, maxTargets, maxConcurrentTargets)
	out := stdout.String()
	for i := 1; i < len(targets); i++ {
		assert.Less(
			t,
			strings.Index(out, targets[i-1]+" "),
			strings.Index(out, targets[i]+" "),
			"blocks stay in input order",
		)
	}
}

func TestRun_Interrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var blocked atomic.Bool
	fast := fakeTCP(1, nil)
	d := testDeps(
		hosts(map[string]string{"fast.test": "203.0.113.1", "slow.test": "203.0.113.2"}),
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			if addr.Addr() == netip.MustParseAddr("203.0.113.1") {
				return fast(ctx, ttl, addr)
			}
			if blocked.CompareAndSwap(false, true) {
				time.AfterFunc(200*time.Millisecond, cancel)
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
		nil,
	)

	opts := testOptions("fast.test", "slow.test", "missing.test")
	opts.Timeout = time.Minute
	var stdout, stderr bytes.Buffer
	start := time.Now()
	err := run(ctx, opts, d, &stdout, &stderr)
	assert.Less(t, time.Since(start), 5*time.Second)

	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.Nil(t, interrupted.Signal)
	assert.Equal(t, ""+
		"fast.test (203.0.113.1)\n"+
		"  https\n"+
		"    status      clear\n"+
		"    hops(tcp)   0 actual / -\n"+
		"    server      unknown (needs root)\n"+
		"  quic\n"+
		"    status      clear\n"+
		"    hops(udp)   0 actual / - (not learned)\n"+
		"    server      ok\n"+
		"\n"+
		"missing.test (resolve failed: no such host)\n",
		stdout.String(), "the unfinished target has no block")
}

func TestOptions_Targets(t *testing.T) {
	tcs := []struct {
		name    string
		modify  func(*Options)
		wantErr string
	}{
		{
			name:    "no host",
			modify:  func(o *Options) { o.Hosts = nil },
			wantErr: "at least one --host is required",
		},
		{
			name:    "max-ttl 0",
			modify:  func(o *Options) { o.MaxTTL = 0 },
			wantErr: "--max-ttl must be from 1 to 255",
		},
		{
			name:    "max-ttl 256",
			modify:  func(o *Options) { o.MaxTTL = 256 },
			wantErr: "--max-ttl must be from 1 to 255",
		},
		{
			name:    "timeout 0",
			modify:  func(o *Options) { o.Timeout = 0 },
			wantErr: "--timeout must be positive",
		},
		{
			name:    "bad host",
			modify:  func(o *Options) { o.Hosts = []string{"http://a.test"} },
			wantErr: `--host: "http://a.test": the scheme must be https:// or quic://`,
		},
		{
			name:    "same host twice",
			modify:  func(o *Options) { o.Hosts = []string{"a.test", "B.test", "A.test:443"} },
			wantErr: `--host: "A.test:443" is given twice`,
		},
		{
			name: "same scheme twice",
			modify: func(o *Options) {
				o.Hosts = []string{"https://a.test", "quic://a.test", "HTTPS://A.test:443"}
			},
			wantErr: `--host: "HTTPS://A.test:443" is given twice`,
		},
		{
			name:   "bare and scheme of one target",
			modify: func(o *Options) { o.Hosts = []string{"a.test", "quic://a.test"} },
			wantErr: `--host: "a.test" and "quic://a.test" name the same site: ` +
				`give it once without a scheme, or as https:// and quic:// values`,
		},
		{
			name: "scheme and bare of one target, by its punycode",
			modify: func(o *Options) {
				o.Hosts = []string{"https://Bücher.example", "xn--bcher-kva.example"}
			},
			wantErr: `--host: "https://Bücher.example" and "xn--bcher-kva.example" ` +
				`name the same site: ` +
				`give it once without a scheme, or as https:// and quic:// values`,
		},
		{
			name:    "try-recommended without livetest",
			modify:  func(o *Options) { o.TryRecommended = true },
			wantErr: "--try-recommended: no livetest to run",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			opts := testOptions("a.test")
			tc.modify(&opts)
			var stdout bytes.Buffer
			err := run(context.Background(), opts, deps{}, &stdout, &bytes.Buffer{})
			assert.EqualError(t, err, tc.wantErr)
			assert.Empty(t, stdout.String(), "no report")
		})
	}

	opts := testOptions("a.test")
	opts.MaxTTL = 255
	_, err := opts.targets()
	assert.NoError(t, err)
}

func TestOptions_Targets_Schemes(t *testing.T) {
	tcs := []struct {
		name  string
		hosts []string
		want  []Target
	}{
		{
			name:  "bare host runs both",
			hosts: []string{"a.test"},
			want: []Target{
				{Input: "a.test", Host: "a.test", Port: 443, HTTPS: true, QUIC: true},
			},
		},
		{
			name:  "https only",
			hosts: []string{"https://a.test:8443"},
			want:  []Target{{Input: "a.test", Host: "a.test", Port: 8443, HTTPS: true}},
		},
		{
			name:  "quic only",
			hosts: []string{"QUIC://192.0.2.1"},
			want:  []Target{{Input: "192.0.2.1", Host: "192.0.2.1", Port: 443, QUIC: true}},
		},
		{
			name:  "https and quic of one target merge in the place of the first",
			hosts: []string{"quic://A.test", "b.test", "https://a.test:443"},
			want: []Target{
				{Input: "A.test", Host: "a.test", Port: 443, HTTPS: true, QUIC: true},
				{Input: "b.test", Host: "b.test", Port: 443, HTTPS: true, QUIC: true},
			},
		},
		{
			name:  "other ports are other targets",
			hosts: []string{"https://a.test", "quic://a.test:8443", "a.test:80"},
			want: []Target{
				{Input: "a.test", Host: "a.test", Port: 443, HTTPS: true},
				{Input: "a.test", Host: "a.test", Port: 8443, QUIC: true},
				{Input: "a.test", Host: "a.test", Port: 80, HTTPS: true, QUIC: true},
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := testOptions(tc.hosts...).targets()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// timeline records the order of the hop measurements of addresses, and of
// the QUIC and DPI checks of targets, and whether the DPI checks of two
// targets overlap.
type timeline struct {
	mu        sync.Mutex
	events    []string
	activeDPI map[string]bool
	overlaps  map[[2]string]bool
}

func newTimeline() *timeline {
	return &timeline{
		activeDPI: map[string]bool{},
		overlaps:  map[[2]string]bool{},
	}
}

func (tl *timeline) record(event string) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	tl.events = append(tl.events, event)
}

func (tl *timeline) dial(inner dialFunc) dialFunc {
	return func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		tl.record("hops " + addr.Addr().String())
		return inner(ctx, ttl, addr)
	}
}

func (tl *timeline) quicAttempts(server netip.AddrPort) quicAttemptFunc {
	return func(_ context.Context, s quicSend) measure.QUICAnswer {
		tl.record("quic " + server.Addr().String() + " " + s.sni)
		return reply
	}
}

func (tl *timeline) scanQUIC(
	_ context.Context, _ measure.Config, server netip.AddrPort, host string, _ bool,
) (measure.QUICCensorship, bool) {
	tl.record("quic " + server.Addr().String() + " " + host + " scan")
	return measure.QUICCensorship{Verdict: measure.QUICClear}, true
}

func (tl *timeline) attempts(_ netip.AddrPort, host string) attemptFunc {
	return func(context.Context, attempt) measure.TLSAnswer {
		tl.dpi(host, "attempt")
		return pass
	}
}

func (tl *timeline) scanTLS(
	_ context.Context, _ measure.Config, _ netip.AddrPort, host string, _ bool,
) (measure.TLSCensorship, bool) {
	tl.dpi(host, "scan")
	return measure.TLSCensorship{Connect: pass, Baseline: pass, Block: pass}, true
}

// dpi records event of the DPI checks of host, and whether they overlap
// with those of another host.
func (tl *timeline) dpi(host, event string) {
	tl.mu.Lock()
	tl.events = append(tl.events, "dpi "+host+" "+event)
	for other, active := range tl.activeDPI {
		if other != host && active {
			tl.overlaps[[2]string{min(host, other), max(host, other)}] = true
		}
	}
	tl.activeDPI[host] = true
	tl.mu.Unlock()
	// Long enough for the other targets to start.
	time.Sleep(5 * time.Millisecond)
	tl.mu.Lock()
	tl.activeDPI[host] = false
	tl.mu.Unlock()
}

// index returns the index of the first event that starts with prefix, or
// of the last one when last is set, or -1.
func (tl *timeline) index(prefix string, last bool) int {
	found := -1
	for i, e := range tl.events {
		if strings.HasPrefix(e, prefix) {
			if !last {
				return i
			}
			found = i
		}
	}
	return found
}

func TestRun_CheckPhases(t *testing.T) {
	tl := newTimeline()
	d := testDeps(hosts(map[string]string{
		"a.test": "203.0.113.1", "a-alias.test": "203.0.113.1", "b.test": "203.0.113.2",
	}), nil, nil)
	d.dialTCP = tl.dial(fakeTCP(3, nil))
	d.dialUDP = tl.dial(refusedUDP)
	d.attempts = tl.attempts
	d.quicAttempts = tl.quicAttempts
	d.scanTLS = tl.scanTLS
	d.scanQUIC = tl.scanQUIC

	opts := testOptions("a.test", "b.test", "a-alias.test")
	opts.MaxTTL = 4
	var stdout, stderr bytes.Buffer
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))

	const a = "203.0.113.1"
	assert.Less(t, tl.index("hops "+a, true), tl.index("quic "+a, false),
		"the hops of every target at an address come before their checks")
	assert.Less(t, tl.index("quic "+a+" a.test", true), tl.index("dpi a.test", false),
		"the QUIC check of a target comes before its DPI checks")
	assert.Less(
		t,
		tl.index("dpi a.test", true),
		tl.index("quic "+a+" a-alias.test", false),
		"the checks of targets at one address run in --host order",
	)
	assert.Less(
		t,
		tl.index("quic "+a+" a-alias.test", true),
		tl.index("dpi a-alias.test", false),
	)
	assert.False(t, tl.overlaps[[2]string{"a-alias.test", "a.test"}],
		"DPI checks at one address overlap")

	for _, host := range []string{"a.test", "a-alias.test"} {
		assert.Equal(t, tl.index("dpi "+host+" scan", false), tl.index("dpi "+host, false),
			"the DPI checks start with the scan")
	}
}

func TestRun_InterruptedDuringDPI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := testDeps(
		hosts(map[string]string{"fast.test": "203.0.113.1", "slow.test": "203.0.113.2"}),
		fakeTCP(1, nil), nil)
	var once sync.Once
	clear := d.scanTLS
	d.scanTLS = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.TLSCensorship, bool) {
		if host == "fast.test" {
			return clear(ctx, cfg, server, host, residual)
		}
		once.Do(func() { time.AfterFunc(100*time.Millisecond, cancel) })
		<-ctx.Done()
		return measure.TLSCensorship{}, false
	}

	var stdout, stderr bytes.Buffer
	start := time.Now()
	err := run(
		ctx,
		testOptions("fast.test", "slow.test"),
		d,
		&stdout,
		&stderr,
	)
	assert.Less(t, time.Since(start), 5*time.Second)
	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.Contains(t, stdout.String(), "fast.test")
	assert.NotContains(
		t,
		stdout.String(),
		"slow.test",
		"the unfinished target has no block",
	)
}

func TestRun_InterruptedDuringQUIC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := testDeps(
		hosts(map[string]string{"fast.test": "203.0.113.1", "slow.test": "203.0.113.2"}),
		fakeTCP(1, nil), nil)
	var once sync.Once
	clearQUICScan := d.scanQUIC
	d.scanQUIC = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.QUICCensorship, bool) {
		if host == "fast.test" {
			return clearQUICScan(ctx, cfg, server, host, residual)
		}
		once.Do(func() { time.AfterFunc(100*time.Millisecond, cancel) })
		<-ctx.Done()
		return measure.QUICCensorship{}, false
	}
	var dpiSlow atomic.Bool
	clearTLSScan := d.scanTLS
	d.scanTLS = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.TLSCensorship, bool) {
		if host == "slow.test" {
			dpiSlow.Store(true)
		}
		return clearTLSScan(ctx, cfg, server, host, residual)
	}

	var stdout, stderr bytes.Buffer
	err := run(ctx, testOptions("fast.test", "slow.test"), d, &stdout, &stderr)
	var interrupted *InterruptedError
	require.ErrorAs(t, err, &interrupted)
	assert.Contains(t, stdout.String(), "fast.test")
	assert.NotContains(
		t,
		stdout.String(),
		"slow.test",
		"the unfinished target has no block",
	)
	assert.False(t, dpiSlow.Load(), "no DPI checks after an interrupted QUIC check")
}

// recordedStatus records what run reports to the status line.
type recordedStatus struct {
	mu      sync.Mutex
	targets []string
	events  []progressEvent
	stopped int
}

func (r *recordedStatus) start(
	stderr io.Writer,
	targets []string,
) (progressFunc, io.Writer, func()) {
	r.targets = targets
	return func(e progressEvent) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.events = append(r.events, e)
		}, stderr, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.stopped++
		}
}

// index returns the index of the first event of target with phase, or
// -1.
func (r *recordedStatus) index(target int, phase string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, e := range r.events {
		if e.target == target && e.phase == phase {
			return i
		}
	}
	return -1
}

func TestRun_StatusGetsStderr(t *testing.T) {
	d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}), fakeTCP(1, nil), nil)
	var given io.Writer
	var lines bytes.Buffer
	d.status = func(stderr io.Writer, targets []string) (progressFunc, io.Writer, func()) {
		given = stderr
		return nil, &lines, func() {}
	}
	var stdout, stderr bytes.Buffer
	opts := testOptions("a.test")
	opts.MaxTTL = 2
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
	assert.Same(t, &stderr, given, "the status can tell whether stderr is a terminal")
	assert.Contains(
		t,
		lines.String(),
		"probe: dns: ",
		"stderr lines go through the status",
	)
	assert.Empty(t, stderr.String())
}

func TestRun_Progress(t *testing.T) {
	d := testDeps(
		hosts(map[string]string{"a.test": "203.0.113.1"}),
		fakeTCP(2, nil),
		refusedUDP,
	)
	var rec recordedStatus
	d.status = rec.start

	var stdout, stderr bytes.Buffer
	opts := testOptions("a.test", "missing.test")
	opts.MaxTTL = 3
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))

	assert.Equal(t, []string{"a.test", "missing.test"}, rec.targets)
	assert.Positive(t, rec.stopped, "the status line is cleared")
	done := map[int]int{}
	phases := map[int][]string{}
	for _, e := range rec.events {
		if e.done {
			done[e.target]++
		} else {
			phases[e.target] = append(phases[e.target], e.phase)
		}
	}
	assert.Equal(t, map[int]int{0: 1, 1: 1}, done, "every target is done once")
	assert.Equal(
		t,
		[]string{
			"safe-sni",
			"resolving",
			"hops",
			"queued for checks",
			"quic",
			"quic server",
			"dpi connect",
		},
		phases[0][:7],
		"the QUIC checks come before the DPI checks",
	)
	assert.Contains(t, phases[0], "dpi block")
	assert.Equal(t, []string{"safe-sni", "resolving"}, phases[1], "an unresolved target")
	assert.Equal(t, captureWarning+"\n",
		strings.SplitAfterN(stderr.String(), "\n", 3)[2], "warnings still reach stderr")
}

func TestRun_ResidualFromBlockedTarget(t *testing.T) {
	tcs := []struct {
		name     string
		firstRST bool
		wantNote string
	}{
		{
			name:     "after a blocked target",
			firstRST: true,
			wantNote: "residual block from a.test",
		},
		{
			name:     "after a clear target",
			wantNote: "benign baseline: silent",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d := testDeps(hosts(map[string]string{
				"a.test": "203.0.113.1", "a-alias.test": "203.0.113.1",
			}), fakeTCP(1, nil), nil)
			useDPI(&d, func(host string) *fakeDPI {
				if host == "a.test" {
					f := &fakeDPI{hop: 1, passChunk: 35, disorderPasses: true}
					if tc.firstRST {
						f.blocked = measure.TLSReset
					}
					return f
				}
				// The first benign ClientHello of the second target is
				// dropped.
				return &fakeDPI{dropsFirstBenign: true}
			})
			opts := testOptions("a.test", "a-alias.test")
			opts.MaxTTL = 2
			var stdout, stderr bytes.Buffer
			require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
			out := stdout.String()
			second := out[strings.Index(out, "a-alias.test ("):]
			assert.Contains(t, second, tc.wantNote)
		})
	}
}

// withCapture makes every capture of d open.
func withCapture(t *testing.T, d *deps) {
	d.openCapture = func(captureKind, []netip.Addr) (packetSource, error) {
		return newFakeSource(t), nil
	}
}

func TestRun_FakeAndServer(t *testing.T) {
	d := testDeps(hosts(map[string]string{
		"blocked.test": "203.0.113.1", "clear.test": "203.0.113.2",
	}), fakeTCP(5, nil), nil)
	withCapture(t, &d)
	var opened atomic.Int32
	var servers []netip.Addr
	d.openFakes = func(_ context.Context, s []netip.Addr) (fakeStack, error) {
		opened.Add(1)
		servers = s
		return &scriptedFakes{}, nil
	}
	useDPI(&d, func(host string) *fakeDPI {
		f := &fakeDPI{
			fakePass: fooled(true, 9999, 66000, true),
			serverAnswer: breaksBelow(517, 0,
				measure.TLSAnswer{Kind: measure.TLSOther, Detail: "closed"}),
		}
		if host == "blocked.test" {
			f.blocked, f.hop = measure.TLSReset, 3
		}
		return f
	})

	var stdout, stderr bytes.Buffer
	opts := testOptions("blocked.test", "clear.test")
	opts.MaxTTL = 8
	opts.DNSArgs = []string{"--dns-mode=https"}
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
	assert.Equal(t, ""+
		"blocked.test (203.0.113.1)\n"+
		"  https\n"+
		"    status      censored\n"+
		"    hops(tcp)   4 actual / - (not learned)\n"+
		"    dpi\n"+
		"      type      RST\n"+
		"      chunks    reassembled\n"+
		"      disorder  x (DPI reorders segments)\n"+
		"      position  3\n"+
		"      fake\n"+
		"        ttl          ok\n"+
		"        seq_offset   ok up to -8192 (x at -16384)\n"+
		"        ack_offset   ok up to -65536 (x at -131072)\n"+
		"        bad_md5      ok\n"+
		"    server\n"+
		"      bad_sni      answers\n"+
		"      seq_offset   drops at -1024 or below; breaks (closed) at -512\n"+
		"      ack_offset   drops at every offset\n"+
		"      bad_md5      drops\n"+
		"  quic\n"+
		"    status      clear\n"+
		"    hops(udp)   0 actual / - (not learned)\n"+
		"    server      ok\n"+
		"  recommended\n"+
		"    match.domains=[\"blocked.test\"], tls-fake-preflight=2\n"+
		"    match.domains=[\"blocked.test\"], tls-fake-preflight=2"+
		", tls-fake-seq-offset=-2048\n"+
		"    match.domains=[\"blocked.test\"], tls-fake-preflight=2"+
		", tls-fake-ack-offset=-256\n"+
		"    match.domains=[\"blocked.test\"], tls-fake-preflight=2"+
		", tls-fake-bad-md5sig=true\n"+
		"\n"+
		"clear.test (203.0.113.2)\n"+
		"  https\n"+
		"    status      clear\n"+
		"    hops(tcp)   4 actual / - (not learned)\n"+
		"    server\n"+
		"      bad_sni      answers\n"+
		"      seq_offset   drops at -1024 or below; breaks (closed) at -512\n"+
		"      ack_offset   drops at every offset\n"+
		"      bad_md5      drops\n"+
		"  quic\n"+
		"    status      clear\n"+
		"    hops(udp)   0 actual / - (not learned)\n"+
		"    server      ok\n",
		stdout.String(), "the report has no livetest command")
	assert.NotContains(t, stderr.String(), "warning")
	assert.Equal(t, int32(1), opened.Load(), "the fake stack is opened once")
	assert.ElementsMatch(
		t,
		[]netip.Addr{
			netip.MustParseAddr("203.0.113.1"),
			netip.MustParseAddr("203.0.113.2"),
		},
		servers,
		"for the servers of the targets",
	)
}

func TestRun_FakesUnavailable(t *testing.T) {
	tcs := []struct {
		name   string
		err    error
		reason string
		hint   string
	}{
		{
			name:   "no route",
			err:    errors.New("network is unreachable"),
			reason: "fake packets unavailable",
		},
		{
			name:   "no capture",
			err:    fmt.Errorf("%w: %w", errFakeCapture, errors.New("permission denied")),
			reason: "needs root",
			hint:   "; run as root",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d := testDeps(hosts(map[string]string{
				"a.test": "203.0.113.1", "b.test": "203.0.113.2",
			}), fakeTCP(4, nil), nil)
			withCapture(t, &d)
			d.openFakes = func(context.Context, []netip.Addr) (fakeStack, error) {
				return nil, tc.err
			}
			useDPI(&d, func(string) *fakeDPI {
				return &fakeDPI{blocked: measure.TLSReset, hop: 2}
			})
			var stdout, stderr bytes.Buffer
			opts := testOptions("a.test", "b.test")
			opts.MaxTTL = 8
			require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
			assert.Equal(t, 1, strings.Count(stderr.String(), "warning"), "one warning")
			assert.Contains(t, stderr.String(),
				"probe: warning: fake packets unavailable ("+tc.err.Error()+"); "+
					"the fake and server checks are skipped"+tc.hint+"\n")
			assert.Equal(t, 2, strings.Count(stdout.String(),
				"      fake      unknown ("+tc.reason+")\n"))
			assert.Equal(t, 2, strings.Count(stdout.String(),
				"    server      unknown ("+tc.reason+")\n"))
		})
	}
}

func TestRun_NoCaptureSkipsFakeStack(t *testing.T) {
	d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}), fakeTCP(1, nil), nil)
	d.openFakes = func(context.Context, []netip.Addr) (fakeStack, error) {
		t.Error("the fake stack is opened without the flow capture")
		return nil, errors.New("unexpected")
	}
	var stdout, stderr bytes.Buffer
	opts := testOptions("a.test")
	opts.MaxTTL = 2
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
	assert.Equal(t, 1, strings.Count(stderr.String(), "warning"),
		"the capture warning covers the fake checks")
	assert.Contains(t, stdout.String(), "    server      unknown (needs root)\n")
}

func TestRun_ResidualFromServerCheck(t *testing.T) {
	tcs := []struct {
		name string
		// residual makes the residual check after the first target's
		// server check fail.
		residual bool
		wantNote string
	}{
		{
			name:     "server check left a residual block",
			residual: true,
			wantNote: "residual block from a.test",
		},
		{name: "none left", wantNote: "benign baseline: silent"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d := testDeps(hosts(map[string]string{
				"a.test": "203.0.113.1", "a-alias.test": "203.0.113.1",
			}), fakeTCP(3, nil), nil)
			withCapture(t, &d)
			d.openFakes = func(context.Context, []netip.Addr) (fakeStack, error) {
				return &scriptedFakes{}, nil
			}
			useDPI(&d, func(host string) *fakeDPI {
				if host == "a.test" {
					f := &fakeDPI{}
					if tc.residual {
						// The residual check after the server check.
						f.dropBenignFrom = 1
					}
					return f
				}
				// The first benign ClientHello of the second target is
				// dropped.
				return &fakeDPI{dropsFirstBenign: true}
			})
			opts := testOptions("a.test", "a-alias.test")
			opts.MaxTTL = 8
			var stdout, stderr bytes.Buffer
			require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
			out := stdout.String()
			first := out[:strings.Index(out, "a-alias.test (")]
			second := out[strings.Index(out, "a-alias.test ("):]
			if tc.residual {
				assert.Contains(t, first, "    server      ?\n")
			}
			assert.Contains(t, first, "    status      clear\n")
			assert.Contains(t, second, tc.wantNote)
		})
	}
}

func TestRun_QUICResidual(t *testing.T) {
	tcs := []struct {
		name string
		// cleared is set when the residual block clears for the second
		// target.
		cleared  bool
		wantQUIC string
	}{
		{
			name:    "cleared after waiting",
			cleared: true,
			wantQUIC: "" +
				"    status      clear\n" +
				"    note        waited 0s for residual block from a.test\n",
		},
		{
			name: "not cleared",
			wantQUIC: "" +
				"    status      ?\n" +
				"    note        residual block from a.test (not cleared after 0s)\n",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d := testDeps(hosts(map[string]string{
				"a.test": "203.0.113.1", "a-alias.test": "203.0.113.1",
			}), fakeTCP(1, nil), nil)
			var mu sync.Mutex
			var scans []string
			d.scanQUIC = func(
				_ context.Context, cfg measure.Config, _ netip.AddrPort, host string,
				residual bool,
			) (measure.QUICCensorship, bool) {
				mu.Lock()
				defer mu.Unlock()
				scans = append(scans, fmt.Sprintf("%s %t", host, residual))
				switch {
				case host == "a.test":
					// The Initial for a.test is blocked.
					return measure.QUICCensorship{Verdict: measure.QUICCensored}, true
				case tc.cleared:
					return measure.QUICCensorship{
						Verdict: measure.QUICClear, Waited: cfg.Recheck,
					}, true
				}
				return measure.QUICCensorship{Residual: true}, true
			}
			var stdout, stderr bytes.Buffer
			opts := testOptions("a.test", "a-alias.test")
			opts.MaxTTL = 2
			require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
			out := stdout.String()
			first := out[:strings.Index(out, "a-alias.test (")]
			second := out[strings.Index(out, "a-alias.test ("):]
			assert.Contains(t, first, "  quic\n    status      censored\n")
			assert.Contains(t, second, "  quic\n"+tc.wantQUIC)
			assert.Equal(t, []string{"a.test false", "a-alias.test true"}, scans,
				"a-alias.test waits for the residual block of a.test")
		})
	}
}

// TestRun_QUICResidualPastUncheckedTarget checks that a target given as
// https://, whose QUIC is not checked, does not clear the residual block of
// the target before it at the same address for the target after it.
func TestRun_QUICResidualPastUncheckedTarget(t *testing.T) {
	d := testDeps(hosts(map[string]string{
		"a.test": "203.0.113.1", "b.test": "203.0.113.1", "c.test": "203.0.113.1",
	}), fakeTCP(1, nil), nil)
	var mu sync.Mutex
	var scans []string
	d.scanQUIC = func(
		_ context.Context, cfg measure.Config, _ netip.AddrPort, host string,
		residual bool,
	) (measure.QUICCensorship, bool) {
		mu.Lock()
		defer mu.Unlock()
		scans = append(scans, fmt.Sprintf("%s %t", host, residual))
		if host == "a.test" {
			// The Initial for a.test is blocked.
			return measure.QUICCensorship{Verdict: measure.QUICCensored}, true
		}
		return measure.QUICCensorship{Verdict: measure.QUICClear, Waited: cfg.Recheck}, true
	}
	opts := testOptions("a.test", "https://b.test", "c.test")
	opts.MaxTTL = 2

	var stdout bytes.Buffer
	require.NoError(t, run(context.Background(), opts, d, &stdout, &bytes.Buffer{}))
	out := stdout.String()
	assert.Equal(t, []string{"a.test false", "c.test true"}, scans,
		"b.test's QUIC is not checked, and c.test waits for the residual block")
	assert.Contains(t, out[strings.Index(out, "c.test ("):], ""+
		"  quic\n"+
		"    status      clear\n"+
		"    note        waited 0s for residual block from a.test\n")
}

// TestRun_TLSResidualPastUncheckedTarget checks that a target given as
// quic://, whose TLS is not checked, does not clear the residual block of
// the target before it at the same address for the target after it.
func TestRun_TLSResidualPastUncheckedTarget(t *testing.T) {
	d := testDeps(hosts(map[string]string{
		"a.test": "203.0.113.1", "b.test": "203.0.113.1", "c.test": "203.0.113.1",
	}), fakeTCP(1, nil), nil)
	useDPI(&d, func(host string) *fakeDPI {
		if host == "a.test" {
			// The ClientHello for a.test is blocked.
			return &fakeDPI{blocked: measure.TLSReset, hop: 1, passChunk: 35}
		}
		return &fakeDPI{}
	})
	var mu sync.Mutex
	var scans []string
	scanTLS := d.scanTLS
	d.scanTLS = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.TLSCensorship, bool) {
		mu.Lock()
		scans = append(scans, fmt.Sprintf("%s %t", host, residual))
		mu.Unlock()
		return scanTLS(ctx, cfg, server, host, residual)
	}
	opts := testOptions("a.test", "quic://b.test", "c.test")
	opts.MaxTTL = 2

	require.NoError(
		t,
		run(context.Background(), opts, d, &bytes.Buffer{}, &bytes.Buffer{}),
	)
	assert.Equal(t, []string{"a.test false", "c.test true"}, scans,
		"b.test's TLS is not checked, and c.test waits for the residual block")
}

func TestRun_QUICServerResidual(t *testing.T) {
	d := testDeps(hosts(map[string]string{
		"a.test": "203.0.113.1", "a-alias.test": "203.0.113.1",
	}), fakeTCP(1, nil), nil)
	// A residual block keeps a.test's server check from running.
	quic := &scriptedQUIC{
		scan: measure.QUICCensorship{Verdict: measure.QUICClear},
		scripts: map[string][]measure.QUICKind{
			measure.BenignSNI: {measure.QUICNoReply},
		},
	}
	d.waitQUIC = quic.waitQUIC
	d.scanQUIC = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.QUICCensorship, bool) {
		if residual {
			return measure.QUICCensorship{Residual: true}, true
		}
		return quic.scanQUIC(ctx, cfg, server, host, residual)
	}
	var stdout, stderr bytes.Buffer
	opts := testOptions("a.test", "a-alias.test")
	opts.MaxTTL = 2
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
	out := stdout.String()
	first := out[:strings.Index(out, "a-alias.test (")]
	second := out[strings.Index(out, "a-alias.test ("):]
	assert.Contains(t, first, ""+
		"  quic\n"+
		"    status      clear\n"+
		"    note        residual block before the server check (not cleared after 0s)\n")
	assert.Contains(t, first, "    server      ?\n")
	assert.Contains(t, second, ""+
		"  quic\n"+
		"    status      ?\n"+
		"    note        residual block from a.test (not cleared after 0s)\n",
		"a clear target whose server check was spoiled leaves its block to the next")
}

// livetestCall records the calls of a livetest.RunFunc.
type livetestCall struct {
	mu    sync.Mutex
	calls int
	// commonArgs and cases are those of the last call.
	commonArgs []string
	cases      []livetest.Case
	// ctxErr is the error of the context of the last call.
	ctxErr error
	// atCall runs in each call, before it returns.
	atCall func()
	// err is the error each call returns.
	err error
}

func (l *livetestCall) run(
	ctx context.Context,
	commonArgs []string,
	cases []livetest.Case,
	stdout, _ io.Writer,
) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	l.commonArgs = commonArgs
	l.cases = cases
	l.ctxErr = ctx.Err()
	if l.atCall != nil {
		l.atCall()
	}
	_, _ = io.WriteString(stdout, "livetest report\n")
	return l.err
}

// chunkDPI makes the DPI of d reset the ClientHello of every host of
// passChunk, unless sent in chunks of up to passChunk[host] bytes; the
// other hosts are clear. Once the checks of every target are done, the
// benign ClientHello to the hosts of stuck goes unanswered: they keep a
// residual block. It sets d.status to tell when the checks are done.
func chunkDPI(d *deps, passChunk map[string]int, stuck ...string) {
	checked := &atomic.Bool{}
	d.status = func(stderr io.Writer, _ []string) (progressFunc, io.Writer, func()) {
		return nil, stderr, func() { checked.Store(true) }
	}
	useDPI(d, func(host string) *fakeDPI {
		n, ok := passChunk[host]
		if !ok {
			return &fakeDPI{}
		}
		f := &fakeDPI{blocked: measure.TLSReset, passChunk: n}
		if slices.Contains(stuck, host) {
			f.stuck = checked
		}
		return f
	})
}

func TestRun_TryRecommended(t *testing.T) {
	d := testDeps(hosts(map[string]string{
		"a.test": "203.0.113.1", "b.test": "203.0.113.2", "c.test": "203.0.113.3",
		"clear.test": "203.0.113.4",
	}), fakeTCP(3, nil), nil)
	var sources []*fakeSource
	var sourcesMu sync.Mutex
	d.openCapture = func(captureKind, []netip.Addr) (packetSource, error) {
		sourcesMu.Lock()
		defer sourcesMu.Unlock()
		src := newFakeSource(t)
		sources = append(sources, src)
		return src, nil
	}
	chunkDPI(&d, map[string]int{"a.test": 8, "b.test": 8, "c.test": 5}, "c.test")

	lt := &livetestCall{}
	lt.atCall = func() {
		sourcesMu.Lock()
		defer sourcesMu.Unlock()
		require.Len(t, sources, 3)
		for _, src := range sources {
			assert.True(t, src.closed.Load(), "the captures are closed before livetest runs")
		}
	}
	opts := testOptions("a.test", "b.test:8443", "c.test", "clear.test")
	opts.MaxTTL = 4
	opts.DNSArgs = []string{"--dns-mode=https"}
	opts.TryRecommended = true
	opts.Livetest = lt.run

	var stdout, stderr bytes.Buffer
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))

	assert.Equal(t, 1, lt.calls)
	assert.NoError(t, lt.ctxErr, "livetest runs on a live context")
	assert.Equal(t, []livetest.Case{{
		Rule: `match.domains=["a.test", "b.test"], tls-split="mode=chunk:size=8"`,
		Targets: []livetest.Target{
			{Host: "a.test", Port: 443, HTTPS: true},
			{Host: "b.test", Port: 8443, HTTPS: true},
		},
	}}, lt.cases, "each recommended rule once, matching and requesting the targets "+
		"left that recommend it; c.test, whose residual block did not clear, and "+
		"clear.test, which recommends none, are in no case")
	assert.Equal(t, []string{"--dns-mode=https", "--desync-safe-sni=safe.test"},
		lt.commonArgs,
		"the --dns-* options and the safe-sni go to livetest once, as common options")

	out := stdout.String()
	assert.True(t, strings.HasSuffix(out, "livetest report\n"), out)
	assert.NotContains(t, out, "spoofdpi livetest", "the report has no livetest command")
	assert.Contains(
		t,
		stderr.String(),
		"probe: waiting up to 0s for the residual block at 203.0.113.3:443 (c.test) to clear\n",
	)
	assert.Contains(t, stderr.String(),
		"probe: warning: the residual block at 203.0.113.3:443 did not clear within 0s; "+
			"not trying c.test\n")
	assert.NotContains(t, stderr.String(), "203.0.113.1")
	assert.NotContains(t, stderr.String(), "203.0.113.4",
		"no wait at a target without recommended cases")
}

func TestRun_TryRecommendedReturnsLivetestError(t *testing.T) {
	d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}), fakeTCP(3, nil), nil)
	chunkDPI(&d, map[string]int{"a.test": 8})
	errLivetest := errors.New("livetest failed")
	lt := &livetestCall{err: errLivetest}
	opts := testOptions("a.test")
	opts.MaxTTL = 4
	opts.TryRecommended = true
	opts.Livetest = lt.run

	err := run(context.Background(), opts, d, &bytes.Buffer{}, &bytes.Buffer{})
	assert.Same(t, errLivetest, err, "livetest's error is returned as is")
	assert.Equal(t, 1, lt.calls)
}

func TestRun_TryRecommendedUnansweredBaseline(t *testing.T) {
	d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}), fakeTCP(3, nil), nil)
	d.residual.limit = time.Minute
	useDPI(&d, func(string) *fakeDPI {
		// The DPI resets the benign ClientHello too, with or without a
		// residual block.
		return &fakeDPI{blocked: measure.TLSReset, passChunk: 8, baseline: rst}
	})
	lt := &livetestCall{}
	opts := testOptions("a.test")
	opts.MaxTTL = 4
	opts.TryRecommended = true
	opts.Livetest = lt.run

	var stdout, stderr bytes.Buffer
	start := time.Now()
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
	assert.Less(t, time.Since(start), 10*time.Second, "no wait for the residual block")
	assert.Contains(t, stdout.String(), "benign baseline: RST")
	assert.Equal(t, 1, lt.calls, "the site is still tried")
	assert.NotContains(t, stderr.String(), "residual block")
}

func TestRun_TryRecommendedRunsNoLivetest(t *testing.T) {
	tcs := []struct {
		name string
		// targets are the --host values: a.test is clear, blocked.test and
		// stuck.test are blocked, and stuck.test keeps a residual block.
		targets        []string
		tryRecommended bool
		wantNote       string
	}{
		{
			name:    "not asked for",
			targets: []string{"blocked.test"},
		},
		{
			name:           "no recommended cases",
			targets:        []string{"a.test"},
			tryRecommended: true,
			wantNote:       "probe: note: no recommended cases to try\n",
		},
		{
			name:           "no host left",
			targets:        []string{"stuck.test"},
			tryRecommended: true,
			wantNote:       "probe: note: no hosts left to try\n",
		},
		{
			name:           "no recommended case left",
			targets:        []string{"a.test", "stuck.test"},
			tryRecommended: true,
			wantNote:       "probe: note: no recommended cases to try\n",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			d := testDeps(hosts(map[string]string{
				"a.test": "203.0.113.1", "blocked.test": "203.0.113.2",
				"stuck.test": "203.0.113.3",
			}), fakeTCP(3, nil), nil)
			chunkDPI(&d,
				map[string]int{"blocked.test": 8, "stuck.test": 8}, "stuck.test")
			lt := &livetestCall{}
			opts := testOptions(tc.targets...)
			opts.MaxTTL = 4
			opts.TryRecommended = tc.tryRecommended
			opts.Livetest = lt.run

			var stdout, stderr bytes.Buffer
			require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))
			assert.Zero(t, lt.calls)
			if tc.wantNote != "" {
				assert.True(t, strings.HasSuffix(stderr.String(), tc.wantNote), stderr.String())
			}
			assert.NotContains(t, stdout.String(), "spoofdpi livetest")
		})
	}
}

// cancelOnWrite is a writer that cancels a context once a write contains
// text.
type cancelOnWrite struct {
	w      io.Writer
	text   string
	cancel context.CancelFunc
}

func (c *cancelOnWrite) Write(p []byte) (int, error) {
	if strings.Contains(string(p), c.text) {
		c.cancel()
	}
	return c.w.Write(p)
}

func TestRun_TryRecommendedInterrupted(t *testing.T) {
	tcs := []struct {
		name string
		// at is the stderr output that interrupts the probe.
		at string
	}{
		{name: "during the probe", at: "probe: dns: "},
		{name: "while waiting for a residual block", at: "probe: waiting up to "},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			d := testDeps(hosts(map[string]string{"stuck.test": "203.0.113.3"}),
				fakeTCP(3, nil), nil)
			chunkDPI(&d, map[string]int{"stuck.test": 8}, "stuck.test")
			d.residual.limit = time.Minute
			lt := &livetestCall{}
			opts := testOptions("stuck.test")
			opts.MaxTTL = 4
			opts.TryRecommended = true
			opts.Livetest = lt.run

			var stdout, stderr bytes.Buffer
			start := time.Now()
			err := run(ctx, opts, d, &stdout,
				&cancelOnWrite{w: &stderr, text: tc.at, cancel: cancel})
			assert.Less(t, time.Since(start), 10*time.Second)
			var interrupted *InterruptedError
			require.ErrorAs(t, err, &interrupted, stderr.String())
			assert.Contains(t, stderr.String(), tc.at)
			assert.Zero(t, lt.calls)
		})
	}
}

// TestImportIsolation keeps probe independent of the server: it measures
// with its own sockets and its own capture, and sends ClientHellos with
// spoofdpi's desyncer, not through a running server.
func TestImportIsolation(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go command not found")
	}
	out, err := exec.Command(goBin, "list", "-deps", ".").Output()
	require.NoError(t, err)

	deps := strings.Fields(string(out))
	for _, pkg := range []string{
		"internal/proxy",
	} {
		for _, dep := range deps {
			assert.False(t,
				strings.HasPrefix(dep, "github.com/xvzc/spoofdpi/"+pkg),
				"probe imports %s", dep)
		}
	}
	assert.Contains(t, deps, "github.com/xvzc/spoofdpi/internal/cmd/probe")
}

var localIP = net.IPv4(192, 0, 2, 1)

// errReadTimeout is the error a capture handle's read returns when its
// read timeout expires.
var errReadTimeout error = syscall.EAGAIN

// fakeSource is a packet source fed through frames. A read with nothing to
// return fails with errReadTimeout after a short wait, as a capture handle
// with a read timeout does.
type fakeSource struct {
	t       *testing.T
	frames  chan []byte
	readErr chan error
	closed  atomic.Bool
}

func newFakeSource(t *testing.T) *fakeSource {
	return &fakeSource{t: t, frames: make(chan []byte, 64), readErr: make(chan error, 1)}
}

func (s *fakeSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if s.closed.Load() {
		s.t.Error("read after close")
	}
	select {
	case f := <-s.frames:
		return f, gopacket.CaptureInfo{}, nil
	case err := <-s.readErr:
		return nil, gopacket.CaptureInfo{}, err
	case <-time.After(10 * time.Millisecond):
		return nil, gopacket.CaptureInfo{}, errReadTimeout
	}
}

func (s *fakeSource) LinkType() layers.LinkType { return layers.LinkTypeEthernet }

func (s *fakeSource) Close() { s.closed.Store(true) }

func (s *fakeSource) SetBPFRawInstructionFilter([]capture.BPFInstruction) error {
	return nil
}

func (s *fakeSource) ClearBPF() error { return nil }

// frame builds an Ethernet/IP/TCP frame from src to dst:dstPort.
func frame(
	t *testing.T,
	src netip.AddrPort,
	dst net.IP,
	dstPort uint16,
	ttl uint8,
	syn, ack bool,
) []byte {
	t.Helper()
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(src.Port()),
		DstPort: layers.TCPPort(dstPort),
		SYN:     syn,
		ACK:     ack,
		Window:  65535,
	}
	eth := &layers.Ethernet{
		SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5},
		DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11},
	}
	var ip gopacket.SerializableLayer
	if src.Addr().Is4() {
		eth.EthernetType = layers.EthernetTypeIPv4
		ip4 := &layers.IPv4{
			Version: 4, TTL: ttl, Protocol: layers.IPProtocolTCP,
			SrcIP: src.Addr().AsSlice(), DstIP: dst.To4(),
		}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip4))
		ip = ip4
	} else {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip6 := &layers.IPv6{
			Version: 6, HopLimit: ttl, NextHeader: layers.IPProtocolTCP,
			SrcIP: src.Addr().AsSlice(), DstIP: dst,
		}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip6))
		ip = ip6
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	require.NoError(t, gopacket.SerializeLayers(buf, opts, eth, ip, tcp))
	return buf.Bytes()
}

// synAck builds a SYN/ACK frame from src to the local port dstPort.
func synAck(t *testing.T, src netip.AddrPort, dstPort uint16, ttl uint8) []byte {
	return frame(t, src, localIP, dstPort, ttl, true, true)
}

// udpFrame builds an Ethernet/IPv4/UDP frame from src to the local port
// dstPort.
func udpFrame(t *testing.T, src netip.AddrPort, dstPort uint16, ttl uint8) []byte {
	t.Helper()
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(src.Port()),
		DstPort: layers.UDPPort(dstPort),
	}
	ip := &layers.IPv4{
		Version: 4, TTL: ttl, Protocol: layers.IPProtocolUDP,
		SrcIP: src.Addr().AsSlice(), DstIP: localIP.To4(),
	}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
		DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeIPv4,
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	require.NoError(
		t,
		gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload("x")),
	)
	return buf.Bytes()
}

// synAckLearner starts a SYN/ACK learner on src for servers.
func synAckLearner(src *fakeSource, servers ...netip.Addr) *learner {
	return newLearner(src, parseSynAck, servers)
}

// feed feeds f to src and waits until l has read it, as a SYN/ACK is
// captured before the connect that got it returns.
func feed(l *learner, src *fakeSource, f []byte) {
	before := l.mark()
	src.frames <- f
	for deadline := time.Now().Add(5 * time.Second); l.mark() == before && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
}

// stopCapture makes the next read of src fail, and waits until l has
// stopped.
func stopCapture(t *testing.T, l *learner, src *fakeSource) {
	t.Helper()
	src.readErr <- errors.New("device gone")
	require.Eventually(
		t,
		func() bool { return l.err() != nil },
		5*time.Second,
		5*time.Millisecond,
	)
}

// learnedCase is a learned hop count measurement.
type learnedCase struct {
	name string
	// ttlLeft are the TTLs of the baseline reply, then of a later one.
	ttlLeft []uint8
	// delay delays the baseline reply after the attempt returns.
	delay bool
	// stopped stops the capture before the measurement.
	stopped bool
	want    LearnedResult
}

var learnedCases = []learnedCase{
	{
		name:    "learned",
		ttlLeft: []uint8{56},
		want:    LearnedResult{Status: Learned, Hops: 8, TTLLeft: 56, Seen: []uint8{8}},
	},
	{
		name:    "reply after the attempt returns",
		ttlLeft: []uint8{56},
		delay:   true,
		want:    LearnedResult{Status: Learned, Hops: 8, TTLLeft: 56, Seen: []uint8{8}},
	},
	{
		name:    "replies vary",
		ttlLeft: []uint8{56, 55},
		want: LearnedResult{
			Status:  Learned,
			Hops:    8,
			TTLLeft: 56,
			Seen:    []uint8{8, 9},
		},
	},
	{
		name: "not captured",
		want: LearnedResult{Status: LearnedNotCaptured},
	},
	{
		name:    "capture stopped",
		stopped: true,
		want: LearnedResult{
			Status: LearnedNotCaptured,
			Reason: "capture stopped: device gone",
		},
	},
}

// reply sends the reply of tc for an attempt with the given TTL, from
// server to localPort, to src.
func (tc learnedCase) reply(
	l *learner,
	src *fakeSource,
	ttl int,
	baseline bool,
	frame func(ttlLeft uint8) []byte,
) {
	switch {
	case baseline && len(tc.ttlLeft) > 0 && tc.delay:
		// Within the learn wait, but after the attempt returns.
		time.AfterFunc(50*time.Millisecond, func() { src.frames <- frame(tc.ttlLeft[0]) })
	case baseline && len(tc.ttlLeft) > 0:
		feed(l, src, frame(tc.ttlLeft[0]))
	case !baseline && ttl == 9 && len(tc.ttlLeft) > 1:
		feed(l, src, frame(tc.ttlLeft[1]))
	}
}

// testAnswerWait is the AnswerWait of the scans of a fakeDPI: four round
// trips of 10ms, raised to the least wait.
const testAnswerWait = 500 * time.Millisecond

// fakeDPI answers the scans and attempts of the DPI checks as a DPI on the
// path would. Its zero value is a clear path.
type fakeDPI struct {
	// blocked is the answer kind of a blocked ClientHello; 0 or TLSPass
	// means none is blocked.
	blocked measure.TLSKind
	// passChunk is the largest chunk size that gets through, 0 for none.
	passChunk int
	// disorderPasses is set when disordered chunks get through.
	disorderPasses bool
	// hop is the hop the DPI is at, 0 for none.
	hop int
	// unreachable fails every connection.
	unreachable bool
	// residual blocks the benign ClientHello, and so does stuck once it is
	// set.
	residual bool
	stuck    *atomic.Bool
	// baseline, if its Kind is set, is the answer to the benign
	// ClientHello.
	baseline measure.TLSAnswer
	// dropsFirstBenign drops the first benign ClientHello of the scan: its
	// residual wait waits a recheck for it, and its baseline is silent.
	dropsFirstBenign bool
	// dropBenignFrom, if not 0, drops the benign ClientHellos of the
	// attempts from the dropBenignFrom-th on, from 1.
	dropBenignFrom int
	// fakePass says whether the fake of a variant fools the DPI; nil
	// fools it with none.
	fakePass func(v fakeVariant) bool
	// serverAnswer is the answer to the ClientHello after the fake of a
	// variant in the server check; nil, or a false ok, means the server
	// drops the fake.
	serverAnswer func(v fakeVariant) (a measure.TLSAnswer, ok bool)

	mu       sync.Mutex
	attempts []attempt
	benigns  int
	// scans are the residual arguments of the scans, and located the hop
	// counts of the position scans.
	scans   []bool
	located []int
}

// block is the answer to a ClientHello of the site that is blocked.
func (f *fakeDPI) block() measure.TLSAnswer {
	if f.blocked == 0 {
		return pass
	}
	return measure.TLSAnswer{Kind: f.blocked}
}

// benign is the answer to the benign ClientHello.
func (f *fakeDPI) benign() measure.TLSAnswer {
	switch {
	case f.residual, f.stuck != nil && f.stuck.Load():
		return drop
	case f.baseline.Kind != 0:
		return f.baseline
	}
	return pass
}

func (f *fakeDPI) scanTLS(
	ctx context.Context,
	cfg measure.Config,
	_ netip.AddrPort,
	_ string,
	residual bool,
) (measure.TLSCensorship, bool) {
	f.mu.Lock()
	f.scans = append(f.scans, residual)
	f.mu.Unlock()
	step := func(name string) {
		if cfg.Step != nil {
			cfg.Step(name)
		}
	}

	step("connect")
	if ctx.Err() != nil {
		return measure.TLSCensorship{}, false
	}
	if f.unreachable {
		return measure.TLSCensorship{Connect: drop}, true
	}
	c := measure.TLSCensorship{Connect: pass, AnswerWait: testAnswerWait}
	c.Baseline = f.benign()
	if residual {
		step("residual check")
		if c.Baseline.Class() != answered {
			if cfg.Waiting != nil {
				cfg.Waiting(time.Now(), cfg.Limit)
			}
			return measure.TLSCensorship{Connect: pass, Residual: true}, true
		}
		if f.dropsFirstBenign {
			if cfg.Waiting != nil {
				cfg.Waiting(time.Now(), cfg.Limit)
			}
			c.Waited = cfg.Recheck
		}
	} else {
		step("baseline")
		if f.dropsFirstBenign {
			c.Baseline = drop
		}
	}
	step("block")
	c.Block = f.block()
	return c, true
}

func (f *fakeDPI) locate(
	ctx context.Context,
	cfg measure.Config,
	_ netip.AddrPort,
	_ string,
	c measure.TLSCensorship,
	hops int,
	_ *capture.FlowWatch,
) (measure.DPILocation, bool) {
	f.mu.Lock()
	f.located = append(f.located, hops)
	f.mu.Unlock()
	silent := c.Block.Kind == measure.TLSSilent
	if c.Block.Kind != measure.TLSReset && !silent {
		return measure.DPILocation{Reason: "block is neither RST nor silent"}, true
	}
	for ttl := 1; ttl <= hops; ttl++ {
		if cfg.Step != nil {
			cfg.Step(fmt.Sprintf("position TTL %d", ttl))
		}
		if ctx.Err() != nil {
			return measure.DPILocation{}, false
		}
		if f.hop > 0 && ttl >= f.hop {
			return measure.DPILocation{Hop: ttl, Sent: true}, true
		}
	}
	if silent {
		return measure.DPILocation{Reason: "per-packet drop", Sent: hops > 0}, true
	}
	return measure.DPILocation{Sent: hops > 0}, true
}

// waitTLS answers at once when the benign ClientHello is answered, and
// waits out the limit otherwise.
func (f *fakeDPI) waitTLS(
	ctx context.Context,
	cfg measure.Config,
	_ netip.AddrPort,
) (measure.TLSAnswer, time.Duration, bool) {
	if b := f.benign(); b.Class() == answered {
		return b, 0, true
	}
	if cfg.Waiting != nil {
		cfg.Waiting(time.Now(), cfg.Limit)
	}
	select {
	case <-time.After(cfg.Limit):
	case <-ctx.Done():
	}
	return measure.TLSAnswer{}, 0, false
}

func (f *fakeDPI) attempt(_ context.Context, a attempt) measure.TLSAnswer {
	f.mu.Lock()
	f.attempts = append(f.attempts, a)
	f.mu.Unlock()

	switch a.step {
	case stepChunks:
		if a.size <= f.passChunk {
			return pass
		}
		return f.block()
	case stepDisorder:
		if f.disorderPasses {
			return pass
		}
		return f.block()
	case stepBenign:
		f.mu.Lock()
		f.benigns++
		n := f.benigns
		f.mu.Unlock()
		if f.dropBenignFrom > 0 && n >= f.dropBenignFrom {
			return drop
		}
		return f.benign()
	case stepFake:
		if f.fakePass != nil && f.fakePass(a.variant) {
			return pass
		}
		return f.block()
	case stepServerFake, stepServerFakeHost:
		if f.serverAnswer == nil {
			return pass
		}
		if o, ok := f.serverAnswer(a.variant); ok {
			return o
		}
		return pass
	}
	panic("unknown step")
}

// steps returns the attempts made with step.
func (f *fakeDPI) steps(step dpiStep) []attempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []attempt
	for _, a := range f.attempts {
		if a.step == step {
			out = append(out, a)
		}
	}
	return out
}

// testRunner returns the runner of the DPI checks of a target of f, with a
// measured hop count of 12.
func testRunner(f *fakeDPI) *dpiRunner {
	return &dpiRunner{
		cfg: measure.Config{
			Timeout: time.Second,
			Recheck: 10 * time.Millisecond,
			Limit:   50 * time.Millisecond,
		},
		addr:         testServer,
		host:         "a.test",
		hops:         12,
		hopsMeasured: true,
		attempt:      f.attempt,
		scanTLS:      f.scanTLS,
		locate:       f.locate,
	}
}

// scriptedQUIC is the QUIC side of a server: the scan of its QUIC check
// finds scan, and it answers the benign Initials of the residual waits, and
// the attempts of the fake and server checks, from scripts of answers per
// quicSend key, the last one repeating; it records the keys. A key without
// a script is answered.
type scriptedQUIC struct {
	scan    measure.QUICCensorship
	scripts map[string][]measure.QUICKind
	// answersFake is set when the server answers the fake Initials.
	answersFake bool

	mu      sync.Mutex
	sent    []string
	servers []netip.AddrPort
	// scans are the residual arguments of the scans.
	scans []bool
}

// next records an Initial of key and returns the next answer of its
// script, and whether it is the last one.
func (s *scriptedQUIC) next(key string) (measure.QUICKind, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, key)
	script := s.scripts[key]
	if len(script) == 0 {
		return measure.QUICReply, true
	}
	if len(script) > 1 {
		s.scripts[key] = script[1:]
	}
	return script[0], len(script) == 1
}

func (s *scriptedQUIC) attempts(server netip.AddrPort) quicAttemptFunc {
	s.mu.Lock()
	s.servers = append(s.servers, server)
	s.mu.Unlock()
	return func(_ context.Context, q quicSend) measure.QUICAnswer {
		k, _ := s.next(q.key())
		return measure.QUICAnswer{Kind: k, AnsweredOther: q.fakeTTL > 0 && s.answersFake}
	}
}

func (s *scriptedQUIC) scanQUIC(
	ctx context.Context,
	cfg measure.Config,
	_ netip.AddrPort,
	_ string,
	residual bool,
) (measure.QUICCensorship, bool) {
	s.mu.Lock()
	s.scans = append(s.scans, residual)
	s.mu.Unlock()
	if cfg.Step != nil {
		cfg.Step("censorship")
	}
	return s.scan, ctx.Err() == nil
}

// waitQUIC answers the benign Initials from the script of the benign
// name until one is answered, or the script ends unanswered. Each
// unanswered one waits a recheck.
func (s *scriptedQUIC) waitQUIC(
	ctx context.Context,
	cfg measure.Config,
	_ netip.AddrPort,
) (measure.QUICAnswer, time.Duration, bool) {
	start := time.Now()
	var waited time.Duration
	for ctx.Err() == nil {
		k, last := s.next(measure.BenignSNI)
		a := measure.QUICAnswer{Kind: k}
		if quicAnswered(a) || k == measure.QUICLocal {
			return a, waited, true
		}
		if last {
			return a, 0, false
		}
		if cfg.Waiting != nil {
			cfg.Waiting(start, cfg.Limit)
		}
		waited += cfg.Recheck
	}
	return measure.QUICAnswer{}, 0, false
}

// key is the key of the script of q: its server name, after "fake <TTL> "
// when it sends a fake Initial.
func (q quicSend) key() string {
	if q.fakeTTL == 0 {
		return q.sni
	}
	return fmt.Sprintf("fake %d %s", q.fakeTTL, q.sni)
}

func (s *scriptedQUIC) count(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sent := range s.sent {
		if sent == key {
			n++
		}
	}
	return n
}

var testServer = netip.MustParseAddrPort("203.0.113.10:443")

// fakeTCP returns a dialFunc whose connections complete at the default TTL
// unless baselineErr is set, and at TTL minTTL and above. Lower TTLs fail
// with EHOSTUNREACH, as on Linux.
func fakeTCP(minTTL int, baselineErr error) dialFunc {
	return func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		if ttl == 0 && baselineErr != nil {
			return nil, baselineErr
		}
		if ttl != 0 && ttl < minTTL {
			return nil, &net.OpError{
				Op:  "dial",
				Net: "tcp4",
				Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH),
			}
		}
		return newFakeConn(), nil
	}
}

func testProber(dialTCP, dialUDP dialFunc) *Prober {
	return &Prober{
		cfg:       Config{MaxTTL: 16, Timeout: time.Second},
		dialTCP:   dialTCP,
		dialUDP:   dialUDP,
		learnWait: 200 * time.Millisecond,
		scans:     measureScans,
		safeSNI:   "safe.test",
	}
}

// versionNegotiation builds a Version Negotiation packet with the given
// connection IDs and versions.
func versionNegotiation(dcid, scid []byte, versions ...uint32) []byte {
	b := []byte{0x80 | 0x40, 0, 0, 0, 0}
	b = append(b, byte(len(dcid)))
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	for _, v := range versions {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

// loopbackPair returns the two ends of a TCP connection on 127.0.0.1.
func loopbackPair(t *testing.T) (client *net.TCPConn, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	require.NoError(t, err)
	server = <-accepted
	require.NotNil(t, server)
	t.Cleanup(func() {
		_ = c.Close()
		_ = server.Close()
	})
	return c.(*net.TCPConn), server
}

func TestGroupByAddr(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.1")
	b := netip.MustParseAddr("203.0.113.2")
	c := netip.MustParseAddr("203.0.113.3")
	assert.Equal(t,
		[][]int{{0, 2, 5}, {1}, {4}},
		groupByAddr([]netip.Addr{a, b, a, {}, c, a}))
	assert.Nil(t, groupByAddr([]netip.Addr{{}, {}}))
}

func TestResolveTarget(t *testing.T) {
	resolveTo := func(addrs ...string) resolveFunc {
		return func(ctx context.Context, host string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
	}
	failing := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, errors.New("no such host")
	}
	tcs := []struct {
		name     string
		host     string
		resolve  resolveFunc
		wantAddr string
		wantNote string
	}{
		{
			name:     "first IPv4",
			host:     "a.test",
			resolve:  resolveTo("2001:db8::1", "203.0.113.1", "203.0.113.2"),
			wantAddr: "203.0.113.1",
		},
		{
			name:     "mapped IPv4",
			host:     "a.test",
			resolve:  resolveTo("::ffff:203.0.113.1"),
			wantAddr: "203.0.113.1",
		},
		{
			name:     "IPv6 only",
			host:     "a.test",
			resolve:  resolveTo("2001:db8::1"),
			wantNote: "no IPv4 address",
		},
		{
			name:     "no address",
			host:     "a.test",
			resolve:  resolveTo(),
			wantNote: "no IPv4 address",
		},
		{
			name:     "error",
			host:     "a.test",
			resolve:  failing,
			wantNote: "resolve: no such host",
		},
		{
			name:     "IPv4 literal",
			host:     "203.0.113.9",
			resolve:  resolveTo("203.0.113.9"),
			wantAddr: "203.0.113.9",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			addr, note := resolveTarget(
				context.Background(),
				tc.resolve,
				Target{Host: tc.host},
			)
			if tc.wantAddr == "" {
				assert.False(t, addr.IsValid())
			} else {
				assert.Equal(t, netip.MustParseAddr(tc.wantAddr), addr)
			}
			assert.Equal(t, tc.wantNote, note)
		})
	}
}

// refusedUDPConn is a connected UDP socket to a closed port. It has only
// the methods a UDP attempt uses.
type refusedUDPConn struct{ net.Conn }

func (refusedUDPConn) Write(b []byte) (int, error) { return len(b), nil }
func (refusedUDPConn) Close() error                { return nil }

func (refusedUDPConn) Read([]byte) (int, error) {
	return 0, &net.OpError{
		Op:  "read",
		Err: os.NewSyscallError("recvfrom", syscall.ECONNREFUSED),
	}
}

func (refusedUDPConn) SetReadDeadline(time.Time) error { return nil }

func refusedUDP(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
	return refusedUDPConn{}, nil
}

func TestProbe_TCPAndUDPRunConcurrently(t *testing.T) {
	var started sync.WaitGroup
	started.Add(2)
	both := make(chan struct{})
	go func() { started.Wait(); close(both) }()
	var once [2]sync.Once
	waitBoth := func(i int) bool {
		once[i].Do(started.Done)
		select {
		case <-both:
			return true
		case <-time.After(5 * time.Second):
			return false
		}
	}

	tcp := fakeTCP(5, nil)
	p := testProber(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			if ttl == 0 && !waitBoth(0) {
				return nil, context.DeadlineExceeded
			}
			return tcp(ctx, ttl, addr)
		},
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			waitBoth(1)
			return refusedUDP(ctx, ttl, addr)
		},
	)
	got := p.Probe(context.Background(), target(t, "a.test"), testServer.Addr())
	assert.Equal(t, TCPResult{Status: TCPMeasured, Hops: 4}, got.TCP)
	assert.Equal(t, LearnedResult{Status: LearnedSkipped}, got.TCPLearned)
	assert.Equal(t, UDPResult{Status: UDPMeasured, Hops: 0}, got.UDP)
	assert.Equal(t, LearnedResult{Status: LearnedNoUDPReply}, got.UDPLearned)
}

func TestProbe_Ports(t *testing.T) {
	for host, want := range map[string]uint16{"a.test": 443, "a.test:8443": 8443} {
		t.Run(host, func(t *testing.T) {
			var (
				mu    sync.Mutex
				ports = map[string][]uint16{}
			)
			record := func(proto string, inner dialFunc) dialFunc {
				return func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
					mu.Lock()
					ports[proto] = append(ports[proto], addr.Port())
					mu.Unlock()
					return inner(ctx, ttl, addr)
				}
			}
			got := testProber(
				record("tcp", fakeTCP(3, nil)),
				record("udp", refusedUDP),
			).Probe(
				context.Background(), target(t, host), testServer.Addr())
			assert.Equal(t, TCPResult{Status: TCPMeasured, Hops: 2}, got.TCP)
			assert.Equal(t, UDPResult{Status: UDPMeasured, Hops: 0}, got.UDP)
			for _, proto := range []string{"tcp", "udp"} {
				assert.NotEmpty(t, ports[proto], proto)
				for _, port := range ports[proto] {
					assert.Equal(t, want, port, proto)
				}
			}
		})
	}
}

// TestRun_TargetPort checks that every check of a target goes to its port:
// the hop counts, the DPI and server checks, and the QUIC checks.
func TestRun_TargetPort(t *testing.T) {
	var (
		mu    sync.Mutex
		ports = map[string][]uint16{}
	)
	recordPort := func(check string, port uint16) {
		mu.Lock()
		defer mu.Unlock()
		ports[check] = append(ports[check], port)
	}
	recordDial := func(check string, inner dialFunc) dialFunc {
		return func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			recordPort(check, addr.Port())
			return inner(ctx, ttl, addr)
		}
	}
	d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}),
		recordDial("tcp", fakeTCP(3, nil)), recordDial("udp", refusedUDP))
	d.attempts = func(server netip.AddrPort, host string) attemptFunc {
		recordPort("dpi", server.Port())
		return clearPath(server, host)
	}
	scanTLS, scanQUIC := d.scanTLS, d.scanQUIC
	d.scanTLS = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.TLSCensorship, bool) {
		recordPort("dpi", server.Port())
		return scanTLS(ctx, cfg, server, host, residual)
	}
	d.quicAttempts = func(server netip.AddrPort) quicAttemptFunc {
		recordPort("quic", server.Port())
		return clearQUIC(server)
	}
	d.scanQUIC = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.QUICCensorship, bool) {
		recordPort("quic", server.Port())
		return scanQUIC(ctx, cfg, server, host, residual)
	}

	var stdout bytes.Buffer
	require.NoError(t, run(context.Background(), testOptions("a.test:8443"), d,
		&stdout, &bytes.Buffer{}))
	assert.True(t, strings.HasPrefix(stdout.String(), "a.test:8443 (203.0.113.1)\n"),
		"the report shows the port: %s", stdout.String())
	for _, check := range []string{"tcp", "udp", "dpi", "quic"} {
		assert.NotEmpty(t, ports[check], check)
		for _, port := range ports[check] {
			assert.Equal(t, uint16(8443), port, check)
		}
	}
}

func TestRun_Schemes(t *testing.T) {
	d := testDeps(
		hosts(map[string]string{
			"a.test": "203.0.113.1", "b.test": "203.0.113.2", "c.test": "203.0.113.3",
		}),
		fakeTCP(7, nil),
		refusedUDP,
	)
	var mu sync.Mutex
	var tlsChecked, quicChecked []string
	scanTLS, scanQUIC := d.scanTLS, d.scanQUIC
	d.scanTLS = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.TLSCensorship, bool) {
		mu.Lock()
		tlsChecked = append(tlsChecked, host)
		mu.Unlock()
		return scanTLS(ctx, cfg, server, host, residual)
	}
	d.scanQUIC = func(
		ctx context.Context, cfg measure.Config, server netip.AddrPort, host string,
		residual bool,
	) (measure.QUICCensorship, bool) {
		mu.Lock()
		quicChecked = append(quicChecked, host)
		mu.Unlock()
		return scanQUIC(ctx, cfg, server, host, residual)
	}

	var stdout bytes.Buffer
	require.NoError(t, run(context.Background(),
		testOptions("a.test", "https://b.test", "QUIC://c.test"),
		d, &stdout, &bytes.Buffer{}))
	assert.ElementsMatch(t, []string{"a.test", "b.test"}, tlsChecked,
		"the TLS checks run for the bare and the https:// target")
	assert.ElementsMatch(t, []string{"a.test", "c.test"}, quicChecked,
		"the QUIC checks run for the bare and the quic:// target")
	assert.Equal(t, ""+
		"a.test (203.0.113.1)\n"+
		"  https\n"+
		"    status      clear\n"+
		"    hops(tcp)   6 actual / -\n"+
		"    server      unknown (needs root)\n"+
		"  quic\n"+
		"    status      clear\n"+
		"    hops(udp)   0 actual / - (not learned)\n"+
		"    server      ok\n"+
		"\n"+
		"b.test (203.0.113.2)\n"+
		"  https\n"+
		"    status      clear\n"+
		"    hops(tcp)   6 actual / -\n"+
		"    server      unknown (needs root)\n"+
		"  quic\n"+
		"    hops(udp)   0 actual / - (not learned)\n"+
		"\n"+
		"c.test (203.0.113.3)\n"+
		"  https\n"+
		"    hops(tcp)   6 actual / -\n"+
		"  quic\n"+
		"    status      clear\n"+
		"    hops(udp)   0 actual / - (not learned)\n"+
		"    server      ok\n",
		stdout.String(), "both hop counts are measured for every target")
}

func TestRun_SchemesMerge(t *testing.T) {
	d := testDeps(hosts(map[string]string{"a.test": "203.0.113.1"}), fakeTCP(7, nil), nil)
	var stdout bytes.Buffer
	require.NoError(t, run(context.Background(),
		testOptions("quic://a.test", "https://a.test:443"),
		d, &stdout, &bytes.Buffer{}))
	assert.Equal(t, ""+
		"a.test (203.0.113.1)\n"+
		"  https\n"+
		"    status      clear\n"+
		"    hops(tcp)   6 actual / -\n"+
		"    server      unknown (needs root)\n"+
		"  quic\n"+
		"    status      clear\n"+
		"    hops(udp)   0 actual / - (not learned)\n"+
		"    server      ok\n",
		stdout.String(), "one target with both checks")
}

func TestDPIHops(t *testing.T) {
	assert.Equal(t, 11, dpiHops(TCPResult{Status: TCPMeasured, Hops: 11}, 32))
	assert.Equal(t, 32, dpiHops(TCPResult{Status: TCPAboveMax, Hops: 31}, 32))
	assert.Equal(t, 32, dpiHops(TCPResult{Status: TCPNoHandshake}, 32))
}

func TestInterruptedError_ExitStatus(t *testing.T) {
	for sig, want := range map[os.Signal]int{
		syscall.SIGINT:  130,
		syscall.SIGTERM: 143,
		syscall.SIGHUP:  129,
		nil:             130,
	} {
		assert.Equal(t, want, (&InterruptedError{Signal: sig}).ExitStatus(), sig)
	}
}

func TestInterruptedError_Message(t *testing.T) {
	assert.Equal(
		t,
		"interrupted by SIGINT",
		(&InterruptedError{Signal: syscall.SIGINT}).Error(),
	)
	assert.Equal(
		t,
		"interrupted by SIGTERM",
		(&InterruptedError{Signal: syscall.SIGTERM}).Error(),
	)
	assert.Equal(
		t,
		"interrupted by SIGHUP",
		(&InterruptedError{Signal: syscall.SIGHUP}).Error(),
	)
	assert.Equal(t, "interrupted", (&InterruptedError{}).Error())
}

func TestStopOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			if signal.Ignored(sig) {
				t.Skip("the test process ignores the signal")
			}
			ctx, stop := stopOnSignal(context.Background())
			defer stop()

			require.NoError(t, syscall.Kill(os.Getpid(), sig))
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("the context was not cancelled")
			}
			var interrupted *InterruptedError
			require.True(t, errors.As(context.Cause(ctx), &interrupted))
			assert.Equal(t, sig, interrupted.Signal)
		})
	}
}

func TestStopOnSignal_IgnoredSIGHUP(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("the test process already ignores SIGHUP")
	}
	signal.Ignore(syscall.SIGHUP)
	t.Cleanup(func() {
		// signal.Reset would leave SIGHUP reported as ignored. Notify
		// clears that, and Stop then restores the default action.
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGHUP)
		signal.Stop(c)
	})
	require.True(t, signal.Ignored(syscall.SIGHUP))

	ctx, stop := stopOnSignal(context.Background())
	defer stop()

	assert.True(t, signal.Ignored(syscall.SIGHUP), "SIGHUP is still ignored")
	// Were SIGHUP registered, it would no longer be ignored and would
	// cancel the context.
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGHUP))
	select {
	case <-ctx.Done():
		t.Fatal("an ignored SIGHUP cancelled the context")
	case <-time.After(200 * time.Millisecond):
	}
}
