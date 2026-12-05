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

// clearPath answers every attempt of the DPI checks as a path without
// DPI.
func clearPath(netip.AddrPort, string) attemptFunc {
	return func(context.Context, attempt) outcome { return outcome{kind: outPass} }
}

// clearQUIC answers every Initial of the QUIC check as a path without
// DPI.
func clearQUIC(netip.AddrPort) quicAttemptFunc {
	return func(context.Context, quicSend) quicAttemptResult {
		return quicAttemptResult{outcome: quicReply}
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
		residual: residualWait{
			recheck: 10 * time.Millisecond,
			limit:   50 * time.Millisecond,
		},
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
	assert.Equal(t, captureWarning, lines[1])
	assert.Len(t, lines, 2, "no per-target lines on stderr")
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
	assert.Less(t, rec.index(1, "hops"), rec.index(0, "queued for checks"),
		"targets at different addresses run concurrently")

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
	assert.Greater(t, maxTargets, 1, "targets run concurrently")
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
			modify:  func(o *Options) { o.Hosts = []string{"https://a.test"} },
			wantErr: `--host: "https://a.test": give host[:port], without a scheme`,
		},
		{
			name:    "same host twice",
			modify:  func(o *Options) { o.Hosts = []string{"a.test", "B.test", "A.test:443"} },
			wantErr: `--host: "A.test:443" is given twice`,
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

// timeline records the order of the hop measurements of addresses, and of
// the QUIC and DPI checks of targets, and whether the DPI checks of two
// targets overlap.
type timeline struct {
	mu        sync.Mutex
	events    []string
	activeDPI map[string]bool
	overlaps  map[[2]string]bool
	firstStep map[string]dpiStep
}

func newTimeline() *timeline {
	return &timeline{
		activeDPI: map[string]bool{},
		overlaps:  map[[2]string]bool{},
		firstStep: map[string]dpiStep{},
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
	return func(_ context.Context, s quicSend) quicAttemptResult {
		tl.record("quic " + server.Addr().String() + " " + s.sni)
		return quicAttemptResult{outcome: quicReply}
	}
}

func (tl *timeline) attempts(_ netip.AddrPort, host string) attemptFunc {
	return func(ctx context.Context, a attempt) outcome {
		tl.mu.Lock()
		tl.events = append(tl.events, "dpi "+host)
		if _, ok := tl.firstStep[host]; !ok {
			tl.firstStep[host] = a.step
		}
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
		return outcome{kind: outPass}
	}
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

	opts := testOptions("a.test", "b.test", "a-alias.test")
	opts.MaxTTL = 4
	var stdout, stderr bytes.Buffer
	require.NoError(t, run(context.Background(), opts, d, &stdout, &stderr))

	const a = "203.0.113.1"
	assert.Less(t, tl.index("hops "+a, true), tl.index("quic "+a, false),
		"the hops of every target at an address come before their checks")
	assert.Less(t, tl.index("quic "+a+" a.test", true), tl.index("dpi a.test", false),
		"the QUIC check of a target comes before its DPI checks")
	assert.Less(t, tl.index("quic "+a+" "+benignSNI, false),
		tl.index("quic "+a+" a.test", false), "the benign Initial goes first")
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
	assert.True(
		t,
		tl.overlaps[[2]string{"a.test", "b.test"}] ||
			tl.overlaps[[2]string{"a-alias.test", "b.test"}],
		"DPI checks at different addresses run concurrently",
	)

	assert.Equal(t, stepConnect, tl.firstStep["a.test"], "the DPI checks connect first")
	assert.Equal(
		t,
		stepConnect,
		tl.firstStep["a-alias.test"],
		"the DPI checks connect first",
	)
}

func TestRun_InterruptedDuringDPI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := testDeps(
		hosts(map[string]string{"fast.test": "203.0.113.1", "slow.test": "203.0.113.2"}),
		fakeTCP(1, nil), nil)
	var once sync.Once
	d.attempts = func(server netip.AddrPort, host string) attemptFunc {
		if host == "fast.test" {
			return clearPath(server, host)
		}
		return func(ctx context.Context, a attempt) outcome {
			once.Do(func() { time.AfterFunc(100*time.Millisecond, cancel) })
			<-ctx.Done()
			return outcome{kind: outDrop}
		}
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
	d.quicAttempts = func(server netip.AddrPort) quicAttemptFunc {
		if server.Addr() == netip.MustParseAddr("203.0.113.1") {
			return clearQUIC(server)
		}
		return func(ctx context.Context, _ quicSend) quicAttemptResult {
			once.Do(func() { time.AfterFunc(100*time.Millisecond, cancel) })
			<-ctx.Done()
			return quicAttemptResult{outcome: quicNoReply}
		}
	}
	var dpiSlow atomic.Bool
	d.attempts = func(server netip.AddrPort, host string) attemptFunc {
		if host == "slow.test" {
			dpiSlow.Store(true)
		}
		return clearPath(server, host)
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
			"resolving",
			"hops",
			"queued for checks",
			"quic",
			"quic server",
			"dpi connect",
		},
		phases[0][:6],
		"the QUIC checks come before the DPI checks",
	)
	assert.Contains(t, phases[0], "dpi block")
	assert.Equal(t, []string{"resolving"}, phases[1], "an unresolved target")
	assert.Equal(t, captureWarning+"\n",
		strings.SplitAfterN(stderr.String(), "\n", 2)[1], "warnings still reach stderr")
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
			var mu sync.Mutex
			secondBenign := 0
			d.attempts = func(_ netip.AddrPort, host string) attemptFunc {
				return func(_ context.Context, a attempt) outcome {
					mu.Lock()
					defer mu.Unlock()
					switch {
					case host == "a.test" && a.step == stepUnsplit && tc.firstRST:
						return outcome{kind: outRST}
					case host == "a.test" && a.step == stepPositionRST:
						return outcome{kind: outRST}
					case host == "a-alias.test" && a.step == stepBenign:
						// The first benign ClientHello of the second
						// target is dropped.
						if secondBenign++; secondBenign == 1 {
							return outcome{kind: outDrop}
						}
					}
					return outcome{kind: outPass}
				}
			}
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
	d.attempts = func(server netip.AddrPort, host string) attemptFunc {
		f := &fakeDPI{
			fakePass:     fooled(true, 9999, 66000, true),
			serverAnswer: breaksBelow(517, 0, outcome{kind: outOther, detail: "closed"}),
		}
		if host == "blocked.test" {
			f.blocked, f.hop = outRST, 3
		}
		return f.attempt
	}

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
		"    --desync-tls-fake-preflight 2\n"+
		"    --desync-tls-fake-preflight 2 "+
		"--desync-tls-fake-seq-offset=-2048\n"+
		"    --desync-tls-fake-preflight 2 "+
		"--desync-tls-fake-ack-offset=-256\n"+
		"    --desync-tls-fake-preflight 2 "+
		"--desync-tls-fake-bad-md5sig\n"+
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
			d.attempts = func(netip.AddrPort, string) attemptFunc {
				return (&fakeDPI{blocked: outRST, hop: 2}).attempt
			}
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
			var mu sync.Mutex
			benign := map[string]int{}
			d.attempts = func(_ netip.AddrPort, host string) attemptFunc {
				return func(_ context.Context, a attempt) outcome {
					mu.Lock()
					defer mu.Unlock()
					if a.step != stepBenign {
						return outcome{kind: outPass}
					}
					benign[host]++
					switch {
					case host == "a.test" && benign[host] == 2 && tc.residual:
						return outcome{kind: outDrop}
					case host == "a-alias.test" && benign[host] == 1:
						// The first benign ClientHello of the second
						// target is dropped.
						return outcome{kind: outDrop}
					}
					return outcome{kind: outPass}
				}
			}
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
		// clearAfter is the number of benign Initials of the second target
		// that go unanswered; -1 means all.
		clearAfter int
		wantQUIC   string
	}{
		{
			name:       "cleared after waiting",
			clearAfter: 1,
			wantQUIC: "" +
				"    status      clear\n" +
				"    note        waited 0s for residual block from a.test\n",
		},
		{
			name:       "not cleared",
			clearAfter: -1,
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
			var sent []string
			blocked := false
			unanswered := 0
			d.quicAttempts = func(netip.AddrPort) quicAttemptFunc {
				return func(_ context.Context, s quicSend) quicAttemptResult {
					mu.Lock()
					defer mu.Unlock()
					sent = append(sent, s.sni)
					switch {
					case s.fakeTTL > 0:
						// The last Initial of a.test, of its server check,
						// leaves a residual block.
						blocked = true
						return quicAttemptResult{outcome: quicReply}
					case s.sni == "a.test":
						// The Initial for a.test is blocked.
						return quicAttemptResult{outcome: quicNoReply}
					case blocked && (tc.clearAfter < 0 || unanswered < tc.clearAfter):
						unanswered++
						return quicAttemptResult{outcome: quicNoReply}
					}
					return quicAttemptResult{outcome: quicReply}
				}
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
			if tc.clearAfter < 0 {
				assert.NotContains(t, sent, "a-alias.test", "the real Initial is not sent")
			}
		})
	}
}

// TestRun_QUICResidualPastUncheckedTarget checks that a target whose QUIC
// --quic-host leaves out does not clear the residual block of the target
// before it at the same address for the target after it.
func TestRun_QUICResidualPastUncheckedTarget(t *testing.T) {
	d := testDeps(hosts(map[string]string{
		"a.test": "203.0.113.1", "b.test": "203.0.113.1", "c.test": "203.0.113.1",
	}), fakeTCP(1, nil), nil)
	var mu sync.Mutex
	var sent []string
	blocked := false
	unanswered := 0
	d.quicAttempts = func(netip.AddrPort) quicAttemptFunc {
		return func(_ context.Context, s quicSend) quicAttemptResult {
			mu.Lock()
			defer mu.Unlock()
			sent = append(sent, s.sni)
			switch {
			case s.fakeTTL > 0:
				// The server check of a.test leaves a residual block.
				blocked = true
				return quicAttemptResult{outcome: quicReply}
			case s.sni == "a.test":
				// The Initial for a.test is blocked.
				return quicAttemptResult{outcome: quicNoReply}
			case blocked && unanswered < 1:
				// The first benign Initial after it goes unanswered.
				unanswered++
				return quicAttemptResult{outcome: quicNoReply}
			}
			return quicAttemptResult{outcome: quicReply}
		}
	}
	opts := testOptions("a.test", "b.test", "c.test")
	opts.QUICHosts = []string{"a.test", "c.test"}
	opts.MaxTTL = 2

	var stdout bytes.Buffer
	require.NoError(t, run(context.Background(), opts, d, &stdout, &bytes.Buffer{}))
	out := stdout.String()
	assert.NotContains(t, sent, "b.test", "b.test's QUIC is not checked")
	assert.Equal(t, 1, unanswered, "c.test waits for the residual block")
	assert.Contains(t, out[strings.Index(out, "c.test ("):], ""+
		"  quic\n"+
		"    status      clear\n"+
		"    note        waited 0s for residual block from a.test\n")
}

func TestRun_QUICServerResidual(t *testing.T) {
	d := testDeps(hosts(map[string]string{
		"a.test": "203.0.113.1", "a-alias.test": "203.0.113.1",
	}), fakeTCP(1, nil), nil)
	var mu sync.Mutex
	benign := 0
	d.quicAttempts = func(netip.AddrPort) quicAttemptFunc {
		return func(_ context.Context, s quicSend) quicAttemptResult {
			mu.Lock()
			defer mu.Unlock()
			if s.sni == benignSNI && s.fakeTTL == 0 {
				// Only the benign Initial of a.test's QUIC check is
				// answered: a residual block keeps its server check
				// from running.
				benign++
				if benign > 1 {
					return quicAttemptResult{outcome: quicNoReply}
				}
			}
			return quicAttemptResult{outcome: quicReply}
		}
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
	// commonArgs, hosts, quicHosts and cases are those of the last call.
	commonArgs []string
	hosts      []string
	quicHosts  []string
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
	commonArgs, hosts, quicHosts []string,
	cases []livetest.Case,
	stdout, _ io.Writer,
) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	l.commonArgs = commonArgs
	l.hosts = hosts
	l.quicHosts = quicHosts
	l.cases = cases
	l.ctxErr = ctx.Err()
	if l.atCall != nil {
		l.atCall()
	}
	_, _ = io.WriteString(stdout, "livetest report\n")
	return l.err
}

// chunkDPI returns the attempts of a DPI that resets the ClientHello of
// every host, unless sent in chunks of up to passChunk[host] bytes. Once
// the checks of every target are done, the benign ClientHello to the
// hosts of stuck goes unanswered: they keep a residual block. It sets
// d.status to tell when the checks are done.
func chunkDPI(
	d *deps,
	passChunk map[string]int,
	stuck ...string,
) func(netip.AddrPort, string) attemptFunc {
	var checked atomic.Bool
	d.status = func(stderr io.Writer, _ []string) (progressFunc, io.Writer, func()) {
		return nil, stderr, func() { checked.Store(true) }
	}
	return func(_ netip.AddrPort, host string) attemptFunc {
		f := &fakeDPI{blocked: outRST, passChunk: passChunk[host]}
		return func(ctx context.Context, a attempt) outcome {
			if a.step == stepBenign && checked.Load() && slices.Contains(stuck, host) {
				return outcome{kind: outDrop}
			}
			return f.attempt(ctx, a)
		}
	}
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
	blocked := chunkDPI(
		&d,
		map[string]int{"a.test": 8, "b.test": 8, "c.test": 5},
		"c.test",
	)
	d.attempts = func(server netip.AddrPort, host string) attemptFunc {
		if host == "clear.test" {
			return clearPath(server, host)
		}
		return blocked(server, host)
	}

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
	assert.Equal(t, []string{"a.test", "b.test:8443", "clear.test"}, lt.hosts,
		"every host, with its port, except c.test, whose residual block did not clear")
	assert.Equal(t, []livetest.Case{{
		Args:  []string{"--desync-tls-split-mode", "chunk:8"},
		Hosts: []string{"a.test", "b.test:8443"},
	}}, lt.cases, "each recommended set of options once, against the hosts left that "+
		"recommend it; c.test's case has none left")
	assert.Equal(t, []string{"a.test", "b.test:8443", "clear.test"}, lt.quicHosts,
		"the hosts left whose QUIC is clear")
	assert.Equal(t, []string{"--dns-mode=https"}, lt.commonArgs,
		"the --dns-* options go to livetest once, as common options")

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
	d.attempts = chunkDPI(&d, map[string]int{"a.test": 8})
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
	chunks := chunkDPI(&d, map[string]int{"a.test": 8})
	d.attempts = func(server netip.AddrPort, host string) attemptFunc {
		dpi := chunks(server, host)
		return func(ctx context.Context, a attempt) outcome {
			// The DPI resets the benign ClientHello too, with or without
			// a residual block.
			if a.step == stepBenign {
				return outcome{kind: outRST}
			}
			return dpi(ctx, a)
		}
	}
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
			blocked := chunkDPI(&d,
				map[string]int{"blocked.test": 8, "stuck.test": 8}, "stuck.test")
			d.attempts = func(server netip.AddrPort, host string) attemptFunc {
				if host == "a.test" {
					return clearPath(server, host)
				}
				return blocked(server, host)
			}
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
			d.attempts = chunkDPI(&d, map[string]int{"stuck.test": 8}, "stuck.test")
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

// fakeDPI answers the attempts of the DPI checks as a DPI on the path
// would. Its zero value is a clear path.
type fakeDPI struct {
	// blocked is the outcome of a blocked ClientHello; outPass means none
	// is blocked.
	blocked outcomeKind
	// passChunk is the largest chunk size that gets through, 0 for none.
	passChunk int
	// disorderPasses is set when disordered chunks get through.
	disorderPasses bool
	// hop is the hop the DPI is at, 0 for none.
	hop int
	// unreachable fails every connection.
	unreachable bool
	// residual blocks the benign ClientHello, and every connection once
	// the position check reaches the DPI.
	residual bool
	// fakePass says whether the fake of a variant fools the DPI; nil
	// fools it with none.
	fakePass func(v fakeVariant) bool
	// serverAnswer is the answer to the ClientHello after the fake of a
	// variant in the server check; nil, or a false ok, means the server
	// drops the fake.
	serverAnswer func(v fakeVariant) (o outcome, ok bool)

	mu       sync.Mutex
	attempts []attempt
}

func (f *fakeDPI) attempt(_ context.Context, a attempt) outcome {
	f.mu.Lock()
	f.attempts = append(f.attempts, a)
	f.mu.Unlock()

	pass := outcome{kind: outPass}
	block := outcome{kind: f.blocked}
	if f.blocked == outPass {
		block = pass
	}
	switch a.step {
	case stepConnect:
		if f.unreachable {
			return outcome{kind: outDrop, connectFailed: true}
		}
		return outcome{kind: outPass, rtt: 10 * time.Millisecond}
	case stepUnsplit:
		return block
	case stepChunks:
		if a.size <= f.passChunk {
			return pass
		}
		return block
	case stepDisorder:
		if f.disorderPasses {
			return pass
		}
		return block
	case stepBenign:
		if f.residual {
			return outcome{kind: outDrop}
		}
		return pass
	case stepPositionRST:
		if f.hop > 0 && a.ttl >= f.hop {
			return outcome{kind: outRST}
		}
		return outcome{kind: outDrop}
	case stepPositionSilent:
		if f.hop > 0 && a.ttl >= f.hop {
			return outcome{kind: outDrop}
		}
		return outcome{kind: outPass}
	case stepFake:
		if f.fakePass != nil && f.fakePass(a.variant) {
			return pass
		}
		return block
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

func testRunner(attempt attemptFunc) *dpiRunner {
	return &dpiRunner{
		timeout:      time.Second,
		hops:         12,
		hopsMeasured: true,
		attempt:      attempt,
		residual: residualWait{
			recheck: 10 * time.Millisecond,
			limit:   50 * time.Millisecond,
		},
	}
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
	d.quicAttempts = func(server netip.AddrPort) quicAttemptFunc {
		recordPort("quic", server.Port())
		return clearQUIC(server)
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

func TestRun_QUICHosts(t *testing.T) {
	d := testDeps(
		hosts(map[string]string{"a.test": "203.0.113.1", "b.test": "203.0.113.2"}),
		fakeTCP(3, nil),
		refusedUDP,
	)
	var mu sync.Mutex
	var checked []netip.AddrPort
	d.quicAttempts = func(server netip.AddrPort) quicAttemptFunc {
		mu.Lock()
		defer mu.Unlock()
		checked = append(checked, server)
		return clearQUIC(server)
	}
	opts := testOptions("a.test", "b.test")
	opts.QUICHosts = []string{"B.test:443"}

	var stdout bytes.Buffer
	require.NoError(t, run(context.Background(), opts, d, &stdout, &bytes.Buffer{}))
	assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("203.0.113.2:443")}, checked,
		"only the QUIC of the listed target is checked")
	blocks := strings.Split(stdout.String(), "\n\n")
	require.Len(t, blocks, 2, stdout.String())
	_, quicA, _ := strings.Cut(blocks[0], "  quic\n")
	assert.NotContains(t, quicA, "status", "a.test has no QUIC verdict")
	assert.Contains(t, quicA, "hops(udp)", "the UDP hop counts are still measured")
	assert.Contains(t, blocks[1], "  quic\n    status      clear\n")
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
