package netutil

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeConn is a conn that records whether it was closed.
type fakeConn struct {
	net.Conn
	addr   string
	closed atomic.Bool
}

func (c *fakeConn) Close() error {
	c.closed.Store(true)
	return nil
}

// fakeDialer replaces dialContext for one test. dial decides the outcome
// of each attempt; every conn it hands out is recorded.
type fakeDialer struct {
	mu    sync.Mutex
	conns []*fakeConn
	calls sync.WaitGroup
}

func newFakeDialer(
	t *testing.T,
	dial func(ctx context.Context, addr string) error,
) *fakeDialer {
	t.Helper()

	f := &fakeDialer{}
	orig := dialContext
	dialContext = func(
		ctx context.Context,
		_ *net.Dialer,
		_, addr string,
	) (net.Conn, error) {
		f.calls.Add(1)
		defer f.calls.Done()

		if err := dial(ctx, addr); err != nil {
			return nil, err
		}
		c := &fakeConn{addr: addr}
		f.mu.Lock()
		f.conns = append(f.conns, c)
		f.mu.Unlock()
		return c, nil
	}
	t.Cleanup(func() { dialContext = orig })
	return f
}

// requireLosersClosed waits for every dial to return, then requires every
// conn other than winner to be closed within a second, winner to stay
// open, and no goroutine started by DialFastest to remain.
func (f *fakeDialer) requireLosersClosed(
	t *testing.T,
	winner net.Conn,
	goroutinesBefore int,
) {
	t.Helper()

	f.calls.Wait()
	var won *fakeConn
	if winner != nil {
		won = winner.(*fakeConn)
	}

	require.Eventually(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range f.conns {
			if c != won && !c.closed.Load() {
				return false
			}
		}
		return true
	}, time.Second, time.Millisecond, "a losing conn was not closed")

	if won != nil {
		assert.False(t, won.closed.Load(), "the returned conn was closed")
	}
	// Polled here, not with require.Eventually, whose own goroutines
	// would be counted.
	for deadline := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
		if runtime.NumGoroutine() <= goroutinesBefore {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf(
				"DialFastest left goroutines behind: %d, want at most %d",
				runtime.NumGoroutine(),
				goroutinesBefore,
			)
		}
	}
}

// testPort is the port that the tests dial.
const testPort = 443

func testAddrs(ips ...string) []netip.Addr {
	var addrs []netip.Addr
	for _, ip := range ips {
		addrs = append(addrs, netip.MustParseAddr(ip))
	}
	return addrs
}

func TestDialFastest_TwoSimultaneousSuccesses(t *testing.T) {
	before := runtime.NumGoroutine()

	var entered sync.WaitGroup
	entered.Add(2)
	f := newFakeDialer(t, func(context.Context, string) error {
		// Both attempts succeed together, after both have started.
		entered.Done()
		entered.Wait()
		return nil
	})

	conn, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs("192.0.2.1", "192.0.2.2"),
		testPort,
		DialOptions{AttemptDelay: time.Nanosecond},
	)
	require.NoError(t, err)
	f.requireLosersClosed(t, conn, before)
	assert.Len(t, f.conns, 2)
}

func TestDialFastest_SuccessAfterCancel(t *testing.T) {
	before := runtime.NumGoroutine()

	lateEntered := make(chan struct{})
	f := newFakeDialer(t, func(ctx context.Context, addr string) error {
		if addr == "192.0.2.2:443" {
			// A dial that completes although its ctx was cancelled.
			close(lateEntered)
			<-ctx.Done()
			return nil
		}
		<-lateEntered
		return nil
	})

	conn, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs("192.0.2.1", "192.0.2.2"),
		testPort,
		DialOptions{AttemptDelay: time.Nanosecond},
	)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1:443", conn.(*fakeConn).addr)
	f.requireLosersClosed(t, conn, before)
	assert.Len(t, f.conns, 2)
}

func TestDialFastest_ParentCancelledWhileDialing(t *testing.T) {
	before := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	var entered sync.WaitGroup
	entered.Add(2)
	release := make(chan struct{})
	f := newFakeDialer(t, func(context.Context, string) error {
		entered.Done()
		<-release
		return nil
	})

	errc := make(chan error, 1)
	go func() {
		conn, err := DialFastest(
			ctx,
			"tcp",
			testAddrs("192.0.2.1", "192.0.2.2"),
			testPort,
			DialOptions{AttemptDelay: time.Nanosecond},
		)
		assert.Nil(t, conn)
		errc <- err
	}()

	entered.Wait()
	cancel()
	require.ErrorIs(t, <-errc, context.Canceled)

	// The dials complete only after DialFastest has returned.
	close(release)
	f.requireLosersClosed(t, nil, before)
	assert.Len(t, f.conns, 2)
}

func TestDialFastest_AllAttemptsFail(t *testing.T) {
	before := runtime.NumGoroutine()

	refused := errors.New("connection refused")
	f := newFakeDialer(t, func(context.Context, string) error { return refused })

	conn, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs("192.0.2.1", "192.0.2.2", "192.0.2.3"),
		testPort,
		DialOptions{},
	)
	require.ErrorIs(t, err, refused)
	assert.Nil(t, conn)
	assert.Contains(t, err.Error(), "total 3")
	f.requireLosersClosed(t, nil, before)
}

func TestDialFastest_BindFailure(t *testing.T) {
	before := runtime.NumGoroutine()

	bindErr := errors.New("bind failed")
	f := newFakeDialer(t, func(context.Context, string) error { return nil })

	conn, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs("192.0.2.1"),
		testPort,
		DialOptions{
			Bind: func(*net.Dialer, string, net.IP) error { return bindErr },
		},
	)
	require.ErrorIs(t, err, bindErr)
	assert.Nil(t, conn)
	f.requireLosersClosed(t, nil, before)
	assert.Empty(t, f.conns)
}

func TestDialFastest_BindTargetIP(t *testing.T) {
	// Bind gets a 4-byte IPv4 address and the IPv6 address without its
	// zone, which net.IP cannot carry.
	var mu sync.Mutex
	var bound []net.IP
	newFakeDialer(t, func(context.Context, string) error {
		return errors.New("connection refused")
	})

	_, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs("192.0.2.1", "fe80::1%en0"),
		testPort,
		DialOptions{
			Bind: func(_ *net.Dialer, _ string, ip net.IP) error {
				mu.Lock()
				defer mu.Unlock()
				bound = append(bound, ip)
				return nil
			},
		},
	)
	require.Error(t, err)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []net.IP{{192, 0, 2, 1}, net.ParseIP("fe80::1")}, bound)
}

func TestDialFastest_OneAddress(t *testing.T) {
	before := runtime.NumGoroutine()

	f := newFakeDialer(t, func(context.Context, string) error { return nil })

	conn, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs("2001:db8::1"),
		testPort,
		DialOptions{},
	)
	require.NoError(t, err)
	assert.Equal(t, "[2001:db8::1]:443", conn.(*fakeConn).addr)
	f.requireLosersClosed(t, conn, before)
}

func TestDialFastest_NoAddresses(t *testing.T) {
	_, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs(),
		testPort,
		DialOptions{},
	)
	require.Error(t, err)
}

// dialOrder records the addresses dialed, in the order the dials start.
type dialOrder struct {
	mu    sync.Mutex
	addrs []string
}

func (o *dialOrder) add(addr string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.addrs = append(o.addrs, addr)
}

func (o *dialOrder) get() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.addrs...)
}

func TestInterleaveFamilies(t *testing.T) {
	tcs := []struct {
		name  string
		addrs []string
		want  []string
	}{
		{
			name:  "IPv6 first",
			addrs: []string{"2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2"},
			want:  []string{"2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"},
		},
		{
			name:  "IPv4 first",
			addrs: []string{"192.0.2.1", "2001:db8::1", "2001:db8::2"},
			want:  []string{"192.0.2.1", "2001:db8::1", "2001:db8::2"},
		},
		{
			name:  "one family",
			addrs: []string{"192.0.2.2", "192.0.2.1"},
			want:  []string{"192.0.2.2", "192.0.2.1"},
		},
		{
			name:  "IPv4-mapped counts as IPv4",
			addrs: []string{"2001:db8::1", "::ffff:192.0.2.1", "2001:db8::2"},
			want:  []string{"2001:db8::1", "::ffff:192.0.2.1", "2001:db8::2"},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, ip := range interleaveFamilies(testAddrs(tc.addrs...)) {
				got = append(got, ip.String())
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestDialFastest_FailureStartsNextAttempt(t *testing.T) {
	before := runtime.NumGoroutine()

	// Each attempt but the last fails. The attempt delay is never reached,
	// so the attempts run one after another, in the order they are made.
	refused := errors.New("connection refused")
	var order dialOrder
	f := newFakeDialer(t, func(_ context.Context, addr string) error {
		order.add(addr)
		if addr == "192.0.2.2:443" {
			return nil
		}
		return refused
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialFastest(
		ctx,
		"tcp",
		testAddrs("2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2"),
		testPort,
		DialOptions{AttemptDelay: time.Hour},
	)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.2:443", conn.(*fakeConn).addr)
	assert.Equal(t, []string{
		"[2001:db8::1]:443",
		"192.0.2.1:443",
		"[2001:db8::2]:443",
		"192.0.2.2:443",
	}, order.get())
	f.requireLosersClosed(t, conn, before)
}

func TestDialFastest_AllAttemptsFailInterleaved(t *testing.T) {
	before := runtime.NumGoroutine()

	refused := errors.New("connection refused")
	var order dialOrder
	f := newFakeDialer(t, func(_ context.Context, addr string) error {
		order.add(addr)
		return refused
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialFastest(
		ctx,
		"tcp",
		testAddrs("192.0.2.1", "192.0.2.2", "2001:db8::1"),
		testPort,
		DialOptions{AttemptDelay: time.Hour},
	)
	require.ErrorIs(t, err, refused)
	assert.Nil(t, conn)
	assert.Contains(t, err.Error(), "total 3")
	assert.Equal(t, []string{
		"192.0.2.1:443",
		"[2001:db8::1]:443",
		"192.0.2.2:443",
	}, order.get())
	f.requireLosersClosed(t, nil, before)
}

func TestDialFastest_PendingAttemptHoldsBackNext(t *testing.T) {
	before := runtime.NumGoroutine()

	// The first attempt succeeds after a while, but well before the attempt
	// delay, so the second address is never dialed.
	var order dialOrder
	f := newFakeDialer(t, func(_ context.Context, addr string) error {
		order.add(addr)
		time.Sleep(20 * time.Millisecond)
		return nil
	})

	conn, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs("2001:db8::1", "192.0.2.1"),
		testPort,
		DialOptions{AttemptDelay: time.Hour},
	)
	require.NoError(t, err)
	assert.Equal(t, "[2001:db8::1]:443", conn.(*fakeConn).addr)
	assert.Equal(t, []string{"[2001:db8::1]:443"}, order.get())
	f.requireLosersClosed(t, conn, before)
}

func TestDialFastest_AttemptDelay(t *testing.T) {
	before := runtime.NumGoroutine()

	// The first attempt hangs until it is cancelled; the second succeeds.
	// The second attempt's start is measured from before DialFastest is
	// called, which is before the delay starts, so the bound is never too
	// tight.
	const delay = 50 * time.Millisecond
	var secondStart atomic.Pointer[time.Time]
	// Only a timer orders the second dial after the first, which the race
	// detector doesn't see; waiting for firstStarted makes the order, and
	// so the fake dialer's bookkeeping, visible to it.
	firstStarted := make(chan struct{})
	f := newFakeDialer(t, func(ctx context.Context, addr string) error {
		if addr == "[2001:db8::1]:443" {
			close(firstStarted)
			<-ctx.Done()
			return ctx.Err()
		}
		now := time.Now()
		secondStart.Store(&now)
		<-firstStarted
		return nil
	})

	start := time.Now()
	conn, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs("2001:db8::1", "192.0.2.1"),
		testPort,
		DialOptions{AttemptDelay: delay},
	)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1:443", conn.(*fakeConn).addr)
	f.requireLosersClosed(t, conn, before)

	require.NotNil(t, secondStart.Load())
	assert.GreaterOrEqual(
		t,
		secondStart.Load().Sub(start),
		delay,
		"the second attempt started before the attempt delay",
	)
}

func TestDialFastest_LinkLocalZone(t *testing.T) {
	before := runtime.NumGoroutine()

	// Only the zone of the link-local address is dialed.
	var order dialOrder
	f := newFakeDialer(t, func(_ context.Context, addr string) error {
		order.add(addr)
		return errors.New("connection refused")
	})

	_, err := DialFastest(
		context.Background(),
		"tcp",
		testAddrs("fe80::1%en0", "2001:db8::1%en0"),
		testPort,
		DialOptions{AttemptDelay: time.Hour},
	)
	require.Error(t, err)
	assert.Equal(t, []string{"[fe80::1%en0]:443", "[2001:db8::1]:443"}, order.get())
	f.requireLosersClosed(t, nil, before)
}

func TestDialFastest_LinkLocalLoopback(t *testing.T) {
	ln := listenLinkLocalLoopback(t)
	defer func() { _ = ln.Close() }()
	go func() {
		if conn, err := ln.Accept(); err == nil {
			_ = conn.Close()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	conn, err := DialFastest(
		context.Background(),
		"tcp",
		[]netip.Addr{addr.AddrPort().Addr()},
		addr.Port,
		DialOptions{Timeout: 5 * time.Second},
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	assert.Equal(t, addr.String(), conn.RemoteAddr().String())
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
