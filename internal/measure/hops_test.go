package measure

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tcpConfig(dial dialFunc) Config {
	cfg := testConfig()
	cfg.DialTCP = dial
	return cfg
}

func TestScanTCPHops(t *testing.T) {
	tcs := []struct {
		name string
		dial dialFunc
		want Hops
	}{
		{
			name: "measured",
			dial: fakeTCP(9, nil),
			want: Hops{Reached: true, Count: 8},
		},
		{
			name: "local link",
			dial: fakeTCP(1, nil),
			want: Hops{Reached: true, Count: 0},
		},
		{
			name: "above the maximum",
			dial: fakeTCP(17, nil),
			want: Hops{Reached: true, Count: 15, AboveMax: true},
		},
		{
			name: "no handshake",
			dial: fakeTCP(
				1,
				&net.OpError{
					Op:  "dial",
					Err: os.NewSyscallError("connect", syscall.ECONNREFUSED),
				},
			),
			want: Hops{Reason: "reset"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := ScanTCPHops(context.Background(), tcpConfig(tc.dial), testServer, nil)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestScanTCPHops_Reached(t *testing.T) {
	var baselinePort uint16
	var scanned atomic.Bool
	reach := fakeTCP(5, nil)
	cfg := tcpConfig(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			conn, err := reach(ctx, ttl, addr)
			if ttl == 0 && err == nil {
				baselinePort = uint16(conn.LocalAddr().(*net.TCPAddr).Port)
			}
			if ttl > 0 {
				scanned.Store(true)
			}
			return conn, err
		},
	)
	var got []uint16
	ScanTCPHops(context.Background(), cfg, testServer, func(localPort uint16) {
		assert.False(t, scanned.Load(), "before the TTL scan")
		got = append(got, localPort)
	})
	assert.Equal(t, []uint16{baselinePort}, got, "once, with the baseline's local port")

	got = nil
	ScanTCPHops(context.Background(), tcpConfig(fakeTCP(1, context.DeadlineExceeded)),
		testServer, func(localPort uint16) { got = append(got, localPort) })
	assert.Empty(t, got, "not without a baseline")
}

func TestScanTCPHops_BaselineTries(t *testing.T) {
	var calls atomic.Int32
	cfg := tcpConfig(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			if ttl == 0 && calls.Add(1) < hopTries {
				return nil, context.DeadlineExceeded
			}
			return newFakeConn(), nil
		},
	)
	got := ScanTCPHops(context.Background(), cfg, testServer, nil)
	assert.Equal(t, Hops{Reached: true, Count: 0}, got)
	assert.Equal(t, int32(hopTries), calls.Load(), "the last baseline attempt completes")

	calls.Store(0)
	cfg = tcpConfig(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			calls.Add(1)
			return nil, context.DeadlineExceeded
		},
	)
	got = ScanTCPHops(context.Background(), cfg, testServer, nil)
	assert.Equal(t, Hops{Reason: "timeout"}, got)
	assert.Equal(t, int32(hopTries), calls.Load(), "no scan without a baseline")
}

func TestScanTCPHops_AttemptTimeout(t *testing.T) {
	cfg := tcpConfig(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	)
	cfg.Timeout = 50 * time.Millisecond
	start := time.Now()
	got := ScanTCPHops(context.Background(), cfg, testServer, nil)
	assert.Equal(t, Hops{Reason: "timeout"}, got)
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestScanTCPHops_Unstable(t *testing.T) {
	reach := fakeTCP(9, nil)
	cfg := tcpConfig(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			if ttl == 12 {
				return nil, context.DeadlineExceeded
			}
			return reach(ctx, ttl, addr)
		},
	)
	got := ScanTCPHops(context.Background(), cfg, testServer, nil)
	assert.Equal(t, Hops{Reached: true, Count: 8, Unstable: true}, got)
}

func TestScanTCPHops_LocalError(t *testing.T) {
	emfile := &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.EMFILE)}

	t.Run("baseline", func(t *testing.T) {
		got := ScanTCPHops(
			context.Background(),
			tcpConfig(fakeTCP(1, emfile)),
			testServer,
			nil,
		)
		assert.Equal(t, Hops{Reason: "local error: too many open files"}, got)
	})

	t.Run("scan", func(t *testing.T) {
		reach := fakeTCP(9, nil)
		cfg := tcpConfig(
			func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
				if ttl == 9 {
					return nil, emfile
				}
				return reach(ctx, ttl, addr)
			},
		)
		got := ScanTCPHops(context.Background(), cfg, testServer, nil)
		assert.Equal(t, Hops{
			Reached:    true,
			Count:      9,
			LocalError: "too many open files",
		}, got, "the TTL that failed locally does not count as a miss silently")
	})
}

func TestTCPFailure(t *testing.T) {
	opErr := func(errno syscall.Errno) error {
		return &net.OpError{
			Op:  "dial",
			Net: "tcp4",
			Err: os.NewSyscallError("connect", errno),
		}
	}
	for err, want := range map[error]string{
		opErr(syscall.ECONNREFUSED):                    "reset",
		opErr(syscall.ECONNRESET):                      "reset",
		opErr(syscall.EHOSTUNREACH):                    "unreachable",
		opErr(syscall.ENETUNREACH):                     "unreachable",
		opErr(syscall.EMFILE):                          "local error: too many open files",
		opErr(syscall.EADDRNOTAVAIL):                   "local error: " + syscall.EADDRNOTAVAIL.Error(),
		context.DeadlineExceeded:                       "timeout",
		fmt.Errorf("dial: %w", os.ErrDeadlineExceeded): "timeout",
		errors.New("boom"):                             "boom",
	} {
		assert.Equal(t, want, tcpFailure(err), err.Error())
	}
}

func TestTCPFailure_ClosedLoopbackPort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	addr := netip.MustParseAddrPort(ln.Addr().String())
	require.NoError(t, ln.Close())

	_, err = dialer("tcp4")(context.Background(), 0, addr)
	require.Error(t, err)
	assert.Equal(t, "reset", tcpFailure(err))
}

// quicServer starts a loopback UDP server that answers each datagram as
// reply returns, or not at all when it returns nil.
func quicServer(t *testing.T, reply func(req []byte) [][]byte) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, b := range reply(buf[:n]) {
				_, _ = pc.WriteTo(b, from)
			}
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

// answerVN answers a probe with a Version Negotiation packet, after a
// datagram that is not one.
func answerVN(req []byte) [][]byte {
	if len(req) != quicRequestSize {
		return nil
	}
	dcid, scid := req[6:14], req[15:23]
	return [][]byte{
		{0x40, 1, 2, 3},
		versionNegotiation(scid, dcid, 1),
	}
}

// closedUDPPort returns a loopback UDP address nothing listens on.
func closedUDPPort(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	addr := netip.MustParseAddrPort(pc.LocalAddr().String())
	require.NoError(t, pc.Close())
	return addr
}

func udpConfig() Config {
	cfg := testConfig()
	cfg.MaxTTL = 4
	cfg.Timeout = 2 * time.Second
	return cfg
}

func TestScanUDPHops_VersionNegotiation(t *testing.T) {
	addr := quicServer(t, answerVN)
	var ports []uint16
	got := ScanUDPHops(context.Background(), udpConfig(), addr, func(localPort uint16) {
		ports = append(ports, localPort)
	})
	assert.Equal(t, Hops{Reached: true, Count: 0}, got)
	require.Len(t, ports, 1)
	assert.NotZero(t, ports[0], "the local port the reply came to")
}

func TestScanUDPHops_PortUnreachable(t *testing.T) {
	called := false
	got := ScanUDPHops(context.Background(), udpConfig(), closedUDPPort(t),
		func(uint16) { called = true })
	assert.Equal(t, Hops{Reached: true, Count: 0, PortUnreachable: true}, got,
		"a port unreachable comes from the server's host")
	assert.False(t, called, "no UDP reply to learn from")
}

func TestScanUDPHops_NoReply(t *testing.T) {
	addr := quicServer(t, func([]byte) [][]byte { return nil })
	cfg := udpConfig()
	cfg.Timeout = 100 * time.Millisecond
	got := ScanUDPHops(context.Background(), cfg, addr, nil)
	assert.Equal(t, Hops{Reason: "no reply"}, got)
}

func TestScanUDPHops_BaselineTries(t *testing.T) {
	var requests atomic.Int32
	addr := quicServer(t, func(req []byte) [][]byte {
		// The first two baseline probes go unanswered.
		if requests.Add(1) <= 2 {
			return nil
		}
		return answerVN(req)
	})
	cfg := udpConfig()
	cfg.Timeout = time.Second // the third probe must be answered in time
	got := ScanUDPHops(context.Background(), cfg, addr, nil)
	assert.Equal(t, Hops{Reached: true, Count: 0}, got,
		"the third baseline probe reaches the server")
}

// unreachableConn is a connected UDP socket whose reads fail as macOS
// reports an ICMP time exceeded.
type unreachableConn struct{ net.Conn }

func (c unreachableConn) Read([]byte) (int, error) {
	return 0, &net.OpError{
		Op:  "read",
		Err: os.NewSyscallError("recvfrom", syscall.EHOSTUNREACH),
	}
}

func TestScanUDPHops_UnreachableEndsAttempt(t *testing.T) {
	addr := quicServer(t, answerVN)
	cfg := udpConfig()
	cfg.Timeout = 5 * time.Second
	cfg.DialUDP = func(ctx context.Context, ttl int, a netip.AddrPort) (net.Conn, error) {
		conn, err := dialer("udp4")(ctx, ttl, a)
		if err != nil || ttl == 0 || ttl >= 3 {
			return conn, err
		}
		return unreachableConn{conn}, nil
	}

	start := time.Now()
	got := ScanUDPHops(context.Background(), cfg, addr, nil)
	assert.Equal(t, Hops{Reached: true, Count: 2}, got)
	assert.Less(
		t,
		time.Since(start),
		2*time.Second,
		"unreachable attempts do not wait for the timeout",
	)

	assert.Equal(
		t,
		udpUnreachable,
		udpAttempt(context.Background(), cfg, 1, addr).outcome,
	)
}

func TestScanUDPHops_Unreachable(t *testing.T) {
	addr := quicServer(t, answerVN)
	cfg := udpConfig()
	cfg.DialUDP = func(ctx context.Context, ttl int, a netip.AddrPort) (net.Conn, error) {
		conn, err := dialer("udp4")(ctx, ttl, a)
		if err != nil {
			return conn, err
		}
		return unreachableConn{conn}, nil
	}
	got := ScanUDPHops(context.Background(), cfg, addr, nil)
	assert.Equal(t, Hops{Reason: "unreachable"}, got)
}

func TestScanUDPHops_LocalError(t *testing.T) {
	addr := quicServer(t, answerVN)
	emfile := &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.EMFILE)}

	t.Run("baseline", func(t *testing.T) {
		cfg := udpConfig()
		cfg.DialUDP = func(ctx context.Context, ttl int, a netip.AddrPort) (net.Conn, error) {
			return nil, emfile
		}
		got := ScanUDPHops(context.Background(), cfg, addr, nil)
		assert.Equal(t, Hops{Reason: "local error: too many open files"}, got)
	})

	t.Run("scan", func(t *testing.T) {
		cfg := udpConfig()
		cfg.DialUDP = func(ctx context.Context, ttl int, a netip.AddrPort) (net.Conn, error) {
			if ttl == 1 {
				return nil, emfile
			}
			return dialer("udp4")(ctx, ttl, a)
		}
		got := ScanUDPHops(context.Background(), cfg, addr, nil)
		assert.Equal(t, Hops{
			Reached:    true,
			Count:      1,
			LocalError: "too many open files",
		}, got)
	})
}

func TestUDPFailure(t *testing.T) {
	opErr := func(errno syscall.Errno) error {
		return &net.OpError{Op: "read", Err: os.NewSyscallError("recvfrom", errno)}
	}
	assert.Equal(t, udpPortUnreachable, udpFailure(opErr(syscall.ECONNREFUSED)).outcome)
	assert.Equal(t, udpUnreachable, udpFailure(opErr(syscall.EHOSTUNREACH)).outcome)
	assert.Equal(t, udpUnreachable, udpFailure(opErr(syscall.ENETUNREACH)).outcome)
	assert.Equal(t, udpNoReply, udpFailure(os.ErrDeadlineExceeded).outcome)
	assert.Equal(t,
		udpAttemptResult{outcome: udpLocalError, localErr: syscall.ENOBUFS},
		udpFailure(opErr(syscall.ENOBUFS)))
	assert.Equal(t, "local error: "+syscall.ENOBUFS.Error(),
		udpFailure(opErr(syscall.ENOBUFS)).reason())
}

func TestNewQUICRequest(t *testing.T) {
	req, dcid, scid := newQUICRequest()
	require.Len(t, req, 1200)
	assert.Equal(t, byte(0xC0), req[0])
	version := binary.BigEndian.Uint32(req[1:5])
	assert.Equal(
		t,
		uint32(0x0A0A0A0A),
		version&0x0F0F0F0F,
		"reserved version %#x",
		version,
	)
	assert.Equal(t, byte(8), req[5])
	assert.Equal(t, dcid, req[6:14])
	assert.Equal(t, byte(8), req[14])
	assert.Equal(t, scid, req[15:23])
	assert.Equal(t, make([]byte, 1200-23), req[23:], "zero padding")

	req2, dcid2, scid2 := newQUICRequest()
	assert.NotEqual(t, dcid, dcid2)
	assert.NotEqual(t, scid, scid2)
	assert.NotEqual(t, req, req2)
}

func TestIsVersionNegotiation(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{9, 10, 11, 12, 13, 14, 15, 16}
	other := []byte{0, 0, 0, 0, 0, 0, 0, 1}

	valid := versionNegotiation(scid, dcid, 1, 0x6b3343cf)
	assert.True(t, isVersionNegotiation(valid, dcid, scid))

	nonZero := bytes.Clone(valid)
	nonZero[4] = 1
	for name, b := range map[string][]byte{
		"wrong destination":  versionNegotiation(other, dcid, 1),
		"wrong source":       versionNegotiation(scid, other, 1),
		"CIDs not swapped":   versionNegotiation(dcid, scid, 1),
		"no versions":        versionNegotiation(scid, dcid),
		"partial version":    append(versionNegotiation(scid, dcid, 1), 0, 0),
		"non-zero version":   nonZero,
		"short header":       {0x80, 0, 0, 0},
		"short packet":       valid[:10],
		"truncated CID":      valid[:6+4],
		"short header bit 0": append([]byte{0x40}, valid[1:]...),
		"empty":              nil,
	} {
		assert.False(t, isVersionNegotiation(b, dcid, scid), name)
	}
}

// attempts records the attempts of a scan by TTL.
type attempts struct {
	mu    sync.Mutex
	calls map[int]int
}

// reach returns a reachFunc that records each attempt and reaches when
// ok returns true for the TTL and the attempt number (1 for the first).
func (a *attempts) reach(ok func(ttl, n int) bool) reachFunc {
	a.calls = map[int]int{}
	return func(ctx context.Context, ttl int) (bool, error) {
		a.mu.Lock()
		a.calls[ttl]++
		n := a.calls[ttl]
		a.mu.Unlock()
		return ok(ttl, n), nil
	}
}

func TestScan(t *testing.T) {
	tcs := []struct {
		name         string
		maxTTL       int
		rounds       int
		ok           func(ttl, n int) bool
		wantMin      int
		wantUnstable bool
		wantCalls    map[int]int
	}{
		{
			name:   "threshold",
			maxTTL: 6, rounds: 2,
			ok:        func(ttl, n int) bool { return ttl >= 4 },
			wantMin:   4,
			wantCalls: map[int]int{1: 2, 2: 2, 3: 2, 4: 1, 5: 1, 6: 1},
		},
		{
			name:   "loss at the threshold is retried",
			maxTTL: 6, rounds: 2,
			ok:        func(ttl, n int) bool { return ttl >= 5 || (ttl == 4 && n > 1) },
			wantMin:   4,
			wantCalls: map[int]int{1: 2, 2: 2, 3: 2, 4: 2, 5: 1, 6: 1},
		},
		{
			name:   "loss at the threshold with one round",
			maxTTL: 6, rounds: 1,
			ok:      func(ttl, n int) bool { return ttl >= 5 || (ttl == 4 && n > 1) },
			wantMin: 5,
		},
		{
			name:   "loss above the threshold is retried",
			maxTTL: 6, rounds: 2,
			ok:      func(ttl, n int) bool { return ttl >= 4 && (ttl != 5 || n > 1) },
			wantMin: 4,
		},
		{
			name:   "a higher TTL that never reaches is unstable",
			maxTTL: 6, rounds: 3,
			ok:           func(ttl, n int) bool { return ttl >= 3 && ttl != 5 },
			wantMin:      3,
			wantUnstable: true,
			wantCalls:    map[int]int{1: 3, 2: 3, 3: 1, 4: 1, 5: 3, 6: 1},
		},
		{
			name:   "nothing reaches",
			maxTTL: 4, rounds: 2,
			ok:        func(ttl, n int) bool { return false },
			wantMin:   0,
			wantCalls: map[int]int{1: 2, 2: 2, 3: 2, 4: 2},
		},
		{
			name:   "stops early when every TTL reached",
			maxTTL: 4, rounds: hopTries,
			ok:        func(ttl, n int) bool { return true },
			wantMin:   1,
			wantCalls: map[int]int{1: 1, 2: 1, 3: 1, 4: 1},
		},
		{
			name:   "stops once the TTLs left reach",
			maxTTL: 4, rounds: hopTries,
			ok:        func(ttl, n int) bool { return n > 1 },
			wantMin:   1,
			wantCalls: map[int]int{1: 2, 2: 2, 3: 2, 4: 2},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var a attempts
			got := scan(context.Background(), tc.maxTTL, tc.rounds, 0, a.reach(tc.ok))
			assert.Equal(t, scanResult{minTTL: tc.wantMin, unstable: tc.wantUnstable}, got)
			if tc.wantCalls != nil {
				assert.Equal(t, tc.wantCalls, a.calls)
			}
		})
	}
}

func TestScan_RoundRunsConcurrently(t *testing.T) {
	const maxTTL = 8
	var started sync.WaitGroup
	started.Add(maxTTL)
	allStarted := make(chan struct{})
	go func() { started.Wait(); close(allStarted) }()

	got := scan(context.Background(), maxTTL, 1, time.Millisecond,
		func(ctx context.Context, ttl int) (bool, error) {
			started.Done()
			select {
			case <-allStarted:
				return true, nil
			case <-time.After(5 * time.Second):
				return false, nil
			}
		})
	assert.Equal(t, 1, got.minTTL, "every attempt ran while the others waited")
}

func TestScan_Cancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var a attempts
	reach := a.reach(func(ttl, n int) bool { return false })

	start := time.Now()
	got := scan(
		ctx,
		32,
		5,
		10*time.Millisecond,
		func(ctx context.Context, ttl int) (bool, error) {
			if ttl == 3 {
				cancel()
			}
			<-ctx.Done()
			return reach(ctx, ttl)
		},
	)
	assert.Less(t, time.Since(start), 2*time.Second)
	assert.Equal(t, scanResult{}, got)
	assert.Equal(
		t,
		map[int]int{1: 1, 2: 1, 3: 1},
		a.calls,
		"no attempt starts after the cancel",
	)
}

func TestScan_LocalError(t *testing.T) {
	var calls sync.Map
	got := scan(
		context.Background(),
		6,
		2,
		0,
		func(ctx context.Context, ttl int) (bool, error) {
			n, _ := calls.LoadOrStore(ttl, new(int))
			*n.(*int)++
			// TTL 3, the threshold, fails locally in the first round only.
			if ttl == 3 && *n.(*int) == 1 {
				return false, syscall.EMFILE
			}
			return ttl >= 3, nil
		},
	)
	assert.Equal(t, scanResult{minTTL: 3, localErr: syscall.EMFILE}, got,
		"the local error is kept, and its TTL retried")
}

func TestScan_LocalErrorIsNotUnstable(t *testing.T) {
	got := scan(
		context.Background(),
		6,
		3,
		0,
		func(ctx context.Context, ttl int) (bool, error) {
			// TTL 5, above the threshold, only ever fails locally.
			if ttl == 5 {
				return false, syscall.EMFILE
			}
			return ttl >= 3, nil
		},
	)
	assert.Equal(t, scanResult{minTTL: 3, localErr: syscall.EMFILE}, got,
		"a TTL that only failed locally says nothing about the path")
}
