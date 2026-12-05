package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeConn is a connection that only has a local address.
type fakeConn struct {
	net.Conn
	local *net.TCPAddr
}

func (c *fakeConn) LocalAddr() net.Addr { return c.local }
func (c *fakeConn) Close() error        { return nil }

// localPorts hands out the local ports of fake connections.
var localPorts atomic.Int32

func newFakeConn() *fakeConn {
	port := 40000 + int(localPorts.Add(1))
	return &fakeConn{local: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: port}}
}

func TestMeasureTCP(t *testing.T) {
	tcs := []struct {
		name        string
		dial        dialFunc
		wantTCP     TCPResult
		wantLearned LearnedResult
	}{
		{
			name:        "measured",
			dial:        fakeTCP(9, nil),
			wantTCP:     TCPResult{Status: TCPMeasured, Hops: 8},
			wantLearned: LearnedResult{Status: LearnedSkipped},
		},
		{
			name:        "local link",
			dial:        fakeTCP(1, nil),
			wantTCP:     TCPResult{Status: TCPMeasured, Hops: 0},
			wantLearned: LearnedResult{Status: LearnedSkipped},
		},
		{
			name:        "above the maximum",
			dial:        fakeTCP(17, nil),
			wantTCP:     TCPResult{Status: TCPAboveMax, Hops: 15},
			wantLearned: LearnedResult{Status: LearnedSkipped},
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
			wantTCP: TCPResult{Status: TCPNoHandshake, Reason: "reset"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			p := testProber(tc.dial, nil)
			gotTCP, gotLearned := p.measureTCP(context.Background(), testServer)
			assert.Equal(t, tc.wantTCP, gotTCP)
			assert.Equal(t, tc.wantLearned, gotLearned)
		})
	}
}

func TestMeasureTCP_BaselineTries(t *testing.T) {
	var calls atomic.Int32
	p := testProber(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			if ttl == 0 && calls.Add(1) < hopTries {
				return nil, context.DeadlineExceeded
			}
			return newFakeConn(), nil
		},
		nil,
	)
	got, _ := p.measureTCP(context.Background(), testServer)
	assert.Equal(t, TCPResult{Status: TCPMeasured, Hops: 0}, got)
	assert.Equal(t, int32(hopTries), calls.Load(), "the last baseline attempt completes")

	calls.Store(0)
	p = testProber(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			calls.Add(1)
			return nil, context.DeadlineExceeded
		},
		nil,
	)
	got, _ = p.measureTCP(context.Background(), testServer)
	assert.Equal(t, TCPResult{Status: TCPNoHandshake, Reason: "timeout"}, got)
	assert.Equal(t, int32(hopTries), calls.Load(), "no scan without a baseline")
}

func TestMeasureTCP_AttemptTimeout(t *testing.T) {
	p := testProber(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		nil,
	)
	p.cfg.Timeout = 50 * time.Millisecond
	start := time.Now()
	got, _ := p.measureTCP(context.Background(), testServer)
	assert.Equal(t, TCPResult{Status: TCPNoHandshake, Reason: "timeout"}, got)
	assert.Less(t, time.Since(start), time.Second)
}

func TestMeasureTCP_Unstable(t *testing.T) {
	reach := fakeTCP(9, nil)
	p := testProber(
		func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			if ttl == 12 {
				return nil, context.DeadlineExceeded
			}
			return reach(ctx, ttl, addr)
		},
		nil,
	)
	got, _ := p.measureTCP(context.Background(), testServer)
	assert.Equal(t, TCPResult{Status: TCPMeasured, Hops: 8, Unstable: true}, got)
}

func TestMeasureTCP_LocalError(t *testing.T) {
	emfile := &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.EMFILE)}

	t.Run("baseline", func(t *testing.T) {
		p := testProber(fakeTCP(1, emfile), nil)
		got, learned := p.measureTCP(context.Background(), testServer)
		assert.Equal(t, TCPResult{
			Status: TCPNoHandshake,
			Reason: "local error: too many open files",
		}, got)
		assert.Equal(t, LearnedResult{}, learned)
	})

	t.Run("scan", func(t *testing.T) {
		reach := fakeTCP(9, nil)
		p := testProber(
			func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
				if ttl == 9 {
					return nil, emfile
				}
				return reach(ctx, ttl, addr)
			},
			nil,
		)
		got, _ := p.measureTCP(context.Background(), testServer)
		assert.Equal(t, TCPResult{
			Status:     TCPMeasured,
			Hops:       9,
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

func TestCloseReset(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	conn, err := dialer(
		"tcp4",
	)(
		context.Background(),
		0,
		netip.MustParseAddrPort(ln.Addr().String()),
	)
	require.NoError(t, err)
	server, err := ln.Accept()
	require.NoError(t, err)
	defer func() { _ = server.Close() }()

	closeReset(conn)
	require.NoError(t, server.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = server.Read(make([]byte, 1))
	assert.ErrorIs(t, err, syscall.ECONNRESET, "the server gets an RST, not a FIN")
}

func TestMeasureTCP_Learned(t *testing.T) {
	for _, tc := range learnedCases {
		t.Run(tc.name, func(t *testing.T) {
			src := newFakeSource(t)
			p := testProber(nil, nil)
			p.tcpLearner = synAckLearner(src, testServer.Addr())
			defer p.tcpLearner.Close()
			if tc.stopped {
				stopCapture(t, p.tcpLearner, src)
			}

			var baselines atomic.Int32
			dial := fakeTCP(9, nil)
			p.dialTCP = func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
				conn, err := dial(ctx, ttl, addr)
				if err != nil {
					return conn, err
				}
				port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
				baseline := ttl == 0 && baselines.Add(1) == 1
				tc.reply(p.tcpLearner, src, ttl, baseline, func(ttlLeft uint8) []byte {
					return synAck(t, addr, port, ttlLeft)
				})
				return conn, nil
			}

			gotTCP, got := p.measureTCP(context.Background(), testServer)
			assert.Equal(t, TCPResult{Status: TCPMeasured, Hops: 8}, gotTCP)
			assert.Equal(t, tc.want, got)
		})
	}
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

func udpProber() *Prober {
	p := testProber(nil, dialer("udp4"))
	p.cfg = Config{MaxTTL: 4, Timeout: 300 * time.Millisecond}
	return p
}

func TestMeasureUDP_VersionNegotiation(t *testing.T) {
	addr := quicServer(t, answerVN)
	got, learned := udpProber().measureUDP(context.Background(), addr)
	assert.Equal(t, UDPResult{Status: UDPMeasured, Hops: 0}, got)
	assert.Equal(t, LearnedResult{Status: LearnedSkipped}, learned)
}

func TestMeasureUDP_PortUnreachable(t *testing.T) {
	got, learned := udpProber().measureUDP(context.Background(), closedUDPPort(t))
	assert.Equal(t, UDPResult{Status: UDPMeasured, Hops: 0}, got,
		"a port unreachable comes from the server's host")
	assert.Equal(t, LearnedResult{Status: LearnedNoUDPReply}, learned)
}

func TestMeasureUDP_NoReply(t *testing.T) {
	addr := quicServer(t, func([]byte) [][]byte { return nil })
	p := udpProber()
	p.cfg.Timeout = 100 * time.Millisecond
	got, learned := p.measureUDP(context.Background(), addr)
	assert.Equal(t, UDPResult{Status: UDPNoReply, Reason: "no reply"}, got)
	assert.Equal(t, LearnedResult{}, learned)
}

func TestMeasureUDP_BaselineTries(t *testing.T) {
	var requests atomic.Int32
	addr := quicServer(t, func(req []byte) [][]byte {
		// The first two baseline probes go unanswered.
		if requests.Add(1) <= 2 {
			return nil
		}
		return answerVN(req)
	})
	p := udpProber()
	p.cfg.Timeout = 100 * time.Millisecond
	got, _ := p.measureUDP(context.Background(), addr)
	assert.Equal(t, UDPResult{Status: UDPMeasured, Hops: 0}, got,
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

func TestMeasureUDP_UnreachableEndsAttempt(t *testing.T) {
	addr := quicServer(t, answerVN)
	p := udpProber()
	p.cfg.Timeout = 5 * time.Second
	p.dialUDP = func(ctx context.Context, ttl int, a netip.AddrPort) (net.Conn, error) {
		conn, err := dialer("udp4")(ctx, ttl, a)
		if err != nil || ttl == 0 || ttl >= 3 {
			return conn, err
		}
		return unreachableConn{conn}, nil
	}

	start := time.Now()
	got, _ := p.measureUDP(context.Background(), addr)
	assert.Equal(t, UDPResult{Status: UDPMeasured, Hops: 2}, got)
	assert.Less(
		t,
		time.Since(start),
		2*time.Second,
		"unreachable attempts do not wait for the timeout",
	)

	assert.Equal(t, udpUnreachable, p.udpAttempt(context.Background(), 1, addr).outcome)
}

func TestMeasureUDP_Unreachable(t *testing.T) {
	addr := quicServer(t, answerVN)
	p := udpProber()
	p.dialUDP = func(ctx context.Context, ttl int, a netip.AddrPort) (net.Conn, error) {
		conn, err := dialer("udp4")(ctx, ttl, a)
		if err != nil {
			return conn, err
		}
		return unreachableConn{conn}, nil
	}
	got, _ := p.measureUDP(context.Background(), addr)
	assert.Equal(t, UDPResult{Status: UDPNoReply, Reason: "unreachable"}, got)
}

func TestMeasureUDP_LocalError(t *testing.T) {
	addr := quicServer(t, answerVN)
	emfile := &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.EMFILE)}

	t.Run("baseline", func(t *testing.T) {
		p := udpProber()
		p.dialUDP = func(ctx context.Context, ttl int, a netip.AddrPort) (net.Conn, error) {
			return nil, emfile
		}
		got, learned := p.measureUDP(context.Background(), addr)
		assert.Equal(t, UDPResult{
			Status: UDPNoReply,
			Reason: "local error: too many open files",
		}, got)
		assert.Equal(t, LearnedResult{}, learned)
	})

	t.Run("scan", func(t *testing.T) {
		p := udpProber()
		p.dialUDP = func(ctx context.Context, ttl int, a netip.AddrPort) (net.Conn, error) {
			if ttl == 1 {
				return nil, emfile
			}
			return dialer("udp4")(ctx, ttl, a)
		}
		got, _ := p.measureUDP(context.Background(), addr)
		assert.Equal(t, UDPResult{
			Status:     UDPMeasured,
			Hops:       1,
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

func TestMeasureUDP_Learned(t *testing.T) {
	for _, tc := range learnedCases {
		t.Run(tc.name, func(t *testing.T) {
			addr := quicServer(t, answerVN)
			src := newFakeSource(t)
			p := udpProber()
			p.cfg.MaxTTL = 12
			p.udpLearner = newLearner(src, parseUDP, []netip.Addr{addr.Addr()})
			defer p.udpLearner.Close()
			if tc.stopped {
				stopCapture(t, p.udpLearner, src)
			}

			var baselines atomic.Int32
			p.dialUDP = func(ctx context.Context, ttl int, a netip.AddrPort) (net.Conn, error) {
				conn, err := dialer("udp4")(ctx, ttl, a)
				if err != nil {
					return conn, err
				}
				port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
				baseline := ttl == 0 && baselines.Add(1) == 1
				tc.reply(p.udpLearner, src, ttl, baseline, func(ttlLeft uint8) []byte {
					return udpFrame(t, a, port, ttlLeft)
				})
				return conn, nil
			}

			gotUDP, got := p.measureUDP(context.Background(), addr)
			assert.Equal(t, UDPResult{Status: UDPMeasured, Hops: 0}, gotUDP)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestMeasureUDP_LearnedPortUnreachable(t *testing.T) {
	src := newFakeSource(t)
	p := udpProber()
	addr := closedUDPPort(t)
	p.udpLearner = newLearner(src, parseUDP, []netip.Addr{addr.Addr()})
	defer p.udpLearner.Close()

	_, got := p.measureUDP(context.Background(), addr)
	assert.Equal(t, LearnedResult{Status: LearnedNoUDPReply}, got)
}

// socketTTL returns the IPv4 TTL set on conn's socket.
func socketTTL(t *testing.T, conn syscall.Conn) int {
	t.Helper()
	raw, err := conn.SyscallConn()
	require.NoError(t, err)
	var ttl int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		ttl, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL)
	}))
	require.NoError(t, sockErr)
	return ttl
}

func TestDialer_TCPSetsTTL(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	addr := netip.MustParseAddrPort(ln.Addr().String())

	// Loopback is 0 hops away, so a SYN with TTL 1 completes the
	// handshake.
	conn, err := dialer("tcp4")(context.Background(), 1, addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	assert.Equal(t, 1, socketTTL(t, conn.(*net.TCPConn)))

	def, err := dialer("tcp4")(context.Background(), 0, addr)
	require.NoError(t, err)
	defer func() { _ = def.Close() }()
	assert.NotEqual(t, 1, socketTTL(t, def.(*net.TCPConn)), "TTL 0 keeps the default")
}

func TestDialer_UDPSetsTTL(t *testing.T) {
	addr := netip.MustParseAddrPort("127.0.0.1:9")
	conn, err := dialer("udp4")(context.Background(), 7, addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	assert.Equal(t, 7, socketTTL(t, conn.(*net.UDPConn)))
}

func TestSetSocketTTL(t *testing.T) {
	addr := netip.MustParseAddrPort("127.0.0.1:9")
	conn, err := dialer("udp4")(context.Background(), 3, addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, setSocketTTL(conn, 64))
	assert.Equal(t, 64, socketTTL(t, conn.(*net.UDPConn)))

	client, server := net.Pipe()
	defer func() { _ = client.Close(); _ = server.Close() }()
	assert.ErrorIs(t, setSocketTTL(client, 64), errCannotSetTTL, "not a socket")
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

// scriptedSearch is a searchProbe whose points side says, recording the
// magnitudes it is asked for.
type scriptedSearch struct {
	side  func(m int64) searchPoint
	tried []int64
}

func (s *scriptedSearch) probe(m int64) (searchPoint, bool) {
	s.tried = append(s.tried, m)
	return s.side(m), true
}

// beforeUpTo is a script whose points are before up to last, with the
// magnitude as their detail, and after past it.
func beforeUpTo(last int64) func(m int64) searchPoint {
	return func(m int64) searchPoint {
		if m <= last {
			return searchPoint{side: sideBefore, detail: strconv.FormatInt(m, 10)}
		}
		return searchPoint{side: sideAfter}
	}
}

func TestSearchOffset_Boundary(t *testing.T) {
	s := &scriptedSearch{side: beforeUpTo(5000)}
	got, ok := searchOffset(s.probe)
	assert.True(t, ok)
	assert.Equal(t, offsetSearch{
		lastBefore: 4096, firstAfter: 8192, beforeDetail: "4096",
	}, got)
	assert.Equal(t, []int64{
		1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384,
	}, s.tried, "powers of two to the flip, then the next one")
}

func TestSearchOffset_Ends(t *testing.T) {
	tcs := []struct {
		name      string
		last      int64
		want      offsetSearch
		wantTries int
	}{
		{
			name:      "before at every magnitude",
			last:      maxOffset,
			want:      offsetSearch{lastBefore: maxOffset, beforeDetail: "2147483648"},
			wantTries: 32,
		},
		{
			name:      "after at 1",
			last:      0,
			want:      offsetSearch{firstAfter: 1},
			wantTries: 2,
		},
		{
			name: "after at 2",
			last: 1,
			want: offsetSearch{lastBefore: 1, firstAfter: 2, beforeDetail: "1"},
			// 1, 2 and 4.
			wantTries: 3,
		},
		{
			name: "after at 2^31 only",
			last: maxOffset - 1,
			want: offsetSearch{
				lastBefore: maxOffset / 2, firstAfter: maxOffset,
				beforeDetail: "1073741824",
			},
			// No magnitude past 2^31.
			wantTries: 32,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			s := &scriptedSearch{side: beforeUpTo(tc.last)}
			got, ok := searchOffset(s.probe)
			assert.True(t, ok)
			assert.Equal(t, tc.want, got)
			assert.Len(t, s.tried, tc.wantTries)
			for _, m := range s.tried {
				assert.LessOrEqual(t, m, maxOffset)
			}
		})
	}
}

func TestSearchOffset_FlipsBack(t *testing.T) {
	// After from 5 to 15, before again from 16.
	s := &scriptedSearch{side: func(m int64) searchPoint {
		if m > 4 && m < 16 {
			return searchPoint{side: sideAfter}
		}
		return searchPoint{side: sideBefore}
	}}
	got, ok := searchOffset(s.probe)
	assert.True(t, ok)
	assert.Equal(t, offsetSearch{unstable: true}, got)
	assert.Equal(t, []int64{1, 2, 4, 8, 16}, s.tried)
}

func TestSearchOffset_Unknown(t *testing.T) {
	unknown := searchPoint{side: sideUnknown, detail: "seq not learned"}
	for _, at := range []int64{64, 256} {
		s := &scriptedSearch{side: func(m int64) searchPoint {
			if m == at {
				return unknown
			}
			return beforeUpTo(100)(m)
		}}
		got, ok := searchOffset(s.probe)
		assert.True(t, ok)
		assert.Equal(t, offsetSearch{reason: "seq not learned"}, got)
		assert.Equal(t, at, s.tried[len(s.tried)-1], "ends the search")
	}
}

func TestSearchOffset_Interrupted(t *testing.T) {
	for _, stop := range []int{3, 9} {
		calls := 0
		_, ok := searchOffset(func(m int64) (searchPoint, bool) {
			calls++
			return beforeUpTo(64)(m), calls < stop
		})
		assert.False(t, ok)
		assert.Equal(t, stop, calls, "in the powers of two and at the point past the flip")
	}
}
