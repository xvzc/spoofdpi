package probe

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strconv"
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

// answerVN answers a probe of the UDP hop scan, a datagram of 1200 bytes,
// with a Version Negotiation packet, after a datagram that is not one.
func answerVN(req []byte) [][]byte {
	if len(req) != 1200 {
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

// udpDial opens a UDP socket to addr whose packets leave with TTL ttl, or
// the default one when it is 0.
func udpDial(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp4", addr.String())
	if err != nil || ttl == 0 {
		return conn, err
	}
	if err := setSocketTTL(conn, ttl); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func udpProber() *Prober {
	p := testProber(nil, nil)
	p.cfg = Config{MaxTTL: 4, Timeout: 300 * time.Millisecond}
	return p
}

func TestMeasureUDP_PortUnreachable(t *testing.T) {
	got, learned := udpProber().measureUDP(context.Background(), closedUDPPort(t))
	assert.Equal(t, UDPResult{Status: UDPMeasured, Hops: 0}, got,
		"a port unreachable comes from the server's host")
	assert.Equal(t, LearnedResult{Status: LearnedNoUDPReply}, learned)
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
			return udpDial(ctx, ttl, a)
		}
		got, _ := p.measureUDP(context.Background(), addr)
		assert.Equal(t, UDPResult{
			Status:     UDPMeasured,
			Hops:       1,
			LocalError: "too many open files",
		}, got)
	})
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
				conn, err := udpDial(ctx, ttl, a)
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

func TestSetSocketTTL(t *testing.T) {
	addr := netip.MustParseAddrPort("127.0.0.1:9")
	conn, err := udpDial(context.Background(), 3, addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, setSocketTTL(conn, 64))
	assert.Equal(t, 64, socketTTL(t, conn.(*net.UDPConn)))

	client, server := net.Pipe()
	defer func() { _ = client.Close(); _ = server.Close() }()
	assert.ErrorIs(t, setSocketTTL(client, 64), errCannotSetTTL, "not a socket")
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
