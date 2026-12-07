package measure

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/proto"
)

// fakeTLSServer listens on loopback and serves every connection with
// serve, which reads the whole ClientHello first.
func fakeTLSServer(
	t *testing.T,
	serve func(conn net.Conn, hello *proto.TLSMessage),
) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				hello, err := proto.ReadTLSMessage(conn)
				if err != nil {
					return
				}
				serve(conn, hello)
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func serverHello(conn net.Conn, _ *proto.TLSMessage) {
	_, _ = conn.Write([]byte{0x16, 3, 3, 0, 90, 0x02, 0, 0, 86})
}

func resetConn(conn net.Conn, _ *proto.TLSMessage) {
	_ = conn.(*net.TCPConn).SetLinger(0)
}

func stayQuiet(conn net.Conn, _ *proto.TLSMessage) {
	_, _ = io.Copy(io.Discard, conn)
}

// echoServerHello answers with a ServerHello that echoes the session ID
// of the ClientHello, as a TLS 1.3 server does.
func echoServerHello(conn net.Conn, hello *proto.TLSMessage) {
	_, _ = conn.Write(serverHelloRecord(sessionID(hello.Raw())))
}

// sniOf returns the server name of the record msg, or "" when it has none.
func sniOf(msg *proto.TLSMessage) string {
	hello, err := proto.ParseTLSClientHello(msg)
	if err != nil {
		return ""
	}
	return hello.SNI()
}

// sniServer is a TLS server that serves each ClientHello by its server
// name, and counts them.
type sniServer struct {
	mu    sync.Mutex
	count map[string]int
	// serve serves the n-th ClientHello, from 1, for sni.
	serve func(conn net.Conn, hello *proto.TLSMessage, sni string, n int)
}

func (s *sniServer) start(t *testing.T) netip.AddrPort {
	s.count = map[string]int{}
	return fakeTLSServer(t, func(conn net.Conn, hello *proto.TLSMessage) {
		sni := sniOf(hello)
		s.mu.Lock()
		s.count[sni]++
		n := s.count[sni]
		s.mu.Unlock()
		s.serve(conn, hello, sni, n)
	})
}

func (s *sniServer) sent(sni string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count[sni]
}

func helloConfig() Config {
	cfg := testConfig()
	cfg.Timeout = 2 * time.Second
	return cfg
}

func TestSendTLSHello(t *testing.T) {
	tcs := []struct {
		name  string
		serve func(net.Conn, *proto.TLSMessage)
		want  TLSKind
		// wait is long where the answer must arrive in time, short where
		// the wait is the answer.
		wait time.Duration
	}{
		{name: "pass", serve: serverHello, want: TLSPass, wait: 5 * time.Second},
		{name: "rst", serve: resetConn, want: TLSReset, wait: 5 * time.Second},
		{name: "silent", serve: stayQuiet, want: TLSSilent, wait: 300 * time.Millisecond},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			server := fakeTLSServer(t, tc.serve)
			for _, sni := range []string{"www.example.com", BenignSNI} {
				got := SendTLSHello(context.Background(), helloConfig(), server,
					TLSHello{SNI: sni, Wait: tc.wait})
				assert.Equal(t, tc.want, got.Kind, sni)
			}
		})
	}
}

func TestSendTLSHello_SNI(t *testing.T) {
	snis := make(chan string, 2)
	server := fakeTLSServer(t, func(conn net.Conn, hello *proto.TLSMessage) {
		snis <- sniOf(hello)
		serverHello(conn, hello)
	})
	for _, sni := range []string{"blocked.example", BenignSNI} {
		SendTLSHello(context.Background(), helloConfig(), server,
			TLSHello{SNI: sni, Wait: time.Second})
	}
	assert.Equal(t, "blocked.example", <-snis)
	assert.Equal(t, BenignSNI, <-snis)
}

func TestSendTLSHello_ConnectFails(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	closed := netip.MustParseAddrPort(ln.Addr().String())
	require.NoError(t, ln.Close())
	got := SendTLSHello(context.Background(), helloConfig(), closed,
		TLSHello{SNI: "a.test", Wait: time.Second})
	assert.Equal(t, TLSAnswer{Kind: TLSReset}, got)
}

func TestSendTLSHello_Interrupted(t *testing.T) {
	server := fakeTLSServer(t, stayQuiet)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	SendTLSHello(ctx, helloConfig(), server, TLSHello{SNI: "a.test", Wait: time.Minute})
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestSendTLSHello_Send(t *testing.T) {
	got := make(chan []byte, 1)
	server := fakeTLSServer(t, func(conn net.Conn, hello *proto.TLSMessage) {
		got <- bytes.Clone(hello.Raw())
		serverHello(conn, hello)
	})
	var sent *proto.TLSClientHello
	a := SendTLSHello(context.Background(), helloConfig(), server, TLSHello{
		SNI:  "a.test",
		Wait: time.Second,
		Send: func(_ context.Context, conn net.Conn, hello *proto.TLSClientHello) (string, error) {
			sent = hello
			// In two writes.
			if _, err := conn.Write(hello.Raw()[:10]); err != nil {
				return "", err
			}
			_, err := conn.Write(hello.Raw()[10:])
			return "", err
		},
	})
	assert.Equal(t, TLSAnswer{Kind: TLSPass}, a)
	require.NotNil(t, sent)
	assert.Equal(t, "a.test", sent.SNI())
	assert.Equal(
		t,
		sent.Raw(),
		<-got,
		"Send writes the ClientHello in place of SendTLSHello",
	)

	a = SendTLSHello(context.Background(), helloConfig(), server, TLSHello{
		SNI:  "a.test",
		Wait: time.Second,
		Send: func(context.Context, net.Conn, *proto.TLSClientHello) (string, error) {
			return "cannot set TTL", nil
		},
	})
	assert.Equal(t, localAnswer("cannot set TTL"), a, "a local failure")

	a = SendTLSHello(context.Background(), helloConfig(), server, TLSHello{
		SNI:  "a.test",
		Wait: time.Second,
		Send: func(context.Context, net.Conn, *proto.TLSClientHello) (string, error) {
			return "", &net.OpError{
				Op:  "write",
				Err: os.NewSyscallError("write", syscall.EPIPE),
			}
		},
	})
	assert.Equal(t, TLSAnswer{Kind: TLSReset}, a, "a failed write")
}

func TestSendTLSHello_Others(t *testing.T) {
	other := bytes32(9)
	otherHello := append(make([]byte, sessionIDOffset), 32)
	otherHello = append(otherHello, other...)

	tcs := []struct {
		name  string
		serve func(net.Conn, *proto.TLSMessage)
		want  TLSAnswer
	}{
		{name: "real", serve: echoServerHello, want: TLSAnswer{Kind: TLSPass}},
		{
			name: "other",
			serve: func(conn net.Conn, _ *proto.TLSMessage) {
				_, _ = conn.Write(serverHelloRecord(other))
			},
			want: TLSAnswer{
				Kind:          TLSOther,
				Detail:        "answered other ClientHello",
				ServerReplied: true,
				AnsweredOther: true,
			},
		},
		{
			name: "neither, then a close",
			serve: func(conn net.Conn, _ *proto.TLSMessage) {
				_, _ = conn.Write(serverHelloRecord(bytes32(3)))
			},
			want: TLSAnswer{Kind: TLSOther, Detail: "closed"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			server := fakeTLSServer(t, tc.serve)
			got := SendTLSHello(context.Background(), helloConfig(), server, TLSHello{
				SNI:    "a.test",
				Wait:   time.Second,
				Others: func() [][]byte { return [][]byte{otherHello} },
				Linger: time.Second,
			})
			assert.Equal(t, tc.want, got)
		})
	}

	server := fakeTLSServer(t, func(conn net.Conn, _ *proto.TLSMessage) {
		_, _ = conn.Write(serverHelloRecord(other))
	})
	got := SendTLSHello(context.Background(), helloConfig(), server,
		TLSHello{SNI: "a.test", Wait: time.Second})
	assert.Equal(
		t,
		TLSAnswer{Kind: TLSPass},
		got,
		"without others, any ServerHello passes",
	)
}

// helloOf writes a stand-in ClientHello on a loopback connection whose
// server reads it all, then acts, and returns the answer read, waiting
// at most timeout for it.
func helloOf(t *testing.T, timeout time.Duration, act func(server net.Conn)) TLSAnswer {
	t.Helper()
	client, server := loopbackPair(t)
	go func() {
		buf := make([]byte, 6)
		_, _ = io.ReadFull(server, buf)
		act(server)
	}()
	_, err := client.Write([]byte{0x16, 3, 1, 0, 1, 1})
	require.NoError(t, err)
	require.NoError(t, client.SetDeadline(time.Now().Add(timeout)))
	return readHello(context.Background(), client, nil)
}

func TestReadHello(t *testing.T) {
	tcs := []struct {
		name string
		act  func(server net.Conn)
		want TLSAnswer
		// timeout is short only where the answer is the timeout itself.
		timeout time.Duration
	}{
		{
			name: "server hello",
			act: func(s net.Conn) {
				_, _ = s.Write([]byte{0x16, 3, 3, 0, 90, 0x02, 0, 0, 86})
			},
			want: TLSAnswer{Kind: TLSPass},
		},
		{
			name: "alert",
			act:  func(s net.Conn) { _, _ = s.Write([]byte{0x15, 3, 3, 0, 2, 2, 112}) },
			want: TLSAnswer{Kind: TLSOther, Detail: "TLS alert 112", ServerReplied: true},
		},
		{
			name: "short alert then close",
			act: func(s net.Conn) {
				_, _ = s.Write([]byte{0x15, 3, 3})
				_ = s.Close()
			},
			want: TLSAnswer{Kind: TLSOther, Detail: "TLS alert", ServerReplied: true},
		},
		{
			name: "http reply",
			act:  func(s net.Conn) { _, _ = s.Write([]byte("HTTP/1.1 403 Forbidden\r\n")) },
			want: TLSAnswer{Kind: TLSOther, Detail: "unexpected reply"},
		},
		{
			name: "rst",
			act: func(s net.Conn) {
				_ = s.(*net.TCPConn).SetLinger(0)
				_ = s.Close()
			},
			want: TLSAnswer{Kind: TLSReset},
		},
		{
			name:    "silent",
			act:     func(net.Conn) {},
			want:    TLSAnswer{Kind: TLSSilent},
			timeout: 300 * time.Millisecond,
		},
		{
			name: "fin",
			act:  func(s net.Conn) { _ = s.Close() },
			want: TLSAnswer{Kind: TLSOther, Detail: "closed"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			timeout := cmp.Or(tc.timeout, 5*time.Second)
			assert.Equal(t, tc.want, helloOf(t, timeout, tc.act))
		})
	}
}

func TestErrAnswer(t *testing.T) {
	sysErr := func(errno syscall.Errno) error {
		return &net.OpError{
			Op:  "write",
			Net: "tcp4",
			Err: os.NewSyscallError("write", errno),
		}
	}
	assert.Equal(t, TLSAnswer{Kind: TLSReset}, errAnswer(sysErr(syscall.EPIPE)))
	assert.Equal(t, TLSAnswer{Kind: TLSReset}, errAnswer(sysErr(syscall.ECONNRESET)))
	assert.Equal(t, TLSAnswer{Kind: TLSSilent}, errAnswer(context.DeadlineExceeded))
	assert.Equal(t,
		TLSAnswer{Kind: TLSOther, Detail: syscall.EHOSTUNREACH.Error()},
		errAnswer(sysErr(syscall.EHOSTUNREACH)))
	assert.Equal(
		t,
		TLSAnswer{Kind: TLSOther, Detail: "boom"},
		errAnswer(errors.New("boom")),
	)
	assert.Equal(t,
		outcome{answer: TLSAnswer{Kind: TLSReset}, connectFailed: true},
		dialOutcome(sysErr(syscall.ECONNREFUSED)))
	assert.Equal(
		t,
		outcome{answer: localAnswer("local error EMFILE")},
		dialOutcome(sysErr(syscall.EMFILE)),
		"a local error is not a failed connection",
	)
}

func TestTLSAnswer_Class(t *testing.T) {
	assert.Equal(t, "answered", TLSAnswer{Kind: TLSOther, ServerReplied: true}.Class())
	assert.Equal(t, "answered", TLSAnswer{Kind: TLSPass}.Class())
	assert.Equal(t, "RST", TLSAnswer{Kind: TLSReset}.Class())
	assert.Equal(t, "closed", TLSAnswer{Kind: TLSOther, Detail: "closed"}.Class())
	assert.Equal(t, "silent", TLSAnswer{Kind: TLSSilent}.Class())
	assert.Equal(t, "local error EMFILE", localAnswer("local error EMFILE").Class())
}

func TestWriteAfterRST(t *testing.T) {
	client, server := loopbackPair(t)
	_ = server.(*net.TCPConn).SetLinger(0)
	_ = server.Close()
	require.NoError(t, client.SetDeadline(time.Now().Add(time.Second)))
	// The first write may still succeed; a later one fails once the RST is
	// in.
	var a TLSAnswer
	for range 20 {
		if _, err := client.Write([]byte("x")); err != nil {
			a = errAnswer(err)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	assert.Equal(t, TLSAnswer{Kind: TLSReset}, a)
}

// serverHelloRecord returns a record holding a ServerHello that echoes
// sid.
func serverHelloRecord(sid []byte) []byte {
	// The handshake type and length, then the version and the random.
	body := []byte{0x02, 0, 0, 0, 3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	// The cipher suite, the compression method and no extensions.
	body = append(body, 0x13, 0x01, 0, 0, 0)
	n := len(body) - 4
	body[1], body[2], body[3] = byte(n>>16), byte(n>>8), byte(n)
	rec := []byte{0x16, 3, 3, 0, 0}
	binary.BigEndian.PutUint16(rec[3:], uint16(len(body)))
	return append(rec, body...)
}

func TestReadHello_Others(t *testing.T) {
	ids := &helloCheck{
		real:   bytes32(1),
		others: [][]byte{bytes32(2), bytes32(4)},
		linger: time.Second,
	}
	other := bytes32(3)
	certificate := []byte{0x16, 3, 3, 0, 4, 0x0b, 0, 0, 0}
	answeredOther := TLSAnswer{
		Kind:          TLSOther,
		Detail:        "answered other ClientHello",
		ServerReplied: true,
		AnsweredOther: true,
	}
	tcs := []struct {
		name string
		act  func(server net.Conn)
		want TLSAnswer
	}{
		{
			name: "real session ID",
			act:  func(s net.Conn) { _, _ = s.Write(serverHelloRecord(ids.real)) },
			want: TLSAnswer{Kind: TLSPass},
		},
		{
			name: "session ID of an other",
			act:  func(s net.Conn) { _, _ = s.Write(serverHelloRecord(ids.others[0])) },
			want: answeredOther,
		},
		{
			name: "session ID of the last other",
			act:  func(s net.Conn) { _, _ = s.Write(serverHelloRecord(ids.others[1])) },
			want: answeredOther,
		},
		{
			name: "unknown session ID, then silence",
			act: func(s net.Conn) {
				_, _ = s.Write(append(serverHelloRecord(other), certificate...))
			},
			want: TLSAnswer{Kind: TLSPass},
		},
		{
			name: "unknown session ID, then an alert",
			act: func(s net.Conn) {
				_, _ = s.Write(serverHelloRecord(other))
				_, _ = s.Write(certificate)
				_, _ = s.Write([]byte{0x15, 3, 3, 0, 2, 2, 10})
			},
			want: TLSAnswer{Kind: TLSOther, Detail: "TLS alert 10", ServerReplied: true},
		},
		{
			name: "unknown session ID, then a close",
			act: func(s net.Conn) {
				_, _ = s.Write(serverHelloRecord(other))
				_ = s.Close()
			},
			want: TLSAnswer{Kind: TLSOther, Detail: "closed"},
		},
		{
			name: "unknown session ID, then a reset",
			act: func(s net.Conn) {
				_, _ = s.Write(serverHelloRecord(other))
				time.Sleep(20 * time.Millisecond)
				_ = s.(*net.TCPConn).SetLinger(0)
				_ = s.Close()
			},
			want: TLSAnswer{Kind: TLSReset},
		},
		{
			name: "alert",
			act:  func(s net.Conn) { _, _ = s.Write([]byte{0x15, 3, 3, 0, 2, 2, 112}) },
			want: TLSAnswer{Kind: TLSOther, Detail: "TLS alert 112", ServerReplied: true},
		},
		{
			name: "fin",
			act:  func(s net.Conn) { _ = s.Close() },
			want: TLSAnswer{Kind: TLSOther, Detail: "closed"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			client, server := loopbackPair(t)
			go tc.act(server)
			require.NoError(t, client.SetDeadline(time.Now().Add(10*time.Second)))
			start := time.Now()
			assert.Equal(t, tc.want, readHello(context.Background(), client, ids))
			assert.Less(t, time.Since(start), 5*time.Second, "within the linger")
		})
	}
}

// TestReadHello_LingerBounds checks that the linger after a ServerHello
// with an unknown session ID ends with ctx, and never runs past the
// attempt's deadline.
func TestReadHello_LingerBounds(t *testing.T) {
	other := serverHelloRecord(bytes32(3))
	check := func(deadline time.Time) *helloCheck {
		return &helloCheck{
			real:     bytes32(1),
			others:   [][]byte{bytes32(2)},
			linger:   5 * time.Second,
			deadline: deadline,
		}
	}

	t.Run("cancelled", func(t *testing.T) {
		client, server := loopbackPair(t)
		_, _ = server.Write(other)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		start := time.Now()
		assert.Equal(
			t,
			TLSAnswer{Kind: TLSPass},
			readHello(ctx, client, check(time.Time{})),
		)
		assert.Less(t, time.Since(start), time.Second)
	})

	t.Run("cancelled while lingering", func(t *testing.T) {
		client, server := loopbackPair(t)
		_, _ = server.Write(other)
		ctx, cancel := context.WithCancel(context.Background())
		// As dialForHello does.
		stop := context.AfterFunc(ctx, func() { _ = client.SetDeadline(time.Unix(1, 0)) })
		defer stop()
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		readHello(ctx, client, check(time.Time{}))
		assert.Less(t, time.Since(start), time.Second)
	})

	t.Run("deadline before the linger ends", func(t *testing.T) {
		client, server := loopbackPair(t)
		_, _ = server.Write(other)
		start := time.Now()
		got := readHello(
			context.Background(),
			client,
			check(start.Add(150*time.Millisecond)),
		)
		assert.Equal(t, TLSAnswer{Kind: TLSPass}, got)
		assert.Less(t, time.Since(start), time.Second)
	})
}

func bytes32(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestBuildClientHello(t *testing.T) {
	hello, err := buildClientHello("www.example.com")
	require.NoError(t, err)
	assert.Equal(t, "www.example.com", hello.SNI())
	// The pinned X25519MLKEM768 key share alone is over a kilobyte.
	assert.Greater(t, hello.Len(), 1200)
}

func TestSessionID(t *testing.T) {
	hello, err := buildClientHello("www.example.com")
	require.NoError(t, err)
	raw := hello.Raw()
	assert.Equal(t, raw[44:76], sessionID(raw))
	assert.Len(t, sessionID(raw), 32, "Go sends a session ID for TLS 1.3")

	assert.Nil(t, sessionID(raw[:43]), "too short for the length")
	assert.Nil(t, sessionID(raw[:50]), "too short for the session ID")
}

func TestConnectAttempt(t *testing.T) {
	server := fakeTLSServer(t, stayQuiet)
	o := connectAttempt(context.Background(), helloConfig(), server)
	assert.Equal(t, TLSAnswer{Kind: TLSPass}, o.answer)
	assert.Positive(t, o.rtt)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	closed := netip.MustParseAddrPort(ln.Addr().String())
	require.NoError(t, ln.Close())
	o = connectAttempt(context.Background(), helloConfig(), closed)
	assert.Equal(t, outcome{answer: TLSAnswer{Kind: TLSReset}, connectFailed: true}, o)
}

// blockingServer is a sniServer whose site ClientHellos are reset and
// whose benign ones are answered from the benign-th on, from 1.
func blockingServer(benign int) *sniServer {
	return &sniServer{
		serve: func(conn net.Conn, hello *proto.TLSMessage, sni string, n int) {
			switch {
			case sni != BenignSNI:
				resetConn(conn, hello)
			case n >= benign:
				serverHello(conn, hello)
			default:
				stayQuiet(conn, hello)
			}
		},
	}
}

// recordSteps sets cfg's Step and Waiting to record them in steps, the
// waits as "waiting".
func recordSteps(cfg *Config) *[]string {
	var mu sync.Mutex
	steps := &[]string{}
	cfg.Step = func(name string) {
		mu.Lock()
		defer mu.Unlock()
		*steps = append(*steps, name)
	}
	cfg.Waiting = func(time.Time, time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		*steps = append(*steps, "waiting")
	}
	return steps
}

func TestScanTLSCensorship(t *testing.T) {
	s := blockingServer(1)
	server := s.start(t)
	cfg := helloConfig()
	steps := recordSteps(&cfg)
	c, ok := ScanTLSCensorship(context.Background(), cfg, server, "a.test", false)
	require.True(t, ok)
	assert.Equal(t, TLSAnswer{Kind: TLSPass}, c.Connect)
	assert.Equal(t, TLSAnswer{Kind: TLSPass}, c.Baseline)
	assert.Equal(t, TLSAnswer{Kind: TLSReset}, c.Block)
	assert.Zero(t, c.Waited)
	assert.False(t, c.Residual)
	assert.GreaterOrEqual(t, c.AnswerWait, minPositionWait)
	assert.LessOrEqual(t, c.AnswerWait, cfg.Timeout, "at most the timeout")
	assert.Equal(t, []string{"connect", "baseline", "block"}, *steps)
	assert.Equal(t, 1, s.sent(BenignSNI))
	assert.Equal(t, 1, s.sent("a.test"))
}

func TestScanTLSCensorship_Baseline(t *testing.T) {
	// A front end that closes connections for names it does not serve.
	s := &sniServer{
		serve: func(conn net.Conn, hello *proto.TLSMessage, sni string, _ int) {
			if sni == BenignSNI {
				return
			}
			serverHello(conn, hello)
		},
	}
	c, ok := ScanTLSCensorship(
		context.Background(),
		helloConfig(),
		s.start(t),
		"a.test",
		false,
	)
	require.True(t, ok)
	assert.Equal(t, TLSAnswer{Kind: TLSOther, Detail: "closed"}, c.Baseline)
	assert.Equal(t, TLSAnswer{Kind: TLSPass}, c.Block)
}

func TestScanTLSCensorship_Connect(t *testing.T) {
	refused := &net.OpError{
		Op:  "dial",
		Err: os.NewSyscallError("connect", syscall.ECONNREFUSED),
	}
	emfile := &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.EMFILE)}

	t.Run("retried", func(t *testing.T) {
		server := fakeTLSServer(t, serverHello)
		cfg := helloConfig()
		var dials int
		cfg.DialTCP = func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
			if dials++; dials < 3 {
				return nil, refused
			}
			return dialer("tcp4")(ctx, ttl, addr)
		}
		c, ok := ScanTLSCensorship(context.Background(), cfg, server, "a.test", false)
		require.True(t, ok)
		assert.Equal(
			t,
			TLSAnswer{Kind: TLSPass},
			c.Connect,
			"stops at the first that completes",
		)
		assert.Equal(t, TLSAnswer{Kind: TLSPass}, c.Block)
	})

	t.Run("failed", func(t *testing.T) {
		cfg := helloConfig()
		var dials int
		cfg.DialTCP = func(context.Context, int, netip.AddrPort) (net.Conn, error) {
			dials++
			return nil, refused
		}
		steps := recordSteps(&cfg)
		c, ok := ScanTLSCensorship(context.Background(), cfg, testServer, "a.test", false)
		require.True(t, ok)
		assert.Equal(t, TLSCensorship{Connect: TLSAnswer{Kind: TLSReset}}, c)
		assert.Equal(t, connectTries, dials, "the connect is tried up to 5 times")
		assert.Equal(t, []string{"connect"}, *steps)
	})

	t.Run("local error", func(t *testing.T) {
		cfg := helloConfig()
		var dials int
		cfg.DialTCP = func(context.Context, int, netip.AddrPort) (net.Conn, error) {
			dials++
			return nil, emfile
		}
		c, ok := ScanTLSCensorship(context.Background(), cfg, testServer, "a.test", true)
		require.True(t, ok)
		assert.Equal(t, TLSCensorship{Connect: localAnswer("local error EMFILE")}, c)
		assert.Equal(t, 1, dials, "a local failure is not retried")
	})
}

func TestScanTLSCensorship_Residual(t *testing.T) {
	t.Run("cleared", func(t *testing.T) {
		s := blockingServer(3)
		cfg := helloConfig()
		cfg.Timeout = time.Second
		cfg.Recheck, cfg.Limit = 100*time.Millisecond, 10*time.Second
		steps := recordSteps(&cfg)
		c, ok := ScanTLSCensorship(context.Background(), cfg, s.start(t), "a.test", true)
		require.True(t, ok)
		assert.Equal(t, 3, s.sent(BenignSNI))
		assert.Equal(t, TLSAnswer{Kind: TLSPass}, c.Baseline, "the answer that cleared it")
		assert.GreaterOrEqual(t, c.Waited, 2*cfg.Recheck)
		assert.Equal(t, TLSAnswer{Kind: TLSReset}, c.Block)
		assert.Equal(t,
			[]string{"connect", "residual check", "waiting", "waiting", "block"}, *steps)
	})

	t.Run("clear at once", func(t *testing.T) {
		s := blockingServer(1)
		c, ok := ScanTLSCensorship(
			context.Background(),
			helloConfig(),
			s.start(t),
			"a.test",
			true,
		)
		require.True(t, ok)
		assert.Zero(t, c.Waited)
		assert.Equal(t, 1, s.sent(BenignSNI))
	})

	t.Run("not cleared", func(t *testing.T) {
		s := blockingServer(1000)
		cfg := helloConfig()
		cfg.Timeout = 50 * time.Millisecond
		cfg.Recheck, cfg.Limit = 10*time.Millisecond, 300*time.Millisecond
		start := time.Now()
		c, ok := ScanTLSCensorship(context.Background(), cfg, s.start(t), "a.test", true)
		require.True(t, ok)
		assert.GreaterOrEqual(t, time.Since(start), cfg.Limit)
		assert.True(t, c.Residual)
		assert.Equal(t, TLSAnswer{Kind: TLSPass}, c.Connect, "the server is reachable")
		assert.Equal(t, TLSAnswer{}, c.Block, "not taken")
		assert.Zero(t, s.sent("a.test"))
	})

	t.Run("interrupted", func(t *testing.T) {
		s := blockingServer(1000)
		cfg := helloConfig()
		cfg.Recheck, cfg.Limit = time.Minute, time.Hour
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		start := time.Now()
		_, ok := ScanTLSCensorship(ctx, cfg, s.start(t), "a.test", true)
		assert.False(t, ok)
		assert.Less(t, time.Since(start), 5*time.Second)
	})
}

func TestScanTLSCensorship_Interrupted(t *testing.T) {
	server := fakeTLSServer(t, stayQuiet)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	cfg := helloConfig()
	cfg.Timeout = time.Minute
	_, ok := ScanTLSCensorship(ctx, cfg, server, "a.test", false)
	assert.False(t, ok)
}

func TestWaitTLSResidual(t *testing.T) {
	s := blockingServer(2)
	cfg := helloConfig()
	cfg.Timeout = time.Second
	cfg.Recheck, cfg.Limit = 10*time.Millisecond, 10*time.Second
	benign, waited, cleared := WaitTLSResidual(context.Background(), cfg, s.start(t))
	assert.True(t, cleared)
	assert.Equal(t, TLSAnswer{Kind: TLSPass}, benign)
	assert.Positive(t, waited)

	// A TLS alert is the server answering too.
	alert := fakeTLSServer(t, func(conn net.Conn, _ *proto.TLSMessage) {
		_, _ = conn.Write([]byte{0x15, 3, 3, 0, 2, 2, 112})
	})
	benign, waited, cleared = WaitTLSResidual(context.Background(), cfg, alert)
	assert.True(t, cleared)
	assert.Equal(t, "TLS alert 112", benign.Detail)
	assert.Zero(t, waited)

	// A first answer that takes longer than the recheck is no wait either.
	slow := fakeTLSServer(t, func(conn net.Conn, hello *proto.TLSMessage) {
		time.Sleep(3 * cfg.Recheck)
		serverHello(conn, hello)
	})
	benign, waited, cleared = WaitTLSResidual(context.Background(), cfg, slow)
	assert.True(t, cleared)
	assert.Equal(t, TLSAnswer{Kind: TLSPass}, benign)
	assert.Zero(t, waited)
}
