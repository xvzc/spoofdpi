package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/measure"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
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

// clientHello returns a ClientHello for host, as measure sends it.
func clientHello(t *testing.T, host string) *proto.TLSClientHello {
	t.Helper()
	got := make(chan *proto.TLSClientHello, 1)
	server := fakeTLSServer(t, func(conn net.Conn, msg *proto.TLSMessage) {
		hello, err := proto.ParseTLSClientHello(msg)
		if err == nil {
			got <- hello
		}
		serverHello(conn, msg)
	})
	measure.SendTLSHello(context.Background(), measure.Config{Timeout: time.Second},
		server, measure.TLSHello{SNI: host, Wait: time.Second})
	return <-got
}

// sniOf returns the server name of the record msg.
func sniOf(t *testing.T, msg *proto.TLSMessage) string {
	t.Helper()
	hello, err := proto.ParseTLSClientHello(msg)
	require.NoError(t, err)
	require.NotEmpty(t, hello.SNI())
	return hello.SNI()
}

// sessionIDOffset is the offset of the session ID length in a record
// holding a ClientHello or a ServerHello.
const sessionIDOffset = 43

// sessionID returns the session ID of the ClientHello record raw.
func sessionID(raw []byte) []byte {
	return raw[sessionIDOffset+1 : sessionIDOffset+1+int(raw[sessionIDOffset])]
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

func attemptProber() *Prober {
	p := testProber(nil, nil)
	p.sender = newHelloSender()
	return p
}

func TestHelloAttempt(t *testing.T) {
	tcs := []struct {
		name  string
		serve func(net.Conn, *proto.TLSMessage)
		want  measure.TLSKind
	}{
		{name: "pass", serve: serverHello, want: measure.TLSPass},
		{name: "rst", serve: resetConn, want: measure.TLSReset},
		{name: "silent", serve: stayQuiet, want: measure.TLSSilent},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			server := fakeTLSServer(t, tc.serve)
			attempts := attemptProber().dpiAttempts(server, "www.example.com")
			for _, a := range []attempt{
				{step: stepChunks, size: 5},
				{step: stepDisorder, size: 5},
				{step: stepBenign},
			} {
				a.wait = 300 * time.Millisecond
				assert.Equal(
					t,
					tc.want,
					attempts(context.Background(), a).Kind,
					"step %d",
					a.step,
				)
			}
		})
	}
}

func TestHelloAttempt_SNI(t *testing.T) {
	snis := make(chan string, 2)
	server := fakeTLSServer(t, func(conn net.Conn, hello *proto.TLSMessage) {
		snis <- sniOf(t, hello)
		serverHello(conn, hello)
	})
	attempts := attemptProber().dpiAttempts(server, "blocked.example")
	attempts(context.Background(), attempt{step: stepChunks, size: 20, wait: time.Second})
	attempts(context.Background(), attempt{step: stepBenign, wait: time.Second})
	assert.Equal(t, "blocked.example", <-snis)
	assert.Equal(t, measure.BenignSNI, <-snis)
}

func TestHelloAttempt_DisorderNeedsTTL(t *testing.T) {
	server := fakeTLSServer(t, serverHello)
	p := attemptProber()
	p.dialTCP = func(ctx context.Context, ttl int, addr netip.AddrPort) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp4", addr.String())
		// Hides SyscallConn, so its TTL cannot be set.
		return struct{ net.Conn }{conn}, err
	}
	got := p.dpiAttempts(server, "a.test")(context.Background(),
		attempt{step: stepDisorder, size: 5, wait: time.Second})
	assert.Equal(t, localAnswer("cannot set TTL"), got)
}

// resultSender is a helloSender that writes the ClientHello and reports
// res.
type resultSender struct{ res desync.TLSDesyncResult }

func (s resultSender) Desync(
	_ context.Context,
	conn net.Conn,
	hello *proto.TLSClientHello,
	_ *config.HTTPSOptions,
	_ string,
	_ *config.FakeTTLOptions,
) (desync.TLSDesyncResult, error) {
	n, err := conn.Write(hello.Raw())
	res := s.res
	res.Written = n
	return res, err
}

func TestHelloAttempt_DisorderNeedsDelayedPiece(t *testing.T) {
	tcs := []struct {
		name    string
		step    dpiStep
		delayed []int
		want    measure.TLSAnswer
	}{
		{
			name: "disorder delays no piece",
			step: stepDisorder,
			want: localAnswer("no piece delayed"),
		},
		{
			name:    "disorder delays a piece",
			step:    stepDisorder,
			delayed: []int{0},
			want:    pass,
		},
		{
			name: "chunks need no delayed piece",
			step: stepChunks,
			want: pass,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			server := fakeTLSServer(t, serverHello)
			p := attemptProber()
			p.sender = resultSender{desync.TLSDesyncResult{Pieces: 2, Delayed: tc.delayed}}
			got := p.dpiAttempts(server, "a.test")(context.Background(),
				attempt{step: tc.step, size: 5, wait: time.Second})
			assert.Equal(t, tc.want, got)
		})
	}
}

func tcpSeg(seq, ack uint32, payload int, ttl uint8) capture.TCPSegment {
	return capture.TCPSegment{Seq: seq, Ack: ack, PayloadLen: payload, TTL: ttl}
}

// scriptedFakes is a fake stack whose desyncer writes the ClientHello and
// feeds src the fake and the ClientHello leaving, as the capture would see
// them, on a connection whose next sequence numbers are real.
type scriptedFakes struct {
	t    *testing.T
	src  *fakeSource
	real desync.TCPFlowCursor
	// wrongSeq makes every fake carry other sequence numbers, and
	// wrongFirst only the first one.
	wrongSeq, wrongFirst bool
	// sendErr fails the fakes, and desyncErr the desyncer.
	sendErr, desyncErr error

	mu    sync.Mutex
	ttls  []uint8
	tries int
	// fakes are the fakes sent, the safeSNIs given to the desyncer and
	// helloLens the lengths of the ClientHellos, one per try.
	fakes     [][]byte
	safeSNIs  []string
	helloLens []int
}

// lastFake returns the fake of the last try.
func (f *scriptedFakes) lastFake() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fakes[len(f.fakes)-1]
}

func (f *scriptedFakes) desyncer(ttl uint8) (helloSender, *fakeLog) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ttls = append(f.ttls, ttl)
	f.tries++
	log := &fakeLog{}
	return scriptedSender{
		f:     f,
		log:   log,
		wrong: f.wrongSeq || f.wrongFirst && f.tries == 1,
	}, log
}

type scriptedSender struct {
	f     *scriptedFakes
	log   *fakeLog
	wrong bool
}

func (s scriptedSender) Desync(
	_ context.Context,
	conn net.Conn,
	hello *proto.TLSClientHello,
	opts *config.HTTPSOptions,
	safeSNI string,
	_ *config.FakeTTLOptions,
) (desync.TLSDesyncResult, error) {
	s.f.mu.Lock()
	s.f.fakes = append(s.f.fakes, opts.FakePreflightData)
	s.f.safeSNIs = append(s.f.safeSNIs, safeSNI)
	s.f.helloLens = append(s.f.helloLens, hello.Len())
	s.f.mu.Unlock()
	if s.f.desyncErr != nil {
		return desync.TLSDesyncResult{}, s.f.desyncErr
	}
	local := netip.MustParseAddrPort(conn.LocalAddr().String())
	remote := netip.MustParseAddrPort(conn.RemoteAddr().String())
	seg := func(sa desync.TCPFlowCursor, payload int) []byte {
		return segmentFrame(s.f.t, segment{
			src: local, dst: remote, ttl: 64, seq: sa.Seq, ack: sa.Ack, payload: payload,
		})
	}
	fake := desync.TCPFlowCursor{
		Seq: s.f.real.Seq + uint32(opts.FakeSeqOffset),
		Ack: s.f.real.Ack + uint32(opts.FakeAckOffset),
	}
	if s.wrong {
		fake.Seq += 12345
	}
	if s.f.sendErr != nil {
		s.log.err = s.f.sendErr
	} else {
		s.log.sent = 1
		s.log.first = fake
		s.log.pieces = []fakePiece{
			{TCPFlowCursor: fake, length: len(opts.FakePreflightData)},
		}
		s.f.src.frames <- seg(fake, len(opts.FakePreflightData))
	}
	n, err := conn.Write(hello.Raw())
	s.f.src.frames <- seg(s.f.real, hello.Len())
	return desync.TLSDesyncResult{Written: n, Pieces: 1, Delayed: nil}, err
}

// echoServerHello answers with a ServerHello that echoes the session ID
// of the ClientHello, as a TLS 1.3 server does.
func echoServerHello(conn net.Conn, hello *proto.TLSMessage) {
	_, _ = conn.Write(serverHelloRecord(sessionID(hello.Raw())))
}

func fakeProber(t *testing.T, fakes *scriptedFakes) *Prober {
	t.Helper()
	p := attemptProber()
	src := newFakeSource(t)
	p.flows = capture.NewFlowWatch(src)
	t.Cleanup(p.flows.Close)
	fakes.t, fakes.src = t, src
	fakes.real = desync.TCPFlowCursor{Seq: 1000, Ack: 70000}
	p.fakes = func() (fakeStack, string) { return fakes, "" }
	return p
}

func TestFakeAttempt(t *testing.T) {
	v := seqVariant(10)
	// answersFake and answersSecondFake are fakes whose server answers the
	// fake of the last try.
	answersFake, answersSecondFake := &scriptedFakes{}, &scriptedFakes{wrongFirst: true}
	echoFake := func(f *scriptedFakes) func(net.Conn, *proto.TLSMessage) {
		return func(conn net.Conn, _ *proto.TLSMessage) {
			_, _ = conn.Write(serverHelloRecord(sessionID(f.lastFake())))
		}
	}
	answeredOther := measure.TLSAnswer{
		Kind:          measure.TLSOther,
		Detail:        "answered other ClientHello",
		ServerReplied: true,
		AnsweredOther: true,
	}
	tcs := []struct {
		name      string
		fakes     *scriptedFakes
		serve     func(net.Conn, *proto.TLSMessage)
		want      measure.TLSAnswer
		wantTries int
	}{
		{
			name:      "pass",
			fakes:     &scriptedFakes{},
			serve:     echoServerHello,
			want:      pass,
			wantTries: 1,
		},
		{
			name:      "blocked",
			fakes:     &scriptedFakes{},
			serve:     resetConn,
			want:      rst,
			wantTries: 1,
		},
		{
			name:      "server answers the fake",
			fakes:     answersFake,
			serve:     echoFake(answersFake),
			want:      answeredOther,
			wantTries: 1,
		},
		{
			name:      "server answers the fake of the second connection",
			fakes:     answersSecondFake,
			serve:     echoFake(answersSecondFake),
			want:      answeredOther,
			wantTries: 2,
		},
		{
			name:      "seq learned on the second connection",
			fakes:     &scriptedFakes{wrongFirst: true},
			serve:     echoServerHello,
			want:      pass,
			wantTries: 2,
		},
		{
			name:      "seq not learned",
			fakes:     &scriptedFakes{wrongSeq: true},
			serve:     echoServerHello,
			want:      localAnswer("seq not learned"),
			wantTries: fakeTries,
		},
		{
			name:      "fake not sent",
			fakes:     &scriptedFakes{sendErr: errors.New("boom")},
			serve:     echoServerHello,
			want:      localAnswer("fake not sent"),
			wantTries: 1,
		},
		{
			name:      "desync fails",
			fakes:     &scriptedFakes{desyncErr: syscall.ECONNRESET},
			serve:     echoServerHello,
			want:      rst,
			wantTries: 1,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			server := fakeTLSServer(t, tc.serve)
			p := fakeProber(t, tc.fakes)
			o := p.dpiAttempts(server, "a.test")(context.Background(),
				attempt{step: stepFake, ttl: 7, variant: v, wait: time.Second})
			assert.Equal(t, tc.want, o)
			assert.Equal(t, tc.wantTries, tc.fakes.tries)
			assert.Equal(t, uint8(7), tc.fakes.ttls[0])
		})
	}
}

func TestFakeAttempt_Fake(t *testing.T) {
	server := fakeTLSServer(t, echoServerHello)
	fakes := &scriptedFakes{wrongFirst: true}
	p := fakeProber(t, fakes)
	p.safeSNI = "safe.example"
	o := p.dpiAttempts(server, "a.test")(context.Background(),
		attempt{step: stepFake, ttl: 7, variant: ttlVariant, wait: time.Second})
	assert.Equal(t, pass, o)
	require.Len(t, fakes.fakes, 2)
	assert.Equal(t, []string{"safe.example", "safe.example"}, fakes.safeSNIs)
	for i, fake := range fakes.fakes {
		assert.Len(t, fake, fakes.helloLens[i], "the fake has the ClientHello's length")
		assert.Contains(t, string(fake), "safe.example", "the fake is for p.safeSNI")
	}
	assert.NotEqual(t, fakes.fakes[0], fakes.fakes[1], "each try builds its own fake")
}

func TestFakeAttempt_NotCaptured(t *testing.T) {
	server := fakeTLSServer(t, echoServerHello)
	fakes := &scriptedFakes{}
	p := fakeProber(t, fakes)
	// The ClientHello does not show up in the capture.
	p.flows = capture.NewFlowWatch(newFakeSource(t))
	t.Cleanup(p.flows.Close)
	o := p.dpiAttempts(server, "a.test")(context.Background(),
		attempt{step: stepFake, ttl: 7, variant: ttlVariant, wait: time.Second})
	assert.Equal(t, localAnswer("seq not verified"), o)
	assert.Equal(t, fakeTries, fakes.tries)
}

func TestServerFakeAttempt(t *testing.T) {
	snis := make(chan string, 1)
	server := fakeTLSServer(t, func(conn net.Conn, hello *proto.TLSMessage) {
		if h, err := proto.ParseTLSClientHello(hello); err == nil && h.SNI() != "" {
			snis <- h.SNI()
		}
		echoServerHello(conn, hello)
	})
	fakes := &scriptedFakes{}
	p := fakeProber(t, fakes)
	o := p.dpiAttempts(server, "blocked.example")(context.Background(), attempt{
		step: stepServerFake, variant: badMD5Variant, wait: time.Second,
		linger: 100 * time.Millisecond,
	})
	assert.Equal(t, pass, o)
	assert.Equal(t, measure.BenignSNI, <-snis)
	assert.Equal(t, []uint8{restoredTTL}, fakes.ttls, "the fake reaches the server")
}

func TestServerFakeHostAttempt(t *testing.T) {
	snis := make(chan string, 1)
	fakes := &scriptedFakes{}
	server := fakeTLSServer(t, func(conn net.Conn, hello *proto.TLSMessage) {
		if h, err := proto.ParseTLSClientHello(hello); err == nil && h.SNI() != "" {
			snis <- h.SNI()
		}
		_, _ = conn.Write(serverHelloRecord(sessionID(fakes.lastFake())))
	})
	p := fakeProber(t, fakes)
	o := p.dpiAttempts(server, "clear.example")(context.Background(), attempt{
		step: stepServerFakeHost, variant: ackVariant(50), wait: time.Second,
		linger: 100 * time.Millisecond,
	})
	assert.True(t, o.AnsweredOther, "the server answered the fake")
	assert.Equal(t, "clear.example", <-snis)
	assert.Equal(t, []uint8{restoredTTL}, fakes.ttls)
}

func TestFakeAttempt_Unavailable(t *testing.T) {
	server := fakeTLSServer(t, echoServerHello)
	p := attemptProber()
	a := attempt{step: stepFake, ttl: 7, wait: time.Second}
	o := p.dpiAttempts(server, "a.test")(context.Background(), a)
	assert.Equal(t, localAnswer("needs root"), o, "without a fake stack")

	p.fakes = func() (fakeStack, string) { return nil, "fake packets unavailable" }
	o = p.dpiAttempts(server, "a.test")(context.Background(), a)
	assert.Equal(t, localAnswer("fake packets unavailable"), o)

	p.fakes = func() (fakeStack, string) { return &scriptedFakes{}, "" }
	o = p.dpiAttempts(server, "a.test")(context.Background(), a)
	assert.Equal(t, localAnswer("needs root"), o, "without the flow capture")
}

func TestHelloStart(t *testing.T) {
	out := func(seq, ack uint32, payload int) capture.FlowSegment {
		return capture.FlowSegment{Out: true, TCPSegment: tcpSeg(seq, ack, payload, 64)}
	}
	tcs := []struct {
		name  string
		segs  []capture.FlowSegment
		fakes []fakePiece
		want  desync.TCPFlowCursor
		v     verdict
	}{
		{
			name: "one segment",
			segs: []capture.FlowSegment{out(1000, 7, 1500)},
			want: desync.TCPFlowCursor{Seq: 1000, Ack: 7},
			v:    matched,
		},
		{
			name: "two segments after a fake at an offset",
			segs: []capture.FlowSegment{
				out(990, 7, 517),
				out(1000, 7, 1400),
				out(2400, 7, 100),
			},
			want: desync.TCPFlowCursor{Seq: 1000, Ack: 7},
			v:    matched,
		},
		{
			name: "a fake at the same seq with another ack",
			segs: []capture.FlowSegment{
				out(1000, 9, 517),
				out(1000, 7, 1400),
				out(2400, 7, 100),
			},
			want: desync.TCPFlowCursor{Seq: 1000, Ack: 7},
			v:    matched,
		},
		{
			// The fake at -100, minus the ClientHello's length past its
			// first segment, ends 1500 bytes later where that segment
			// does.
			name: "a fake whose offset ends it where the first segment does",
			segs: []capture.FlowSegment{
				out(900, 7, 517),
				out(1000, 7, 1400),
				out(2400, 7, 100),
			},
			fakes: []fakePiece{
				{TCPFlowCursor: desync.TCPFlowCursor{Seq: 900, Ack: 7}, length: 517},
			},
			want: desync.TCPFlowCursor{Seq: 1000, Ack: 7},
			v:    matched,
		},
		{
			name: "a fake the same as the first segment",
			segs: []capture.FlowSegment{
				out(1000, 7, 1400),
				out(1000, 7, 1400),
				out(2400, 7, 100),
			},
			fakes: []fakePiece{
				{TCPFlowCursor: desync.TCPFlowCursor{Seq: 1000, Ack: 7}, length: 1400},
			},
			want: desync.TCPFlowCursor{Seq: 1000, Ack: 7},
			v:    matched,
		},
		{
			name: "the end not captured yet",
			segs: []capture.FlowSegment{out(1000, 7, 1400)},
			v:    undecided,
		},
		{
			name: "incoming data does not count",
			segs: []capture.FlowSegment{{TCPSegment: tcpSeg(1000, 7, 1500, 50)}},
			v:    undecided,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, v := helloStart(tc.segs, 1500, tc.fakes)
			assert.Equal(t, tc.v, v)
			assert.Equal(t, tc.want, got)
		})
	}
}

// tcpMD5OptionLen is the length of the TCP MD5 signature option, by which
// a bad_md5 fake's pieces are shorter than the ClientHello's segments.
const tcpMD5OptionLen = 18

// TestHelloStart_EqualLengthFakes checks helloStart with fakes of the
// ClientHello's length, as spoofdpi builds them, of each variant, in one
// piece or split as the ClientHello is.
func TestHelloStart_EqualLengthFakes(t *testing.T) {
	out := func(c desync.TCPFlowCursor, payload int) capture.FlowSegment {
		return capture.FlowSegment{Out: true, TCPSegment: tcpSeg(c.Seq, c.Ack, payload, 64)}
	}
	piece := func(c desync.TCPFlowCursor, length int) fakePiece {
		return fakePiece{TCPFlowCursor: c, length: length}
	}
	real := desync.TCPFlowCursor{Seq: 1000, Ack: 7}
	// The ClientHello in one segment, R, or in two, R1 and R2.
	r := out(real, 1500)
	r1, r2 := out(real, 1400), out(desync.TCPFlowCursor{Seq: 2400, Ack: 7}, 100)
	variants := []fakeVariant{ttlVariant, seqVariant(100), ackVariant(2), badMD5Variant}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			fake := real.Offset(v.seqOffset, v.ackOffset)
			// The fake in one piece, F, or split as the ClientHello is, F1
			// and F2.
			first := 1400
			if v.badMD5 {
				first -= tcpMD5OptionLen
			}
			single := []fakePiece{piece(fake, 1500)}
			split := []fakePiece{
				piece(fake, first),
				piece(desync.TCPFlowCursor{Seq: fake.Seq + uint32(first), Ack: fake.Ack},
					1500-first),
			}
			f := out(fake, 1500)
			f1, f2 := out(split[0].TCPFlowCursor, split[0].length),
				out(split[1].TCPFlowCursor, split[1].length)
			tcs := []struct {
				name  string
				segs  []capture.FlowSegment
				fakes []fakePiece
				v     verdict
			}{
				{"F R", []capture.FlowSegment{f, r}, single, matched},
				{"R F", []capture.FlowSegment{r, f}, single, matched},
				{"F R1 R2", []capture.FlowSegment{f, r1, r2}, single, matched},
				{"F R R", []capture.FlowSegment{f, r, r}, single, matched},
				{"F1 F2 R1 R2", []capture.FlowSegment{f1, f2, r1, r2}, split, matched},
				{"F1 F2 R1 R2 R1", []capture.FlowSegment{f1, f2, r1, r2, r1}, split, matched},
				{"F1 F2 R1", []capture.FlowSegment{f1, f2, r1}, split, undecided},
				{"F1 R1", []capture.FlowSegment{f1, r1}, split, undecided},
				{"only F", []capture.FlowSegment{f}, single, undecided},
				{"only F1 F2", []capture.FlowSegment{f1, f2}, split, undecided},
			}
			for _, tc := range tcs {
				t.Run(tc.name, func(t *testing.T) {
					got, verdict := helloStart(tc.segs, 1500, tc.fakes)
					assert.Equal(t, tc.v, verdict)
					if tc.v == matched {
						assert.Equal(t, real, got)
					}
				})
			}
		})
	}
}

func TestFakeVariant_LargestOffset(t *testing.T) {
	real := desync.TCPFlowCursor{Seq: 1000, Ack: 70000}
	assert.Equal(t,
		desync.TCPFlowCursor{Seq: 1000 + 1<<31, Ack: 70000},
		real.Offset(seqVariant(maxOffset).seqOffset, 0),
		"-2^31 wraps to +2^31 mod 2^32")
	assert.Equal(t,
		desync.TCPFlowCursor{Seq: 1000, Ack: 70000 + 1<<31},
		real.Offset(0, ackVariant(maxOffset).ackOffset))
}

func TestSendHello_ServerGetsTheClientHello(t *testing.T) {
	tcs := []struct {
		name string
		opts *config.HTTPSOptions
	}{
		{name: "chunk 2", opts: chunkOpts(2)},
		{name: "chunk 35", opts: chunkOpts(35)},
		// On loopback a TTL of 1 still delivers, so the disordered chunks
		// arrive at once.
		{name: "disorder 5", opts: disorderOpts(5)},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			client, server := loopbackPair(t)
			hello := clientHello(t, "www.example.com")

			require.NoError(
				t,
				sendHello(context.Background(), newHelloSender(), client, hello, tc.opts),
			)

			got := make([]byte, hello.Len())
			require.NoError(t, server.SetReadDeadline(time.Now().Add(5*time.Second)))
			_, err := io.ReadFull(server, got)
			require.NoError(t, err)
			assert.Equal(t, hello.Raw(), got)
			if tc.opts.SplitDisorder {
				assert.Equal(t, 64, socketTTL(t, client), "the TTL is restored")
			}
		})
	}
}

func TestSendHello_DisorderNeedsTTL(t *testing.T) {
	hello := clientHello(t, "www.example.com")
	err := sendHello(
		context.Background(),
		newHelloSender(),
		newFakeConn(),
		hello,
		disorderOpts(5),
	)
	assert.ErrorIs(t, err, errCannotSetTTL)
}

func TestChunkOpts(t *testing.T) {
	o := chunkOpts(20)
	assert.Equal(
		t,
		config.TLSSplit{Mode: config.TLSSplitChunk, ChunkSizes: []int{20}},
		o.Split,
	)
	assert.False(t, o.SplitDisorder)
	assert.False(t, o.UsesFakes())
	assert.True(t, disorderOpts(20).SplitDisorder)
}
