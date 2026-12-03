package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/desync"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
)

// stubHops is a hop registry that has learned a hop count of 0 for every
// server, which makes spoofdpi's desyncer skip the fakes.
type stubHops struct {
	registered []netip.Addr
}

func (s *stubHops) Register(_ desync.Proto, addrs []netip.Addr) {
	s.registered = append(s.registered, addrs...)
}

func (s *stubHops) Lookup(desync.Proto, net.IP) desync.HopEstimate {
	return desync.HopEstimate{Hops: 0, Source: desync.HopSourceLearned}
}

// stubWriter records the fake segments it is asked to send, and fails
// them with err.
type stubWriter struct {
	mu   sync.Mutex
	sent []inject.TCPSegment
	err  error
}

func (w *stubWriter) WriteTCP(seg inject.TCPSegment) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return w.err
	}
	w.sent = append(w.sent, seg)
	return nil
}

func TestUnlearnedHops(t *testing.T) {
	inner := &stubHops{}
	h := unlearnedHops{HopRegistry: inner}
	est := h.Lookup(desync.ProtoTCP, net.IPv4(203, 0, 113, 1))
	assert.Equal(
		t,
		desync.HopEstimate{Source: desync.HopSourceDefault},
		est,
		"the desyncer must not skip the fakes",
	)
	h.Register(desync.ProtoTCP, []netip.Addr{netip.MustParseAddr("203.0.113.1")})
	assert.Len(t, inner.registered, 1, "registration reaches the store")
}

func TestFixedTTLWriter(t *testing.T) {
	w := &stubWriter{}
	fw := fixedTTLWriter{TCPFakeWriter: w, ttl: 9}
	seg := inject.TCPSegment{Seq: 1, Ack: 2, HopLimit: 3, Payload: []byte("a")}
	require.NoError(t, fw.WriteTCP(seg))
	want := seg
	want.HopLimit = 9
	assert.Equal(t, []inject.TCPSegment{want}, w.sent)
}

func TestRecordingWriter(t *testing.T) {
	w := &stubWriter{}
	log := &fakeLog{}
	rw := recordingWriter{TCPFakeWriter: w, log: log}
	first := inject.TCPSegment{
		Seq:      1,
		Ack:      2,
		HopLimit: 5,
		MD5Sig:   &[inject.MD5SigDigestLen]byte{},
		Payload:  []byte("a"),
	}
	require.NoError(t, rw.WriteTCP(first))
	require.NoError(t, rw.WriteTCP(
		inject.TCPSegment{Seq: 2, Ack: 2, HopLimit: 5, Payload: []byte("b")}))
	assert.Equal(t, fakeLog{
		sent:  2,
		first: desync.TCPFlowCursor{Seq: 1, Ack: 2},
		pieces: []fakePiece{
			{TCPFlowCursor: desync.TCPFlowCursor{Seq: 1, Ack: 2}, length: 1},
			{TCPFlowCursor: desync.TCPFlowCursor{Seq: 2, Ack: 2}, length: 1},
		},
	}, *log)

	w.err = errors.New("boom")
	require.Error(t, rw.WriteTCP(first))
	assert.Equal(t, 2, log.sent)
	assert.EqualError(t, log.err, "boom")
}

// TestFakeDesyncer drives spoofdpi's desyncer with the probe's adapters,
// as desyncFakes builds it, on a loopback connection whose sequence
// numbers the tracker knows.
func TestFakeDesyncer(t *testing.T) {
	variants := []fakeVariant{
		ttlVariant,
		seqVariant(1),
		seqVariant(maxOffset),
		ackVariant(1),
		ackVariant(maxOffset),
		badMD5Variant,
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			client, server := loopbackPair(t)
			got := make(chan []byte, 1)
			go func() {
				buf := make([]byte, 4096)
				n, _ := server.Read(buf)
				got <- buf[:n]
			}()

			real := desync.TCPFlowCursor{Seq: 1000, Ack: 70000}
			cursors := desync.NewTCPFlowCursorStore(time.Second)
			local := client.LocalAddr().(*net.TCPAddr)
			remote := client.RemoteAddr().(*net.TCPAddr)
			cursors.Put(desync.TCPFlowCursorKey(local, remote), real)
			w := &stubWriter{}
			log := &fakeLog{}
			d := desync.NewTLSDesyncer(
				zerolog.Nop(),
				recordingWriter{
					TCPFakeWriter: fixedTTLWriter{TCPFakeWriter: w, ttl: 7},
					log:           log,
				},
				unlearnedHops{HopRegistry: &stubHops{}},
				cursors,
				nil,
			)
			msg, err := buildClientHello("www.example.com")
			require.NoError(t, err)
			_, err = d.Desync(
				context.Background(), client, msg, fakeOpts(v), &config.HopCountOptions{},
			)
			require.NoError(t, err)

			require.Len(t, w.sent, 1, "one fake, in one piece")
			sent := w.sent[0]
			assert.Equal(t, uint8(7), sent.HopLimit)
			assert.Equal(t, []byte(config.FakeClientHello), sent.Payload)
			cursor := desync.TCPFlowCursor{Seq: sent.Seq, Ack: sent.Ack}
			assert.Equal(t, real.Offset(v.seqOffset, v.ackOffset), cursor)
			assert.Equal(t, v.badMD5, sent.MD5Sig != nil)
			assert.Equal(t, fakeLog{sent: 1, first: cursor, pieces: []fakePiece{
				{TCPFlowCursor: cursor, length: len(sent.Payload)},
			}}, *log)
			assert.Equal(t, msg.Raw()[:10], (<-got)[:10], "the real ClientHello follows")
		})
	}
}
