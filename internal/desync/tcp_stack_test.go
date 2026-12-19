package desync

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/packetio/inject/injecttest"
)

func TestNewTCPStack(t *testing.T) {
	senders := inject.Senders{V4: &injecttest.Sender{}}
	hops := NewHopEstimator()

	stack := NewTCPStack("", zerolog.Nop(), senders, hops)

	assert.Empty(t, stack.Sniffers)
	assert.NotNil(t, stack.Cursors)
	assert.Equal(
		t,
		senders,
		stack.Writer,
		"the stack sends through the senders it is given",
	)
	assert.Same(t, hops, stack.Hops, "the sniffers learn into the hops it is given")
}

func TestTCPStack_Capture(t *testing.T) {
	iface := egress("test0", ipv4Only)
	v4 := net.ParseIP("203.0.113.1")
	v6 := net.ParseIP("2001:db8::1")

	t.Run("a supported link type starts the sniffer", func(t *testing.T) {
		l := &fakeLive{}
		var logs bytes.Buffer
		hops := NewHopEstimator()
		stack := NewTCPStack("", zerolog.New(&logs), inject.Senders{}, hops)

		captured, err := stack.Capture(iface, l)

		require.NoError(t, err)
		assert.Equal(t, ipv4Only, captured)
		require.Len(t, stack.Sniffers, 1)
		assert.Same(t, hops, stack.Sniffers[0].hops)
		assert.Same(t, stack.Cursors, stack.Sniffers[0].cursors,
			"the sniffer learns into Cursors")
		assert.Equal(t, []netutil.FamilySet{ipv4Only}, l.starts)
		assert.Equal(t, []string{"tcp"}, l.kinds)
		assert.True(t, l.started())
		assert.False(t, l.closed)
		assert.Empty(t, logs.String())
	})

	t.Run("an unsupported link type leaves nothing to learn", func(t *testing.T) {
		l := &fakeLive{startErrs: []error{errUnsupportedLink}}
		var logs bytes.Buffer
		stack := NewTCPStack(
			"", zerolog.New(&logs), inject.Senders{}, NewHopEstimator(),
		)

		captured, err := stack.Capture(iface, l)

		require.ErrorIs(t, err, errUnsupportedLink)
		assert.Zero(t, captured)
		assert.Empty(t, stack.Sniffers)
		assert.False(t, captures(stack, v4))
		assert.False(t, l.started())
		assert.True(t, l.closed, "the capture is closed")
		assert.Empty(t, logs.String(), "the caller logs the failure")
	})

	t.Run("another sniffer error is returned", func(t *testing.T) {
		l := &fakeLive{startErrs: []error{errRejected}}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		captured, err := stack.Capture(iface, l)

		assert.Same(t, errRejected, err)
		assert.Zero(t, captured)
		assert.Empty(t, stack.Sniffers)
		assert.True(t, l.closed, "the capture is closed")
	})

	t.Run("two interfaces get a sniffer each", func(t *testing.T) {
		eth, gif := &fakeLive{}, &fakeLive{}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		capturedEth, err := stack.Capture(egress("en0", ipv4Only), eth)
		require.NoError(t, err)
		capturedGif, err := stack.Capture(egress("gif0", ipv6Only), gif)
		require.NoError(t, err)

		assert.Equal(t, ipv4Only, capturedEth)
		assert.Equal(t, ipv6Only, capturedGif)
		require.Len(t, stack.Sniffers, 2)
		assert.Same(t, stack.Sniffers[0].cursors, stack.Sniffers[1].cursors,
			"the sniffers share one store")
		assert.Equal(t, []netutil.FamilySet{ipv4Only}, eth.starts)
		assert.Equal(t, []netutil.FamilySet{ipv6Only}, gif.starts)
		assert.Equal(t, []string{"tcp"}, eth.kinds)
		assert.Equal(t, []string{"tcp"}, gif.kinds)
		assert.True(t, captures(stack, v4))
		assert.True(t, captures(stack, v6))
	})

	t.Run("one interface of both families gets one sniffer", func(t *testing.T) {
		eth := &fakeLive{}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		captured, err := stack.Capture(egress("en0", bothFams), eth)

		require.NoError(t, err)
		assert.Equal(t, bothFams, captured)
		assert.Len(t, stack.Sniffers, 1)
		assert.Equal(t, []netutil.FamilySet{bothFams}, eth.starts)
		assert.Equal(t, []string{"tcp"}, eth.kinds)
		assert.True(t, captures(stack, v4))
		assert.True(t, captures(stack, v6))
	})

	t.Run("an unsupported link drops only its families", func(t *testing.T) {
		eth := &fakeLive{}
		sll := &fakeLive{startErrs: []error{errUnsupportedLink}}
		stack := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())

		_, err := stack.Capture(egress("en0", ipv4Only), eth)
		require.NoError(t, err)
		_, err = stack.Capture(egress("sll0", ipv6Only), sll)
		require.ErrorIs(t, err, errUnsupportedLink)

		assert.Len(t, stack.Sniffers, 1)
		assert.True(t, eth.started())
		assert.False(t, eth.closed)
		assert.True(t, sll.closed, "the unsupported capture is closed")
		assert.True(t, captures(stack, v4))
		assert.False(t, captures(stack, v6))
	})
}

func TestTCPStack_Wait(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 50000}
	v4 := &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443}
	v6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 443}
	cursor := TCPFlowCursor{Seq: 1001, Ack: 7001}

	t.Run("a learned family gets the cursor", func(t *testing.T) {
		cursors := NewTCPFlowCursorStore(time.Minute)
		cursors.Put(TCPFlowCursorKey(local, v4), cursor)
		s := cursorSource(cursors, ipv4Only)

		got, ok := s.Wait(context.Background(), TCPFlowCursorKey(local, v4), time.Second)

		require.True(t, ok)
		assert.Equal(t, cursor, got)
	})

	t.Run("another family fails at once", func(t *testing.T) {
		cursors := NewTCPFlowCursorStore(time.Minute)
		cursors.Put(TCPFlowCursorKey(local, v6), cursor)
		s := cursorSource(cursors, ipv4Only)

		start := time.Now()
		_, ok := s.Wait(context.Background(), TCPFlowCursorKey(local, v6), time.Minute)

		assert.False(t, ok)
		assert.Less(t, time.Since(start), time.Second, "it does not wait")
	})

	t.Run("any sniffer's family is learned", func(t *testing.T) {
		cursors := NewTCPFlowCursorStore(time.Minute)
		cursors.Put(TCPFlowCursorKey(local, v6), cursor)
		s := &TCPStack{
			Cursors:  cursors,
			Sniffers: []*TCPSniffer{{fams: ipv4Only}, {fams: ipv6Only}},
		}

		got, ok := s.Wait(context.Background(), TCPFlowCursorKey(local, v6), time.Second)

		require.True(t, ok)
		assert.Equal(t, cursor, got)
	})

	t.Run("a stack without sniffers fails at once", func(t *testing.T) {
		s := NewTCPStack("", zerolog.Nop(), inject.Senders{}, NewHopEstimator())
		s.Cursors.Put(TCPFlowCursorKey(local, v4), cursor)

		_, ok := s.Wait(context.Background(), TCPFlowCursorKey(local, v4), time.Minute)

		assert.False(t, ok)
	})
}

func TestTCPFakeSender_SplitsByMSS(t *testing.T) {
	newSender := func(log *eventLog) *tcpFakeSender {
		return newTCPFakeSender(
			eventWriter{log: log},
			newStubConn("203.0.113.1"),
			8,
			50,
			false,
		)
	}
	pieces := func(events []event) (seqs []uint32, lens []int) {
		for _, e := range events {
			seqs = append(seqs, e.cursor.Seq)
			lens = append(lens, len(e.payload))
		}
		return seqs, lens
	}
	segment := make([]byte, 120)
	for i := range segment {
		segment[i] = byte(i)
	}

	t.Run("write", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log).write(
			segment, TCPFlowCursor{Seq: 2000, Ack: 5000})
		require.NoError(t, err)
		assert.Equal(t, 120, n)
		seqs, lens := pieces(log.events)
		assert.Equal(t, []uint32{2000, 2050, 2100}, seqs)
		assert.Equal(t, []int{50, 50, 20}, lens)
		var copied []byte
		for _, e := range log.events {
			copied = append(copied, e.payload...)
		}
		assert.Equal(t, segment, copied, "the pieces are the payload's bytes")
	})

	t.Run("writeChunks", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log).writeChunks(
			[][]byte{segment}, TCPFlowCursor{Seq: 1000, Ack: 5000})
		require.NoError(t, err)
		assert.Equal(t, 120, n)
		seqs, lens := pieces(log.events)
		assert.Equal(t, []uint32{1000, 1050, 1100}, seqs)
		assert.Equal(t, []int{50, 50, 20}, lens)
	})

	t.Run("short payloads are one packet", func(t *testing.T) {
		log := &eventLog{}
		_, err := newSender(log).write(
			segment[:50], TCPFlowCursor{Seq: 2000, Ack: 5000})
		require.NoError(t, err)
		assert.Len(t, log.events, 1)
	})
}

func TestTCPFakeSender_WriteChunks(t *testing.T) {
	chunks := [][]byte{
		bytes.Repeat([]byte{1}, 30),
		bytes.Repeat([]byte{2}, 10),
		bytes.Repeat([]byte{3}, 20),
	}
	newSender := func(log *eventLog, failAt int) *tcpFakeSender {
		var sent int
		return newTCPFakeSender(eventWriter{log: log, failAt: failAt, sent: &sent},
			newStubConn("203.0.113.1"), 8, fallbackMSS, false)
	}

	t.Run("chunks follow each other from cursor", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log, 0).writeChunks(
			chunks, TCPFlowCursor{Seq: 0xFFFFFFF0, Ack: 5000})
		require.NoError(t, err)
		assert.Equal(t, 60, n)
		require.Len(t, log.events, 3)
		for i, want := range []uint32{0xFFFFFFF0, 0x0E, 0x18} {
			assert.Equal(
				t,
				TCPFlowCursor{Seq: want, Ack: 5000},
				log.events[i].cursor,
				"chunk %d",
				i,
			)
			assert.Equal(t, chunks[i], log.events[i].payload, "chunk %d", i)
		}
	})

	t.Run("stops at the first failure", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log, 2).writeChunks(
			chunks, TCPFlowCursor{Seq: 1000, Ack: 5000})
		require.Error(t, err)
		assert.Equal(t, 30, n, "the bytes written before the failure")
		require.Len(t, log.events, 1, "no chunk after the failing one")
		assert.Equal(t, chunks[0], log.events[0].payload)
	})

	t.Run("no chunks", func(t *testing.T) {
		log := &eventLog{}
		n, err := newSender(log, 0).writeChunks(
			nil, TCPFlowCursor{Seq: 1000, Ack: 5000})
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Empty(t, log.events)
	})
}

func TestConnMSS(t *testing.T) {
	t.Run("fallback when it cannot be read", func(t *testing.T) {
		assert.Equal(t, fallbackMSS, connMSS(newStubConn("203.0.113.1")))
	})

	t.Run("real tcp connection", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = ln.Close() }()
		go func() {
			if c, err := ln.Accept(); err == nil {
				defer func() { _ = c.Close() }()
				time.Sleep(100 * time.Millisecond)
			}
		}()

		conn, err := net.Dial("tcp", ln.Addr().String())
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()

		mss := connMSS(conn)
		assert.Positive(t, mss)
		assert.NotEqual(t, fallbackMSS, mss, "read from the socket")
	})
}

func TestConnMSS_SegmentConn(t *testing.T) {
	tcs := []struct {
		name      string
		mss       int
		badMD5Sig bool
		wantConn  int
		wantFake  int
	}{
		{"reported mss", 1000, false, 1000, 1000},
		{"reported mss with md5 option", 1000, true, 1000, 1000 - inject.MD5SigOptionLen},
		{"no mss reported", 0, false, fallbackMSS, fallbackMSS},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			conn := &recordingSegmentConn{stubConn: newStubConn("203.0.113.1"), mss: tc.mss}
			assert.Equal(t, tc.wantConn, connMSS(conn))
			assert.Equal(t, tc.wantFake, fakeMSS(conn, tc.badMD5Sig))
		})
	}
}

func TestTCPFakeSender_BadMD5Sig(t *testing.T) {
	t.Run("every fake carries the option", func(t *testing.T) {
		events, _ := stutterRun(t, func(o *config.DesyncOptions) {
			o.TLSFakePreflight = 1
			o.TLSFakeStutter = 1
			o.TLSFakeBadMD5Sig = true
		})
		var fakes int
		for _, e := range events {
			if e.fake {
				fakes++
				assert.True(t, e.md5)
			}
		}
		assert.Positive(t, fakes)
	})

	t.Run("off by default", func(t *testing.T) {
		events, _ := stutterRun(t, func(o *config.DesyncOptions) { o.TLSFakeStutter = 1 })
		for _, e := range events {
			assert.False(t, e.md5)
		}
	})

	t.Run("each piece gets a new digest", func(t *testing.T) {
		log := &eventLog{}
		f := newTCPFakeSender(
			eventWriter{log: log},
			newStubConn("203.0.113.1"),
			8,
			minFakeMSS,
			true,
		)
		_, err := f.write(
			make([]byte, 2*minFakeMSS), TCPFlowCursor{Seq: 1, Ack: 2})
		require.NoError(t, err)
		require.Len(t, log.events, 2)
		require.NotNil(t, log.events[0].digest)
		require.NotNil(t, log.events[1].digest)
		assert.NotEqual(t, *log.events[0].digest, *log.events[1].digest)
	})

	t.Run("pieces leave room for the option", func(t *testing.T) {
		assert.Equal(t, fallbackMSS, fakeMSS(newStubConn("203.0.113.1"), false))
		assert.Equal(t, fallbackMSS-inject.MD5SigOptionLen,
			fakeMSS(newStubConn("203.0.113.1"), true))
	})
}
