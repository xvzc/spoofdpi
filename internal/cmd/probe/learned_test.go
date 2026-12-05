package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLearner_Await(t *testing.T) {
	src := newFakeSource(t)
	l := synAckLearner(src, testServer.Addr())
	defer l.Close()

	other := netip.MustParseAddrPort("203.0.113.99:443")
	src.frames <- synAck(t, other, 40001, 50)                                     // another server
	src.frames <- synAck(t, netip.AddrPortFrom(testServer.Addr(), 80), 40001, 51) // another port
	src.frames <- synAck(t, testServer, 40002, 52)                                // another connection
	src.frames <- frame(t, testServer, localIP, 40001, 53, true, false)           // a SYN
	src.frames <- frame(t, testServer, localIP, 40001, 53, false, true)           // an ACK
	go func() {
		time.Sleep(50 * time.Millisecond)
		src.frames <- synAck(t, testServer, 40001, 54)
	}()

	got, ok := l.await(context.Background(), testServer, 40001, 2*time.Second)
	require.True(t, ok)
	assert.Equal(
		t,
		observation{src: testServer, dstPort: 40001, ttlLeft: 54, hops: 10},
		got,
	)
}

func TestLearner_AwaitTimesOut(t *testing.T) {
	src := newFakeSource(t)
	l := synAckLearner(src, testServer.Addr())
	defer l.Close()

	src.frames <- synAck(t, testServer, 40002, 52)
	start := time.Now()
	_, ok := l.await(context.Background(), testServer, 40001, 100*time.Millisecond)
	assert.False(t, ok)
	assert.GreaterOrEqual(t, time.Since(start), 100*time.Millisecond)
}

func TestLearner_AwaitCancel(t *testing.T) {
	l := synAckLearner(newFakeSource(t), testServer.Addr())
	defer l.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, ok := l.await(ctx, testServer, 40001, time.Minute)
	assert.False(t, ok)
}

func TestLearner_IgnoresIPv6(t *testing.T) {
	v6 := netip.MustParseAddrPort("[2001:db8::10]:443")
	src := newFakeSource(t)
	l := synAckLearner(src, v6.Addr())
	defer l.Close()

	src.frames <- frame(t, v6, net.ParseIP("2001:db8::1"), 40001, 54, true, true)
	_, ok := l.await(context.Background(), v6, 40001, 100*time.Millisecond)
	assert.False(t, ok)
	assert.Zero(t, l.mark())
}

func TestLearner_IgnoresUnprobedServers(t *testing.T) {
	src := newFakeSource(t)
	l := synAckLearner(src, testServer.Addr())
	defer l.Close()

	other := netip.MustParseAddrPort("203.0.113.99:443")
	src.frames <- synAck(t, other, 40001, 54)
	_, ok := l.await(context.Background(), other, 40001, 100*time.Millisecond)
	assert.False(t, ok)
	assert.Zero(t, l.mark())
}

func TestLearner_UDP(t *testing.T) {
	src := newFakeSource(t)
	l := newLearner(src, parseUDP, []netip.Addr{testServer.Addr()})
	defer l.Close()

	src.frames <- synAck(t, testServer, 40001, 50) // not UDP
	src.frames <- udpFrame(t, testServer, 40001, 52)
	got, ok := l.await(context.Background(), testServer, 40001, 2*time.Second)
	require.True(t, ok)
	assert.Equal(
		t,
		observation{src: testServer, dstPort: 40001, ttlLeft: 52, hops: 12},
		got,
	)
	assert.Equal(t, 1, l.mark(), "the SYN/ACK is not kept")
}

func TestLearner_HopsSince(t *testing.T) {
	src := newFakeSource(t)
	l := synAckLearner(src, testServer.Addr(), netip.MustParseAddr("203.0.113.99"))
	defer l.Close()

	src.frames <- synAck(t, testServer, 40001, 40) // before the mark
	_, ok := l.await(context.Background(), testServer, 40001, time.Second)
	require.True(t, ok)

	mark := l.mark()
	for i, ttl := range []uint8{52, 54, 52, 53} {
		src.frames <- synAck(t, testServer, uint16(40010+i), ttl)
	}
	src.frames <- synAck(t, netip.MustParseAddrPort("203.0.113.99:443"), 40020, 30)
	_, ok = l.await(
		context.Background(),
		netip.MustParseAddrPort("203.0.113.99:443"),
		40020,
		time.Second,
	)
	require.True(t, ok)

	assert.Equal(t, []uint8{10, 11, 12}, l.hopsSince(mark, testServer))
	assert.Nil(t, l.hopsSince(mark, netip.MustParseAddrPort("203.0.113.98:443")))
}

func TestLearner_ReadErrorStops(t *testing.T) {
	src := newFakeSource(t)
	l := synAckLearner(src)
	defer l.Close()

	src.readErr <- errors.New("device gone")
	assert.Eventually(
		t,
		func() bool { return l.err() != nil },
		5*time.Second,
		5*time.Millisecond,
	)
	assert.EqualError(t, l.err(), "capture stopped: device gone")
}

func TestLearner_CloseAfterReaderStops(t *testing.T) {
	src := newFakeSource(t)
	l := synAckLearner(src)

	done := make(chan struct{})
	go func() { l.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	assert.True(t, src.closed.Load())
}
