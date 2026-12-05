package desync

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// testAddrs returns the local and remote addresses of a test connection.
func testAddrs(localPort int) [2]*net.TCPAddr {
	return [2]*net.TCPAddr{
		{IP: net.ParseIP("192.168.1.11"), Port: localPort},
		{IP: net.ParseIP("203.0.113.1"), Port: 443},
	}
}

func TestTCPFlowCursorStore_PutThenWait(t *testing.T) {
	tr := NewTCPFlowCursorStore(time.Minute)
	addrs := testAddrs(50000)
	key := TCPFlowCursorKey(addrs[0], addrs[1])

	want := TCPFlowCursor{Seq: 100, Ack: 200}
	tr.Put(key, want)

	got, ok := tr.Wait(context.Background(), key, time.Second)
	assert.True(t, ok)
	assert.Equal(t, want, got)
	assert.Equal(t, 0, tr.Len(), "entry is removed once consumed")

	_, ok = tr.Wait(context.Background(), key, 10*time.Millisecond)
	assert.False(t, ok, "entry is consumed only once")
}

func TestTCPFlowCursorStore_WaitThenPut(t *testing.T) {
	tr := NewTCPFlowCursorStore(time.Minute)
	addrs := testAddrs(50000)
	key := TCPFlowCursorKey(addrs[0], addrs[1])

	type result struct {
		cursor TCPFlowCursor
		ok     bool
	}
	done := make(chan result, 1)
	go func() {
		cursor, ok := tr.Wait(context.Background(), key, 5*time.Second)
		done <- result{cursor, ok}
	}()

	// Let Wait park before Put.
	assert.Eventually(
		t,
		func() bool { return tr.Len() == 1 },
		time.Second,
		time.Millisecond,
	)

	start := time.Now()
	want := TCPFlowCursor{Seq: 1, Ack: 2}
	tr.Put(key, want)

	select {
	case r := <-done:
		assert.True(t, r.ok)
		assert.Equal(t, want, r.cursor)
		assert.Less(
			t,
			time.Since(start),
			time.Second,
			"Put wakes Wait up without waiting for the timeout",
		)
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return after Put")
	}
	assert.Equal(t, 0, tr.Len())
}

func TestTCPFlowCursorStore_WaitTimeout(t *testing.T) {
	tr := NewTCPFlowCursorStore(time.Minute)
	addrs := testAddrs(50000)

	_, ok := tr.Wait(
		context.Background(),
		TCPFlowCursorKey(addrs[0], addrs[1]),
		10*time.Millisecond,
	)
	assert.False(t, ok)
	assert.Equal(t, 0, tr.Len(), "placeholder is removed on timeout")
}

func TestTCPFlowCursorStore_WaitCanceled(t *testing.T) {
	tr := NewTCPFlowCursorStore(time.Minute)
	addrs := testAddrs(50000)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	_, ok := tr.Wait(ctx, TCPFlowCursorKey(addrs[0], addrs[1]), 5*time.Second)
	assert.False(t, ok)
	assert.Less(t, time.Since(start), time.Second)
	assert.Equal(t, 0, tr.Len())
}

func TestTCPFlowCursorStore_KeysAreDistinctPerConnection(t *testing.T) {
	tr := NewTCPFlowCursorStore(time.Minute)
	a := testAddrs(50000)
	b := testAddrs(50001)

	tr.Put(TCPFlowCursorKey(a[0], a[1]), TCPFlowCursor{Seq: 1})
	tr.Put(TCPFlowCursorKey(b[0], b[1]), TCPFlowCursor{Seq: 2})

	cursorA, okA := tr.Wait(
		context.Background(),
		TCPFlowCursorKey(a[0], a[1]),
		time.Second,
	)
	cursorB, okB := tr.Wait(
		context.Background(),
		TCPFlowCursorKey(b[0], b[1]),
		time.Second,
	)
	assert.True(t, okA)
	assert.True(t, okB)
	assert.Equal(t, uint32(1), cursorA.Seq)
	assert.Equal(t, uint32(2), cursorB.Seq)
}

func TestTCPFlowCursorStore_KeyIgnoresIPv4Form(t *testing.T) {
	local4 := &net.TCPAddr{IP: net.IPv4(192, 168, 1, 11).To4(), Port: 50000}
	local16 := &net.TCPAddr{IP: net.IPv4(192, 168, 1, 11), Port: 50000}
	remote := &net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443}

	assert.Equal(t, TCPFlowCursorKey(local4, remote), TCPFlowCursorKey(local16, remote))
}

func TestTCPFlowCursorStore_ExpiresUnconsumedEntries(t *testing.T) {
	tr := NewTCPFlowCursorStore(10 * time.Millisecond)
	a := testAddrs(50000)
	b := testAddrs(50001)

	tr.Put(TCPFlowCursorKey(a[0], a[1]), TCPFlowCursor{Seq: 1})
	time.Sleep(30 * time.Millisecond)

	// Any later call sweeps expired entries.
	tr.Put(TCPFlowCursorKey(b[0], b[1]), TCPFlowCursor{Seq: 2})
	assert.Equal(t, 1, tr.Len())

	_, ok := tr.Wait(
		context.Background(),
		TCPFlowCursorKey(a[0], a[1]),
		10*time.Millisecond,
	)
	assert.False(t, ok)
}

func TestTCPFlowCursorStore_WaitSurvivesSweepWithShortTTL(t *testing.T) {
	// ttl is shorter than the wait: the placeholder must not be swept away
	// while Wait is parked, or the later Put would wake nobody.
	tr := NewTCPFlowCursorStore(5 * time.Millisecond)
	a := testAddrs(50000)
	b := testAddrs(50001)
	key := TCPFlowCursorKey(a[0], a[1])

	done := make(chan bool, 1)
	go func() {
		_, ok := tr.Wait(context.Background(), key, 2*time.Second)
		done <- ok
	}()
	assert.Eventually(
		t,
		func() bool { return tr.Len() == 1 },
		time.Second,
		time.Millisecond,
	)

	// Let ttl pass, then trigger a sweep through another key.
	time.Sleep(20 * time.Millisecond)
	tr.Put(TCPFlowCursorKey(b[0], b[1]), TCPFlowCursor{Seq: 9})
	tr.Put(TCPFlowCursorKey(a[0], a[1]), TCPFlowCursor{Seq: 1})

	select {
	case ok := <-done:
		assert.True(t, ok)
	case <-time.After(3 * time.Second):
		t.Fatal("Wait did not return")
	}
}

func TestTCPFlowCursor_Offset(t *testing.T) {
	tcs := []struct {
		name     string
		seq, ack int64
		real     TCPFlowCursor
		want     TCPFlowCursor
	}{
		{
			"offset 0 keeps the real numbers",
			0,
			0,
			TCPFlowCursor{Seq: 5000, Ack: 7000},
			TCPFlowCursor{Seq: 5000, Ack: 7000},
		},
		{
			"negative offsets",
			-10000,
			-1000,
			TCPFlowCursor{Seq: 20000, Ack: 30000},
			TCPFlowCursor{Seq: 10000, Ack: 29000},
		},
		{
			"negative offset wraps",
			-10000,
			0,
			TCPFlowCursor{Seq: 5000, Ack: 1},
			TCPFlowCursor{Seq: 1<<32 - 5000, Ack: 1},
		},
		{
			"positive offset",
			66000,
			66000,
			TCPFlowCursor{Seq: 5000, Ack: 5000},
			TCPFlowCursor{Seq: 71000, Ack: 71000},
		},
		{
			"positive offset wraps",
			1 << 31,
			0,
			TCPFlowCursor{Seq: 1 << 31, Ack: 1},
			TCPFlowCursor{Seq: 0, Ack: 1},
		},
		{
			"largest offsets",
			1<<32 - 1,
			-(1<<32 - 1),
			TCPFlowCursor{Seq: 5, Ack: 5},
			TCPFlowCursor{Seq: 4, Ack: 6},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.real.Offset(tc.seq, tc.ack))
		})
	}
}

func TestTCPFlowCursor_Advance(t *testing.T) {
	c := TCPFlowCursor{Seq: 1000, Ack: 7000}
	assert.Equal(t, TCPFlowCursor{Seq: 1517, Ack: 7000}, c.Advance(517))
	assert.Equal(t, c, c.Advance(0))

	c = TCPFlowCursor{Seq: 1<<32 - 10, Ack: 7000}
	assert.Equal(
		t,
		TCPFlowCursor{Seq: 5, Ack: 7000},
		c.Advance(15),
		"Seq wraps past 2^32",
	)
}
