package desync

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// TCPFlowCursor is the position of the local host's next segment in a TCP
// flow. Seq is what RFC 793 calls SND.NXT and Ack is RCV.NXT.
type TCPFlowCursor struct {
	Seq uint32
	Ack uint32
}

// Advance returns the cursor after n bytes are sent from c: a segment
// takes as many sequence numbers as it carries bytes, and the uint32 sum
// wraps as TCP sequence numbers do (mod 2^32).
func (c TCPFlowCursor) Advance(n int) TCPFlowCursor {
	return TCPFlowCursor{Seq: c.Seq + uint32(n), Ack: c.Ack}
}

// Offset returns c with seq added to Seq and ack added to Ack, as fake
// packets are placed relative to the real flow. The uint32 conversion of a
// negative offset wraps, which is what we want (mod 2^32).
func (c TCPFlowCursor) Offset(seq, ack int64) TCPFlowCursor {
	return TCPFlowCursor{Seq: c.Seq + uint32(seq), Ack: c.Ack + uint32(ack)}
}

type tcpFlowCursorEntry struct {
	cursor    TCPFlowCursor
	filled    bool
	ready     chan struct{} // closed once cursor is filled
	expiresAt time.Time
}

// TCPFlowCursorStore records, per TCP connection, the cursor that places
// crafted packets in the flow.
//
// The sniffer and the sender race: the sender may ask for a connection
// before the sniffer goroutine has learned its cursor. Wait handles both
// orders by parking on a per-connection channel that Put closes.
type TCPFlowCursorStore struct {
	mu        sync.Mutex
	entries   map[netutil.NATKey]*tcpFlowCursorEntry
	ttl       time.Duration
	nextSweep time.Time
}

// NewTCPFlowCursorStore creates a TCPFlowCursorStore whose entries expire after ttl
// if they are never consumed by Wait.
func NewTCPFlowCursorStore(ttl time.Duration) *TCPFlowCursorStore {
	return &TCPFlowCursorStore{
		entries: make(map[netutil.NATKey]*tcpFlowCursorEntry),
		ttl:     ttl,
	}
}

// randomCursor returns a random cursor, for a connection whose cursor was not
// learned.
func randomCursor() TCPFlowCursor {
	return TCPFlowCursor{Seq: rand.Uint32(), Ack: rand.Uint32()}
}

// TCPFlowCursorKey builds the key for a connection from the local host's view.
func TCPFlowCursorKey(local, remote *net.TCPAddr) netutil.NATKey {
	return netutil.NewNATKey(local.IP, local.Port, remote.IP, remote.Port)
}

// Put records cursor for the connection key, which is built as
// TCPFlowCursorKey does, and wakes up any pending Wait for it.
func (t *TCPFlowCursorStore) Put(key netutil.NATKey, cursor TCPFlowCursor) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	t.sweepLocked(now)

	e := t.entries[key]
	if e == nil {
		e = &tcpFlowCursorEntry{ready: make(chan struct{})}
		t.entries[key] = e
	}

	e.cursor = cursor
	e.expiresAt = now.Add(t.ttl)
	if !e.filled {
		e.filled = true
		close(e.ready)
	}
}

// Wait returns the cursor recorded for key, waiting up to timeout for Put if
// it is not recorded yet. The entry is removed once returned.
// ok is false if nothing was recorded in time or ctx was canceled.
func (t *TCPFlowCursorStore) Wait(
	ctx context.Context,
	key netutil.NATKey,
	timeout time.Duration,
) (cursor TCPFlowCursor, ok bool) {
	t.mu.Lock()
	now := time.Now()
	t.sweepLocked(now)

	e := t.entries[key]
	if e == nil {
		// Keep the placeholder alive for the whole wait, so a sweep cannot
		// drop it while this call is parked on its channel.
		e = &tcpFlowCursorEntry{
			ready:     make(chan struct{}),
			expiresAt: now.Add(timeout + t.ttl),
		}
		t.entries[key] = e
	}

	if e.filled {
		cursor = e.cursor
		delete(t.entries, key)
		t.mu.Unlock()
		return cursor, true
	}
	t.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-e.ready:
	case <-timer.C:
	case <-ctx.Done():
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.entries[key] == e {
		delete(t.entries, key)
	}
	if !e.filled {
		return TCPFlowCursor{}, false
	}

	return e.cursor, true
}

// Len returns the number of tracked connections.
func (t *TCPFlowCursorStore) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()

	return len(t.entries)
}

// sweepLocked drops expired entries, at most once per ttl.
func (t *TCPFlowCursorStore) sweepLocked(now time.Time) {
	if now.Before(t.nextSweep) {
		return
	}
	t.nextSweep = now.Add(t.ttl)

	for k, e := range t.entries {
		if now.After(e.expiresAt) {
			delete(t.entries, k)
		}
	}
}
