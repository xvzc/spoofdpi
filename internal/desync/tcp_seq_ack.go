package desync

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// SeqAck holds the sequence and acknowledgment numbers the local host uses
// for its next segment on a TCP connection.
type SeqAck struct {
	Seq uint32
	Ack uint32
}

type seqAckEntry struct {
	seqAck    SeqAck
	filled    bool
	ready     chan struct{} // closed once seqAck is filled
	expiresAt time.Time
}

// TCPSeqAckStore records, per TCP connection, the sequence numbers learned
// from the server's SYN/ACK, so that crafted packets can carry the
// connection's real sequence numbers.
//
// The sniffer and the sender race: the sender may ask for a connection
// before the sniffer goroutine has processed its SYN/ACK. Wait handles both
// orders by parking on a per-connection channel that Put closes.
type TCPSeqAckStore struct {
	mu        sync.Mutex
	entries   map[netutil.NATKey]*seqAckEntry
	ttl       time.Duration
	nextSweep time.Time
}

// NewTCPSeqAckStore creates a TCPSeqAckStore whose entries expire after ttl
// if they are never consumed by Wait.
func NewTCPSeqAckStore(ttl time.Duration) *TCPSeqAckStore {
	return &TCPSeqAckStore{
		entries: make(map[netutil.NATKey]*seqAckEntry),
		ttl:     ttl,
	}
}

// randomSeqAck returns random sequence numbers, for a connection whose
// SYN/ACK was not learned.
func randomSeqAck() SeqAck {
	return SeqAck{Seq: rand.Uint32(), Ack: rand.Uint32()}
}

// SeqAckKey builds the key for a connection from the local host's view.
func SeqAckKey(local, remote *net.TCPAddr) netutil.NATKey {
	return netutil.NewNATKey(local.IP, local.Port, remote.IP, remote.Port)
}

// Put records seqAck for the connection identified by key and wakes up any
// pending Wait for it.
func (t *TCPSeqAckStore) Put(key netutil.NATKey, seqAck SeqAck) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	t.sweepLocked(now)

	e := t.entries[key]
	if e == nil {
		e = &seqAckEntry{ready: make(chan struct{})}
		t.entries[key] = e
	}

	e.seqAck = seqAck
	e.expiresAt = now.Add(t.ttl)
	if !e.filled {
		e.filled = true
		close(e.ready)
	}
}

// Wait returns the sequence numbers recorded for key, waiting up to timeout
// for Put if they are not recorded yet. The entry is removed once returned.
// ok is false if nothing was recorded in time or ctx was canceled.
func (t *TCPSeqAckStore) Wait(
	ctx context.Context,
	key netutil.NATKey,
	timeout time.Duration,
) (seqAck SeqAck, ok bool) {
	t.mu.Lock()
	now := time.Now()
	t.sweepLocked(now)

	e := t.entries[key]
	if e == nil {
		// Keep the placeholder alive for the whole wait, so a sweep cannot
		// drop it while this call is parked on its channel.
		e = &seqAckEntry{ready: make(chan struct{}), expiresAt: now.Add(timeout + t.ttl)}
		t.entries[key] = e
	}

	if e.filled {
		seqAck = e.seqAck
		delete(t.entries, key)
		t.mu.Unlock()
		return seqAck, true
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
		return SeqAck{}, false
	}

	return e.seqAck, true
}

// Len returns the number of tracked connections.
func (t *TCPSeqAckStore) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()

	return len(t.entries)
}

// sweepLocked drops expired entries, at most once per ttl.
func (t *TCPSeqAckStore) sweepLocked(now time.Time) {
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
