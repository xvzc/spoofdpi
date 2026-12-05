package desync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/cache"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

// synAck returns the SYN/ACK a capture hands over when server answers
// client with the sequence numbers seq and ack, over IPv4 with TTL ttl, or
// over IPv6 with hop limit ttl.
func synAck(server, client *net.TCPAddr, ttl uint8, seq, ack uint32) capture.SynAck {
	return capture.SynAck{
		Src:     server.IP,
		Dst:     client.IP,
		SrcPort: uint16(server.Port),
		DstPort: uint16(client.Port),
		Seq:     seq,
		Ack:     ack,
		TTLLeft: ttl,
	}
}

// newTestHopEstimator returns a HopEstimator small enough for tests.
func newTestHopEstimator() *HopEstimator {
	return newHopEstimator(cache.NewLRUCache[HopKey, HopEntry](1, 16, nil))
}

func newTestSniffer(cursors *TCPFlowCursorStore) *TCPSniffer {
	return &TCPSniffer{
		logger:  zerolog.Nop(),
		hops:    newTestHopEstimator(),
		cursors: cursors,
	}
}

func TestNextCursor(t *testing.T) {
	sa := capture.SynAck{Seq: 7000, Ack: 1001}
	assert.Equal(t, TCPFlowCursor{Seq: 1001, Ack: 7001}, nextCursor(sa))

	sa = capture.SynAck{Seq: 1<<32 - 1, Ack: 5}
	assert.Equal(t, TCPFlowCursor{Seq: 5, Ack: 0}, nextCursor(sa), "Ack wraps past 2^32")
}

func TestTCPSniffer_RecordsSynAck(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000}
	remote := &net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443}

	cursors := NewTCPFlowCursorStore(time.Minute)
	ts := newTestSniffer(cursors)
	ts.hops.Register(ProtoTCP, addrsOf(remote.IP))

	ts.handleSynAck(context.Background(), synAck(remote, local, 52, 7000, 1001))

	// The key Desync builds from the connection's addresses must match the
	// one the sniffer builds from the SYN/ACK.
	got, ok := cursors.Wait(
		context.Background(),
		TCPFlowCursorKey(local, remote),
		10*time.Millisecond,
	)
	require.True(t, ok)
	assert.Equal(t, TCPFlowCursor{Seq: 1001, Ack: 7001}, got)
}

func TestTCPSniffer_IgnoresUnregisteredServer(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000}
	remote := &net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443}

	cursors := NewTCPFlowCursorStore(time.Minute)
	ts := newTestSniffer(cursors)

	ts.handleSynAck(context.Background(), synAck(remote, local, 52, 7000, 1001))

	assert.Equal(t, 0, cursors.Len())
}

func TestTCPSniffer_DoesNotReinsertEvictedServer(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000}
	remote := &net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443}

	cursors := NewTCPFlowCursorStore(time.Minute)
	ts := newTestSniffer(cursors)
	entries := evictOnGetCache{cache.NewLRUCache[HopKey, HopEntry](1, 16, nil)}
	ts.hops = newHopEstimator(entries)
	ts.hops.Register(ProtoTCP, addrsOf(remote.IP))

	ts.handleSynAck(context.Background(), synAck(remote, local, 52, 7000, 1001))

	assert.False(t, entries.Has(HopKey{Proto: ProtoTCP, IP: netutil.NewIPKey(remote.IP)}))
	assert.Equal(t, 0, cursors.Len())
}

func TestTCPSniffer_LearnsFromIPv6SynAck(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("2001:db8::11"), Port: 50000}
	remote := &net.TCPAddr{IP: net.ParseIP("2001:db8:1::1"), Port: 443}

	cursors := NewTCPFlowCursorStore(time.Minute)
	ts := newTestSniffer(cursors)
	ts.hops.Register(ProtoTCP, addrsOf(remote.IP))

	ts.handleSynAck(context.Background(), synAck(remote, local, 52, 7000, 1001))

	hops, ok := learnedHops(ts.hops, ProtoTCP, remote.IP)
	require.True(t, ok)
	assert.Equal(t, uint8(12), hops, "hop limit 52 is 12 hops from 64")
	got, ok := cursors.Wait(
		context.Background(),
		TCPFlowCursorKey(local, remote),
		10*time.Millisecond,
	)
	require.True(t, ok)
	assert.Equal(t, TCPFlowCursor{Seq: 1001, Ack: 7001}, got)
}

// learnedHops returns the hop count s learned for ip over p, and whether
// it learned one.
func learnedHops(s *HopEstimator, p Proto, ip net.IP) (uint8, bool) {
	e, ok := s.entries.Get(HopKey{Proto: p, IP: netutil.NewIPKey(ip)})
	if !ok || !e.Learned() {
		return 0, false
	}
	return e.Hops, true
}

func TestTCPSniffer_LearnsHops(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000}
	remote := &net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443}

	ts := newTestSniffer(nil)
	ts.hops.Register(ProtoTCP, addrsOf(remote.IP))
	ts.handleSynAck(context.Background(), synAck(remote, local, 52, 7000, 1001))

	hops, ok := learnedHops(ts.hops, ProtoTCP, remote.IP)
	assert.True(t, ok)
	assert.Equal(t, uint8(12), hops)
	_, ok = learnedHops(ts.hops, ProtoUDP, remote.IP)
	assert.False(t, ok, "a SYN/ACK teaches the TCP hop count only")
}

func TestTCPSniffer_LearnsFromPrivateServer(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000}
	remote := &net.TCPAddr{IP: net.ParseIP("192.168.1.20"), Port: 443}

	cursors := NewTCPFlowCursorStore(time.Minute)
	ts := newTestSniffer(cursors)
	ts.hops.Register(ProtoTCP, addrsOf(remote.IP))

	// A server on the local link: its TTL arrives unchanged.
	ts.handleSynAck(context.Background(), synAck(remote, local, 64, 7000, 1001))

	hops, ok := learnedHops(ts.hops, ProtoTCP, remote.IP)
	assert.True(t, ok)
	assert.Equal(t, uint8(0), hops)

	got, ok := cursors.Wait(
		context.Background(),
		TCPFlowCursorKey(local, remote),
		10*time.Millisecond,
	)
	require.True(t, ok)
	assert.Equal(t, TCPFlowCursor{Seq: 1001, Ack: 7001}, got)
}

// sniffLogs returns the entries that handling the SYN/ACKs with ts logged,
// after it replaced its logger with one that records them.
func sniffLogs(
	t *testing.T,
	ts *TCPSniffer,
	sas ...capture.SynAck,
) []map[string]any {
	t.Helper()

	var log bytes.Buffer
	ts.logger = zerolog.New(&log).Level(zerolog.TraceLevel)
	for _, sa := range sas {
		ts.handleSynAck(context.Background(), sa)
	}
	return decodeLogs(t, &log)
}

func decodeLogs(t *testing.T, log *bytes.Buffer) []map[string]any {
	t.Helper()

	var entries []map[string]any
	lines := bufio.NewScanner(bytes.NewReader(log.Bytes()))
	for lines.Scan() {
		var entry map[string]any
		require.NoError(t, json.Unmarshal(lines.Bytes(), &entry))
		entries = append(entries, entry)
	}
	require.NoError(t, lines.Err())
	return entries
}

func TestTCPSniffer_LogsConnectionAddresses(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 54321}
	remote := &net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443}

	ts := newTestSniffer(nil)
	ts.hops.Register(ProtoTCP, addrsOf(remote.IP))
	reply := synAck(remote, local, 52, 7000, 1001)

	entries := sniffLogs(t, ts, reply, reply)

	require.Len(t, entries, 2)
	assert.Equal(t, "ttl(tcp) update", entries[0]["message"])
	assert.Equal(t, "203.0.113.1:443", entries[0]["src"])
	assert.Equal(t, "192.168.1.11:54321", entries[0]["dst"])
	assert.EqualValues(t, 12, entries[0]["nhops"])
	assert.EqualValues(t, 52, entries[0]["ttlLeft"])

	assert.Equal(t, "ttl(tcp) unchanged", entries[1]["message"])
	assert.Equal(t, "192.168.1.11:54321", entries[1]["dst"])
}

// TestTCPSniffer_LogsFirstSampleAsUpdate checks that the first sample is
// an update even when it is 0 hops: a registered entry holds hopsUnknown,
// which no sample equals.
func TestTCPSniffer_LogsFirstSampleAsUpdate(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 54321}
	remote := &net.TCPAddr{IP: net.ParseIP("192.168.1.1"), Port: 443}

	ts := newTestSniffer(nil)
	ts.hops.Register(ProtoTCP, addrsOf(remote.IP))
	reply := synAck(remote, local, 64, 7000, 1001)

	entries := sniffLogs(t, ts, reply, reply)

	require.Len(t, entries, 2)
	assert.Equal(t, "ttl(tcp) update", entries[0]["message"])
	assert.EqualValues(t, 0, entries[0]["minHops"])
	assert.Equal(t, "ttl(tcp) unchanged", entries[1]["message"])
}

func TestTCPSniffer_LogsIgnoredSynAck(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.168.1.11"), Port: 54321}
	remote := &net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443}

	entries := sniffLogs(
		t, newTestSniffer(nil), synAck(remote, local, 52, 7000, 1001),
	)

	require.Len(t, entries, 1)
	assert.Equal(t, "ttl(tcp) ignored, destination not registered", entries[0]["message"])
	assert.Equal(t, "203.0.113.1:443", entries[0]["src"])
	assert.Equal(t, "192.168.1.11:54321", entries[0]["dst"])
}

func TestTCPSniffer_Captures(t *testing.T) {
	tcs := []struct {
		name string
		fams netutil.FamilySet
		ip   net.IP
		want bool
	}{
		{"ipv4 captured", ipv4Only, net.ParseIP("203.0.113.1"), true},
		{"ipv4-mapped is ipv4", ipv4Only, net.ParseIP("::ffff:203.0.113.1"), true},
		{"ipv6 not captured", ipv4Only, net.ParseIP("2001:db8::1"), false},
		{"ipv6 captured", ipv6Only, net.ParseIP("2001:db8::1"), true},
		{"ipv4 not captured", ipv6Only, net.ParseIP("203.0.113.1"), false},
		{"both", bothFams, net.ParseIP("2001:db8::1"), true},
		{"none", 0, net.ParseIP("203.0.113.1"), false},
		{"invalid address", bothFams, net.IP{1, 2, 3}, false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			sn := &TCPSniffer{fams: tc.fams}
			assert.Equal(t, tc.want, sn.Captures(tc.ip))
		})
	}
}
