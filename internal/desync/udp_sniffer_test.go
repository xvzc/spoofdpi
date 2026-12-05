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
	"github.com/xvzc/spoofdpi/internal/cache"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

// udpPacket returns the UDP packet a capture hands over when src, at
// port 443, sends one to dst, at port 50000, over IPv4 with TTL ttl, or
// over IPv6 with hop limit ttl.
func udpPacket(src, dst net.IP, ttl uint8) capture.UDPPacket {
	return capture.UDPPacket{
		Src:     src,
		Dst:     dst,
		SrcPort: 443,
		DstPort: 50000,
		TTLLeft: ttl,
	}
}

func TestUDPSniffer_LearnsHops(t *testing.T) {
	tcs := []struct {
		name     string
		server   string
		local    string
		ttl      uint8
		register bool
		wantOK   bool
		wantHops uint8
	}{
		{
			"public server, private local address",
			"203.0.113.1",
			"192.168.1.11",
			52,
			true,
			true,
			12,
		},
		{
			"public server, public local address",
			"203.0.113.1",
			"198.51.100.7",
			52,
			true,
			true,
			12,
		},
		{
			"private server on the local link",
			"192.168.1.20",
			"192.168.1.11",
			64,
			true,
			true,
			0,
		},
		{
			"unregistered server is ignored",
			"203.0.113.1",
			"192.168.1.11",
			52,
			false,
			false,
			0,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			us := &UDPSniffer{logger: zerolog.Nop(), hops: newTestHopEstimator()}
			server := net.ParseIP(tc.server)
			if tc.register {
				us.hops.Register(ProtoUDP, addrsOf(server))
			}

			us.handleUDP(
				context.Background(),
				udpPacket(server, net.ParseIP(tc.local), tc.ttl),
			)

			hops, ok := learnedHops(us.hops, ProtoUDP, server)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.wantHops, hops)
			_, ok = learnedHops(us.hops, ProtoTCP, server)
			assert.False(t, ok, "a UDP packet teaches the UDP hop count only")
		})
	}
}

func TestUDPSniffer_DoesNotReinsertEvictedServer(t *testing.T) {
	server := net.ParseIP("203.0.113.1")
	entries := evictOnGetCache{cache.NewLRUCache[HopKey, HopEntry](1, 16, nil)}
	us := &UDPSniffer{logger: zerolog.Nop(), hops: newHopEstimator(entries)}
	us.hops.Register(ProtoUDP, addrsOf(server))

	us.handleUDP(
		context.Background(),
		udpPacket(server, net.ParseIP("192.168.1.11"), 52),
	)

	assert.False(t, entries.Has(HopKey{Proto: ProtoUDP, IP: netutil.NewIPKey(server)}))
}

func TestUDPSniffer_LogsConnectionAddresses(t *testing.T) {
	server := net.ParseIP("203.0.113.1")
	var log bytes.Buffer
	us := &UDPSniffer{
		logger: zerolog.New(&log).Level(zerolog.TraceLevel),
		hops:   newTestHopEstimator(),
	}
	us.hops.Register(ProtoUDP, addrsOf(server))

	us.handleUDP(
		context.Background(),
		udpPacket(server, net.ParseIP("192.168.1.11"), 52),
	)

	entries := decodeLogs(t, &log)
	require.Len(t, entries, 1)
	assert.Equal(t, "ttl(udp) update", entries[0]["message"])
	assert.Equal(t, "203.0.113.1:443", entries[0]["src"])
	assert.Equal(t, "192.168.1.11:50000", entries[0]["dst"])
	assert.EqualValues(t, 12, entries[0]["nhops"])
}

// TestUDPSniffer_LogsFirstSampleOnly checks that the first sample is logged
// as an update even when it is 0 hops, since a registered entry holds
// hopsUnknown, which no sample equals, and that a later sample that leaves
// the hop count unchanged is not logged.
func TestUDPSniffer_LogsFirstSampleOnly(t *testing.T) {
	server := net.ParseIP("192.168.1.1")
	var log bytes.Buffer
	us := &UDPSniffer{
		logger: zerolog.New(&log).Level(zerolog.TraceLevel),
		hops:   newTestHopEstimator(),
	}
	var clock time.Duration
	us.hops.now = func() time.Duration { return clock }
	us.hops.Register(ProtoUDP, addrsOf(server))

	packet := udpPacket(server, net.ParseIP("192.168.1.11"), 64)
	us.handleUDP(context.Background(), packet)
	// Past the interval, so that the second packet is a sample too.
	clock += hopSampleInterval
	us.handleUDP(context.Background(), packet)
	e, _ := us.hops.entries.Get(HopKey{Proto: ProtoUDP, IP: netutil.NewIPKey(server)})
	require.Equal(t, uint8(2), e.count, "both packets are samples")

	entries := decodeLogs(t, &log)
	require.Len(t, entries, 1)
	assert.Equal(t, "ttl(udp) update", entries[0]["message"])
	assert.EqualValues(t, 0, entries[0]["minHops"])
}
