package desync

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/cache"
	"github.com/xvzc/spoofdpi/internal/logging"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/packetio/capture"
)

func TestSniffer_StartCapturing(t *testing.T) {
	tcs := []struct {
		name  string
		kind  string
		start func(l liveCapture) error
	}{
		{
			"tcp", "tcp",
			func(l liveCapture) error {
				return NewTCPSniffer(
					"", zerolog.Nop(), ipv4Only, newTestHopEstimator(), nil,
				).StartCapturing(l)
			},
		},
		{
			"udp", "udp",
			func(l liveCapture) error {
				return NewUDPSniffer(
					"", zerolog.Nop(), ipv4Only, newTestHopEstimator(),
				).StartCapturing(l)
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name+" starts its capture with its families", func(t *testing.T) {
			l := &fakeLive{}
			require.NoError(t, tc.start(l))
			assert.Equal(t, []netutil.FamilySet{ipv4Only}, l.starts)
			assert.Equal(t, []string{tc.kind}, l.kinds)
		})

		t.Run(tc.name+" returns the error of the start", func(t *testing.T) {
			l := &fakeLive{startErrs: []error{errUnsupportedLink}}
			err := tc.start(l)
			assert.Same(t, errUnsupportedLink, err)
			assert.False(t, l.started())
			assert.False(t, l.closed, "the caller closes the capture")
		})
	}
}

// evictOnGetCache deletes each key right after returning it, as if LRU
// eviction ran between a store's lookup and its write.
type evictOnGetCache struct {
	cache.Cache[HopKey, HopEntry]
}

func (c evictOnGetCache) Get(key HopKey) (HopEntry, bool) {
	e, ok := c.Cache.Get(key)
	c.Delete(key)
	return e, ok
}

// ttlBeforeOffsetChange is the TTL formula before hop-count-offset applied
// to every hop count and replaced the fixed minus 1: Offset added to a
// learned hop count only, the result clamped to [Min, Max] and to at least
// 2, minus 1.
func ttlBeforeOffsetChange(p HopPolicy, est HopEstimate) uint8 {
	hops := int(p.Default)
	if est.Learned() {
		hops = int(est.Hops) + int(p.Offset)
	}
	upper := int(p.Max)
	if upper == 0 {
		upper = 255
	}
	hops = min(max(hops, int(p.Min)), upper)
	hops = min(max(hops, 2), 255)
	return uint8(hops - 1)
}

// learned returns the estimate of a hop count learned over the protocol it
// is looked up for.
func learned(hops uint8) HopEstimate {
	return HopEstimate{Hops: hops, Source: HopSourceLearned}
}

// traceIDLogger returns a logger that records the trace ID of each event's
// context, as the application's logger does, in logs.
func traceIDLogger(logs io.Writer) zerolog.Logger {
	return zerolog.New(logs).Level(zerolog.TraceLevel).Hook(
		zerolog.HookFunc(func(e *zerolog.Event, _ zerolog.Level, _ string) {
			id, _ := logging.TraceIDFromContext(e.GetCtx())
			e.Str("trace_id", id)
		}),
	)
}

func TestSniffer_CaptureLogsCarryRunID(t *testing.T) {
	const runID = "0123456789abcdef"
	server := net.ParseIP("203.0.113.1")
	client := net.ParseIP("192.168.1.11")
	hops := newTestHopEstimator()

	tcs := []struct {
		name  string
		proto Proto
		// logs is how many of the two packets log.
		logs int
		// start starts a sniffer that logs to logger on l, and returns a func
		// that hands it a packet as l would.
		start func(logger zerolog.Logger, l *fakeLive) func()
	}{
		{
			"tcp", ProtoTCP, 2,
			func(logger zerolog.Logger, l *fakeLive) func() {
				sn := NewTCPSniffer(runID, logger, ipv4Only, hops, nil)
				require.NoError(t, sn.StartCapturing(l))
				return func() {
					l.synAck(capture.SynAck{
						Src: server, Dst: client, SrcPort: 443, DstPort: 54321,
						Seq: 7000, Ack: 1001, TTLLeft: 52,
					})
				}
			},
		},
		{
			"udp", ProtoUDP, 1,
			func(logger zerolog.Logger, l *fakeLive) func() {
				sn := NewUDPSniffer(runID, logger, ipv4Only, hops)
				require.NoError(t, sn.StartCapturing(l))
				return func() {
					l.udp(capture.UDPPacket{
						Src: server, Dst: client, SrcPort: 443, DstPort: 50000,
						TTLLeft: 52,
					})
				}
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			hops.Register(tc.proto, addrsOf(server))
			var logs bytes.Buffer
			deliver := tc.start(traceIDLogger(&logs), &fakeLive{})

			// Two packets: neither gets an ID of its own.
			deliver()
			deliver()

			assert.Equal(t, tc.logs, strings.Count(logs.String(), `"trace_id"`))
			assert.Equal(t, tc.logs, strings.Count(logs.String(), `"trace_id":"`+runID+`"`))
		})
	}
}
