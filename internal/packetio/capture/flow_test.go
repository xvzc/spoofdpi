package capture

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	flowServer = &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443}
	flowLocal  = &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 40001}
)

// flowKey is the key of the connection from flowLocal to flowServer.
var flowKey = FlowKey{
	Server:    netip.MustParseAddrPort(flowServer.String()),
	LocalPort: uint16(flowLocal.Port),
}

// flowFrame builds an Ethernet frame of a segment from src to dst with the
// ACK flag, seq and ack, and payload bytes of data.
func flowFrame(
	t *testing.T,
	src, dst *net.TCPAddr,
	seq, ack uint32,
	payload int,
	options ...layers.TCPOption,
) []byte {
	t.Helper()
	return segmentFrame(t, layers.LinkTypeEthernet, src, dst, &layers.TCP{
		Seq: seq, Ack: ack, ACK: true, Window: 65535, Options: options,
	}, make([]byte, payload), false)
}

// sackOption is a SACK option of the block [left, right).
func sackOption(left, right uint32) []layers.TCPOption {
	data := binary.BigEndian.AppendUint32(nil, left)
	data = binary.BigEndian.AppendUint32(data, right)
	return []layers.TCPOption{
		{OptionType: layers.TCPOptionKindNop, OptionLength: 1},
		{OptionType: layers.TCPOptionKindNop, OptionLength: 1},
		{OptionType: layers.TCPOptionKindSACK, OptionLength: 10, OptionData: data},
	}
}

func TestFlowWatch(t *testing.T) {
	other := &net.TCPAddr{IP: flowLocal.IP, Port: 40002}
	h := &fakeHandle{
		lt:    layers.LinkTypeEthernet,
		start: make(chan struct{}),
		packets: [][]byte{
			flowFrame(t, other, flowServer, 1, 0, 0),
			flowFrame(t, flowLocal, flowServer, 100, 0, 10),
			flowFrame(t, flowServer, flowLocal, 0, 100, 0, sackOption(110, 111)...),
		},
	}
	w := NewFlowWatch(h)
	defer w.Close()

	untrack := w.Track(flowKey)
	close(h.start)

	var got []FlowSegment
	ok := w.Await(
		context.Background(),
		flowKey,
		5*time.Second,
		func(segs []FlowSegment) bool {
			if len(segs) < 2 {
				return false
			}
			got = segs
			return true
		},
	)
	require.True(t, ok)
	require.Len(t, got, 2, "the other connection is not kept")
	assert.True(t, got[0].Out)
	assert.Equal(t, uint8(7), got[0].TTL)
	assert.Equal(t, 10, got[0].PayloadLen)
	assert.False(t, got[1].Out)
	assert.Equal(t, [][2]uint32{{110, 111}}, got[1].SACK)

	untrack()
	seg, parsed := ParseTCPSegment(gopacket.NewPacket(
		flowFrame(t, flowLocal, flowServer, 110, 0, 0),
		layers.LinkTypeEthernet,
		gopacket.Default,
	))
	require.True(t, parsed)
	w.keep(seg)
	assert.False(t, w.Await(context.Background(), flowKey, 100*time.Millisecond,
		func(segs []FlowSegment) bool { return len(segs) > 0 }),
		"an untracked connection is forgotten")
}

func TestFlowWatch_AwaitStopsOnContext(t *testing.T) {
	w := NewFlowWatch(&fakeHandle{lt: layers.LinkTypeEthernet})
	defer w.Close()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	ok := w.Await(ctx, FlowKey{Server: flowKey.Server, LocalPort: 1}, time.Minute,
		func([]FlowSegment) bool { return false })
	assert.False(t, ok)
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestFlowWatch_CloseClosesHandle(t *testing.T) {
	h := &fakeHandle{lt: layers.LinkTypeEthernet}
	w := NewFlowWatch(h)
	w.Close()
	h.mu.Lock()
	defer h.mu.Unlock()
	assert.True(t, h.closed)
}
