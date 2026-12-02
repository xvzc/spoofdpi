package capture

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

var errRejected = errors.New("program rejected")

// fakeHandle is a capture handle on link type lt that records the filter
// installed on it, or rejects the first rejects filters with errRejected,
// and reads each of its packets once and then reports the end of the
// capture.
type fakeHandle struct {
	lt      layers.LinkType
	rejects int

	mu      sync.Mutex
	filter  []BPFInstruction
	clears  int
	closed  bool
	packets [][]byte
	reads   atomic.Int32
}

func (h *fakeHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	h.reads.Add(1)
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.packets) == 0 {
		return nil, gopacket.CaptureInfo{}, io.EOF
	}
	data := h.packets[0]
	h.packets = h.packets[1:]
	return data, gopacket.CaptureInfo{CaptureLength: len(data), Length: len(data)}, nil
}

func (h *fakeHandle) SetBPFRawInstructionFilter(f []BPFInstruction) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rejects > 0 {
		h.rejects--
		return errRejected
	}
	h.filter = f
	return nil
}

func (h *fakeHandle) ClearBPF() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clears++
	h.filter = nil
	return nil
}

func (h *fakeHandle) LinkType() layers.LinkType { return h.lt }

func (h *fakeHandle) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
}

// openFakeLive returns a Live on h, opened through OpenLive.
func openFakeLive(t *testing.T, h *fakeHandle) *Live {
	t.Helper()

	orig := newLiveHandle
	t.Cleanup(func() { newLiveHandle = orig })
	newLiveHandle = func(*net.Interface) (Handle, error) { return h, nil }

	l, err := OpenLive(&net.Interface{Name: "test0"})
	require.NoError(t, err)
	return l
}

// mustProgram returns the program filter builds for lt and fams.
func mustProgram(
	t *testing.T,
	filter func(layers.LinkType, netutil.FamilySet) ([]BPFInstruction, error),
	lt layers.LinkType,
	fams netutil.FamilySet,
) []BPFInstruction {
	t.Helper()

	prog, err := filter(lt, fams)
	require.NoError(t, err)
	return prog
}

func TestOpenLive(t *testing.T) {
	t.Run("an open error is returned as is", func(t *testing.T) {
		orig := newLiveHandle
		t.Cleanup(func() { newLiveHandle = orig })
		newLiveHandle = func(*net.Interface) (Handle, error) { return nil, errRejected }

		l, err := OpenLive(&net.Interface{Name: "test0"})

		assert.Nil(t, l)
		assert.Same(t, errRejected, err)
	})

	t.Run("an open handle is not started", func(t *testing.T) {
		h := &fakeHandle{lt: layers.LinkTypeEthernet}
		l := openFakeLive(t, h)

		assert.Same(t, h, l.handle)
		assert.False(t, l.started)
		assert.Nil(t, h.filter)
		assert.Zero(t, h.reads.Load())
	})
}

// liveCase starts the capture of one kind of packet on a Live.
type liveCase struct {
	name   string
	filter func(layers.LinkType, netutil.FamilySet) ([]BPFInstruction, error)
	// kind names the packets in the errors.
	kind  string
	start func(l *Live, fams netutil.FamilySet) error
}

var liveCases = []liveCase{
	{
		name:   "syn/ack",
		filter: SynAckFilter,
		kind:   "SYN/ACK",
		start: func(l *Live, fams netutil.FamilySet) error {
			return l.StartSynAcks(fams, func(SynAck) {})
		},
	},
	{
		name:   "udp",
		filter: UDPFilter,
		kind:   "UDP",
		start: func(l *Live, fams netutil.FamilySet) error {
			return l.StartUDP(fams, func(UDPPacket) {})
		},
	},
}

func TestLive_Start(t *testing.T) {
	for _, lc := range liveCases {
		t.Run(lc.name+"/installs the filter of its link and families", func(t *testing.T) {
			tcs := []struct {
				lt   layers.LinkType
				fams netutil.FamilySet
			}{
				{layers.LinkTypeEthernet, ipv4Only},
				{layers.LinkTypeRaw, ipv6Only},
				{layers.LinkTypeEthernet, bothFamilies},
			}
			for _, tc := range tcs {
				h := &fakeHandle{lt: tc.lt}
				l := openFakeLive(t, h)

				err := lc.start(l, tc.fams)

				require.NoError(t, err)
				assert.Equal(t, mustProgram(t, lc.filter, tc.lt, tc.fams), h.filter)
				assert.Equal(t, 1, h.clears, "the filter is cleared first")
				assert.False(t, h.closed)
			}
		})

		t.Run(lc.name+"/fails on an unsupported link type", func(t *testing.T) {
			h := &fakeHandle{lt: layers.LinkTypeLinuxSLL}
			l := openFakeLive(t, h)

			err := lc.start(l, ipv4Only)

			require.ErrorIs(t, err, ErrUnsupportedLinkType)
			assert.EqualError(t, err,
				"build "+lc.kind+" capture filter: unsupported link type: 113")
			assert.Empty(t, h.filter)
			assert.False(t, h.closed, "the live stays open")
			assert.Zero(t, h.reads.Load(), "must not read unfiltered packets")
		})

		t.Run(lc.name+"/fails when the filter is rejected", func(t *testing.T) {
			h := &fakeHandle{lt: layers.LinkTypeEthernet, rejects: 1}
			l := openFakeLive(t, h)

			err := lc.start(l, ipv4Only)

			require.ErrorIs(t, err, errRejected)
			assert.EqualError(t, err, "set "+lc.kind+" capture filter: program rejected")
			assert.False(t, h.closed, "the live stays open")
			assert.Zero(t, h.reads.Load(), "must not read unfiltered packets")
		})

		t.Run(lc.name+"/starts again after a failure", func(t *testing.T) {
			h := &fakeHandle{lt: layers.LinkTypeEthernet, rejects: 1}
			l := openFakeLive(t, h)
			err := lc.start(l, bothFamilies)
			require.ErrorIs(t, err, errRejected)

			err = lc.start(l, ipv4Only)

			require.NoError(t, err)
			assert.Equal(t,
				mustProgram(t, lc.filter, layers.LinkTypeEthernet, ipv4Only),
				h.filter, "the ipv4 filter is installed")
			assert.Equal(t, 2, h.clears, "each start clears the filter first")
		})

		t.Run(lc.name+"/does not start twice", func(t *testing.T) {
			h := &fakeHandle{lt: layers.LinkTypeEthernet}
			l := openFakeLive(t, h)
			err := lc.start(l, ipv4Only)
			require.NoError(t, err)

			err = lc.start(l, bothFamilies)

			require.ErrorIs(t, err, errAlreadyStarted)
			assert.Equal(t,
				mustProgram(t, lc.filter, layers.LinkTypeEthernet, ipv4Only),
				h.filter, "the running filter is kept")
			assert.Equal(t, 1, h.clears)
		})
	}
}

// TestLive_Start_Packets checks that the callback gets the packets that
// parse as the kind captured, once each and in order, and no other. The
// last packet comes from another port: the callback runs on one goroutine,
// so once it gets that packet, it got every packet before it.
func TestLive_Start_Packets(t *testing.T) {
	server := &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443}
	last := &net.TCPAddr{IP: server.IP, Port: 8443}
	client := &net.TCPAddr{IP: net.ParseIP("192.168.0.2"), Port: 50000}
	udpAddr := func(a *net.TCPAddr) *net.UDPAddr {
		return &net.UDPAddr{IP: a.IP, Port: a.Port}
	}
	synAck := tcpPacket(t, server, client, 52, true, true).Data()
	lastSynAck := tcpPacket(t, last, client, 52, true, true).Data()
	syn := tcpPacket(t, server, client, 52, true, false).Data()
	udp := udpPacket(t, udpAddr(server), udpAddr(client), 52).Data()
	lastUDP := udpPacket(t, udpAddr(last), udpAddr(client), 52).Data()

	t.Run("syn/ack", func(t *testing.T) {
		h := &fakeHandle{
			lt:      layers.LinkTypeEthernet,
			packets: [][]byte{synAck, syn, udp, lastSynAck},
		}
		l := openFakeLive(t, h)
		got := make(chan SynAck, 4)

		require.NoError(t, l.StartSynAcks(ipv4Only, func(sa SynAck) { got <- sa }))

		sas := receiveUntil(t, got, func(sa SynAck) bool { return sa.SrcPort == 8443 })
		require.Len(t, sas, 2)
		sa := sas[0]
		assert.True(t, server.IP.Equal(sa.Src))
		assert.True(t, client.IP.Equal(sa.Dst))
		assert.Equal(t, uint16(443), sa.SrcPort)
		assert.Equal(t, uint16(50000), sa.DstPort)
		assert.Equal(t, uint32(1000), sa.Seq)
		assert.Equal(t, uint32(2000), sa.Ack)
		assert.Equal(t, uint8(52), sa.TTLLeft)
	})

	t.Run("udp", func(t *testing.T) {
		h := &fakeHandle{
			lt:      layers.LinkTypeEthernet,
			packets: [][]byte{udp, synAck, lastUDP},
		}
		l := openFakeLive(t, h)
		got := make(chan UDPPacket, 3)

		require.NoError(t, l.StartUDP(ipv4Only, func(u UDPPacket) { got <- u }))

		us := receiveUntil(t, got, func(u UDPPacket) bool { return u.SrcPort == 8443 })
		require.Len(t, us, 2)
		u := us[0]
		assert.True(t, server.IP.Equal(u.Src))
		assert.True(t, client.IP.Equal(u.Dst))
		assert.Equal(t, uint16(443), u.SrcPort)
		assert.Equal(t, uint16(50000), u.DstPort)
		assert.Equal(t, uint8(52), u.TTLLeft)
	})
}

// receiveUntil returns the values received from got up to and including
// the first one for which last is true.
func receiveUntil[P any](t *testing.T, got <-chan P, last func(P) bool) []P {
	t.Helper()

	var vs []P
	for {
		select {
		case v := <-got:
			vs = append(vs, v)
			if last(v) {
				return vs
			}
		case <-time.After(time.Second):
			require.FailNow(t, "the last packet was not handed over", "got %v", vs)
		}
	}
}

func TestLive_Close(t *testing.T) {
	for _, lc := range liveCases {
		t.Run(lc.name+"/closes a live whose start failed", func(t *testing.T) {
			h := &fakeHandle{lt: layers.LinkTypeEthernet, rejects: 1}
			l := openFakeLive(t, h)
			err := lc.start(l, ipv4Only)
			require.Error(t, err)

			l.Close()

			assert.True(t, h.closed)
		})
	}

	t.Run("closes a live that never started", func(t *testing.T) {
		h := &fakeHandle{lt: layers.LinkTypeEthernet}
		l := openFakeLive(t, h)

		l.Close()

		assert.True(t, h.closed)
		assert.Zero(t, h.reads.Load())
	})
}
