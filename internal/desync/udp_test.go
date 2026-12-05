package desync

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestUDPDesync_FakeCapability(t *testing.T) {
	tcs := []struct {
		name      string
		local     string
		remote    string
		wantFakes int
	}{
		{"ipv4 server", "192.168.1.11", "203.0.113.1", 2},
		{"ipv6 server", "2001:db8::2", "2001:db8::1", 0},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			w := &udpWriter{}
			d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, testCaps)
			conn := udpConn{
				local:  &net.UDPAddr{IP: net.ParseIP(tc.local), Port: 50000},
				remote: &net.UDPAddr{IP: net.ParseIP(tc.remote), Port: 443},
			}

			_, err := d.Desync(
				context.Background(),
				conn,
				&config.UDPOptions{FakePreflight: 2, FakePreflightData: make([]byte, 8)},
				baseFakeTTL(),
			)
			require.NoError(t, err)
			assert.Equal(t, tc.wantFakes, w.n)
		})
	}
}

// TestUDPDesync_FakesPerFamily checks the UDP fake path of each family,
// from the datagram the sniffer learns the hop count from to the packets
// the sender is given.
func TestUDPDesync_FakesPerFamily(t *testing.T) {
	for name, addrs := range familyAddrs {
		t.Run(name, func(t *testing.T) {
			local := &net.UDPAddr{IP: net.ParseIP(addrs[0]), Port: 50000}
			remote := &net.UDPAddr{IP: net.ParseIP(addrs[1]), Port: 443}

			hops := newTestHopEstimator()
			sniffer := &UDPSniffer{logger: zerolog.Nop(), hops: hops}
			senders, v4, v6 := testSenders()
			d := NewUDPDesyncer(
				zerolog.Nop(),
				senders,
				hops,
				nil,
			)
			opts := &config.UDPOptions{FakePreflight: 2, FakePreflightData: []byte("quic")}

			d.PreparePassiveLearning(addrsOf(remote.IP))
			sniffer.handleUDP(
				context.Background(),
				udpPacket(remote.IP, local.IP, 52),
			)

			n, err := d.Desync(
				context.Background(),
				udpConn{local: local, remote: remote},
				opts,
				baseFakeTTL(),
			)
			require.NoError(t, err)
			assert.Equal(t, 2*len("quic"), n)

			used, unused := familySenders(remote.IP, v4, v6)
			assert.Empty(t, unused.Packets())
			sent := used.Packets()
			require.Len(t, sent, 2)
			for _, p := range sent {
				assert.Equal(t, netip.MustParseAddr(addrs[0]), p.Src)
				assert.Equal(t, netip.MustParseAddr(addrs[1]), p.Dst)
				assert.Equal(t, uint8(17), p.Proto)
				assert.Equal(t, uint8(11), p.HopLimit,
					"12 hops learned from 52 left of 64, plus fake-ttl-offset -1")
				assert.True(t, l4ChecksumValid(p))
			}
		})
	}
}

func TestUDPDesync_FakeTTLFromOptions(t *testing.T) {
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443},
	}
	opts := &config.UDPOptions{FakePreflight: 1, FakePreflightData: make([]byte, 8)}

	for _, tc := range fakeTTLCases {
		t.Run(tc.name, func(t *testing.T) {
			w := &udpWriter{}
			d := NewUDPDesyncer(zerolog.Nop(), w, tc.hops, nil)

			_, err := d.Desync(context.Background(), conn, opts, tc.fakeTTL)
			require.NoError(t, err)

			require.Equal(t, 1, w.n)
			assert.Equal(t, tc.want, w.ttl)
		})
	}
}

func TestUDPDesyncer_Skip(t *testing.T) {
	w := &udpWriter{}
	d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, nil)
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443},
	}
	opts := &config.UDPOptions{
		Skip:              true,
		FakePreflight:     2,
		FakePreflightData: []byte("quic"),
	}

	n, err := d.Desync(context.Background(), conn, opts, baseFakeTTL())

	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Zero(t, w.n)
}

func TestUDPDesyncer_NilReceiver(t *testing.T) {
	var d *UDPDesyncer
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.7")}
	opts := &config.UDPOptions{FakePreflight: 2, FakePreflightData: []byte("quic")}

	assert.NotPanics(t, func() { d.PreparePassiveLearning(addrs) })
	n, err := d.Desync(context.Background(), nil, opts, baseFakeTTL())
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestUDPDesync_SkipsFakesOnLocalLink(t *testing.T) {
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("192.168.1.20"), Port: 443},
	}
	opts := &config.UDPOptions{FakePreflight: 2, FakePreflightData: make([]byte, 8)}

	for _, tc := range []struct {
		name      string
		hops      stubHops
		wantFakes int
	}{
		{"server on the local link", stubHops{hopLearned: true, hops: 0}, 0},
		{"server one hop away", stubHops{hopLearned: true, hops: 1}, 2},
		{"hop count not learned", stubHops{}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &udpWriter{}
			d := NewUDPDesyncer(zerolog.Nop(), w, tc.hops, nil)
			_, err := d.Desync(context.Background(), conn, opts, baseFakeTTL())
			require.NoError(t, err)
			assert.Equal(t, tc.wantFakes, w.n)
		})
	}
}

func TestUDPDesync_LogsWhyFakesAreSkipped(t *testing.T) {
	opts := &config.UDPOptions{FakePreflight: 2, FakePreflightData: make([]byte, 8)}

	for _, tc := range []struct {
		name    string
		remote  string
		hops    stubHops
		caps    FakeCapability
		wantMsg string
		wantErr string
	}{
		{
			"local link",
			"192.168.1.20",
			stubHops{hopLearned: true, hops: 0},
			nil,
			"server is on the local link, skipping fake packets", "",
		},
		{
			"link-scoped destination",
			"169.254.1.1",
			stubHops{hopLearned: true, hops: 10},
			nil,
			"link-local or multicast destination, skipping fake packets", "",
		},
		{
			"cannot fake",
			"203.0.113.1",
			stubHops{hopLearned: true, hops: 10},
			stubCapability{v4: errors.New("no fakes here")},
			"skipping fake packets", "no fakes here",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			w := &udpWriter{}
			d := NewUDPDesyncer(zerolog.New(&logs), w, tc.hops, tc.caps)
			conn := udpConn{
				local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
				remote: &net.UDPAddr{IP: net.ParseIP(tc.remote), Port: 443},
			}

			n, err := d.Desync(context.Background(), conn, opts, baseFakeTTL())
			require.NoError(t, err)
			assert.Zero(t, n)
			assert.Zero(t, w.n)
			requireSkipLog(t, &logs, tc.remote, tc.wantMsg, tc.wantErr)
		})
	}
}

func TestUDPDesync_UsesTheFlowAddresses(t *testing.T) {
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443},
	}
	w := &udpWriter{}
	d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, nil)

	_, err := d.Desync(
		context.Background(),
		conn,
		&config.UDPOptions{FakePreflight: 1, FakePreflightData: make([]byte, 8)},
		baseFakeTTL(),
	)
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddrPort("192.168.1.11:50000"), w.src,
		"fakes come from the real flow's local address")
	assert.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), w.dst)
}
