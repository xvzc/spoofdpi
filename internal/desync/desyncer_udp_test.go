package desync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/packetio/inject"
	"github.com/xvzc/spoofdpi/internal/proto"
)

func TestUDPDesyncer_DesyncPlain_FakeCapability(t *testing.T) {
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

			_, err := d.DesyncPlain(
				context.Background(),
				conn,
				withFakeTTL(
					&config.DesyncOptions{
						UDPFakePreflight:     2,
						UDPFakePreflightData: make([]byte, 8),
					},
					baseFakeTTL(),
				),
			)
			require.NoError(t, err)
			assert.Equal(t, tc.wantFakes, w.n)
		})
	}
}

// TestUDPDesyncer_DesyncPlain_FakesPerFamily checks the UDP fake path of each family,
// from the datagram the sniffer learns the hop count from to the packets
// the sender is given.
func TestUDPDesyncer_DesyncPlain_FakesPerFamily(t *testing.T) {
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
			opts := &config.DesyncOptions{
				UDPFakePreflight:     2,
				UDPFakePreflightData: []byte("quic"),
			}

			d.PreparePassiveLearning(addrsOf(remote.IP))
			sniffer.handleUDP(
				context.Background(),
				udpPacket(remote.IP, local.IP, 52),
			)

			n, err := d.DesyncPlain(
				context.Background(),
				udpConn{local: local, remote: remote},
				withFakeTTL(opts, baseFakeTTL()),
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
					"12 hops learned from 52 left of 64, minus 1, plus fake-ttl-offset 0")
				assert.True(t, l4ChecksumValid(p))
			}
		})
	}
}

func TestUDPDesyncer_DesyncPlain_FakeTTLFromOptions(t *testing.T) {
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443},
	}
	opts := &config.DesyncOptions{
		UDPFakePreflight:     1,
		UDPFakePreflightData: make([]byte, 8),
	}

	for _, tc := range fakeTTLCases {
		t.Run(tc.name, func(t *testing.T) {
			w := &udpWriter{}
			d := NewUDPDesyncer(zerolog.Nop(), w, tc.hops, nil)

			_, err := d.DesyncPlain(context.Background(), conn, withFakeTTL(opts, tc.fakeTTL))
			require.NoError(t, err)

			require.Equal(t, 1, w.n)
			assert.Equal(t, tc.want, w.ttl)
		})
	}
}

func TestUDPDesyncer_DesyncPlain_Skip(t *testing.T) {
	w := &udpWriter{}
	d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, nil)
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 443},
	}
	opts := &config.DesyncOptions{
		UDPSkip:              true,
		UDPFakePreflight:     2,
		UDPFakePreflightData: []byte("quic"),
	}

	n, err := d.DesyncPlain(context.Background(), conn, withFakeTTL(opts, baseFakeTTL()))

	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Zero(t, w.n)
}

func TestUDPDesyncer_DesyncPlain_NilReceiver(t *testing.T) {
	var d *UDPDesyncer
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.7")}
	opts := &config.DesyncOptions{
		UDPFakePreflight:     2,
		UDPFakePreflightData: []byte("quic"),
	}

	assert.NotPanics(t, func() { d.PreparePassiveLearning(addrs) })
	n, err := d.DesyncPlain(context.Background(), nil, withFakeTTL(opts, baseFakeTTL()))
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestUDPDesyncer_DesyncPlain_SkipsFakesOnLocalLink(t *testing.T) {
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("192.168.1.20"), Port: 443},
	}
	opts := &config.DesyncOptions{
		UDPFakePreflight:     2,
		UDPFakePreflightData: make([]byte, 8),
	}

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
			_, err := d.DesyncPlain(
				context.Background(),
				conn,
				withFakeTTL(opts, baseFakeTTL()),
			)
			require.NoError(t, err)
			assert.Equal(t, tc.wantFakes, w.n)
		})
	}
}

func TestUDPDesyncer_DesyncPlain_LogsWhyFakesAreSkipped(t *testing.T) {
	opts := &config.DesyncOptions{
		UDPFakePreflight:     2,
		UDPFakePreflightData: make([]byte, 8),
	}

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

			n, err := d.DesyncPlain(
				context.Background(),
				conn,
				withFakeTTL(opts, baseFakeTTL()),
			)
			require.NoError(t, err)
			assert.Zero(t, n)
			assert.Zero(t, w.n)
			requireSkipLog(t, &logs, tc.remote, tc.wantMsg, tc.wantErr)
		})
	}
}

func TestUDPDesyncer_DesyncPlain_UsesTheFlowAddresses(t *testing.T) {
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 443},
	}
	w := &udpWriter{}
	d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, nil)

	_, err := d.DesyncPlain(
		context.Background(),
		conn,
		withFakeTTL(
			&config.DesyncOptions{UDPFakePreflight: 1, UDPFakePreflightData: make([]byte, 8)},
			baseFakeTTL(),
		),
	)
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddrPort("192.168.1.11:50000"), w.src,
		"fakes come from the real flow's local address")
	assert.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), w.dst)
}

// quicWriter records the datagrams it is given.
type quicWriter struct {
	datagrams []inject.UDPDatagram
	err       error
}

func (w *quicWriter) WriteUDP(d inject.UDPDatagram) error {
	if w.err != nil {
		return w.err
	}
	w.datagrams = append(w.datagrams, d)
	return nil
}

func quicTestConn(remote string) udpConn {
	return udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP(remote), Port: 443},
	}
}

func quicFakeOpts(preflight uint8) *config.DesyncOptions {
	return &config.DesyncOptions{
		SafeSNI:           "decoy.example",
		QUICMode:          config.QUICModeFake,
		QUICFakePreflight: preflight,
	}
}

// openFake opens a fake Initial and returns it with the SNI of its
// ClientHello.
func openFake(t *testing.T, datagram []byte) (proto.QUICOpenedInitial, string) {
	t.Helper()
	opened, err := proto.OpenQUICClientInitials(datagram)
	require.NoError(t, err)
	require.Len(t, opened, 1)
	frames, err := proto.QUICInitialCryptoFrames(opened[0].Payload)
	require.NoError(t, err)
	stream := proto.NewQUICCryptoStream(1 << 16)
	for _, f := range frames {
		require.NoError(t, stream.Add(f))
	}
	hello := stream.Prefix()
	start, end, err := proto.ClientHelloSNIOffset(hello)
	require.NoError(t, err)
	return opened[0], string(hello[start:end])
}

func TestUDPDesyncer_DesyncQUIC_SendsFakesOnTheFlow(t *testing.T) {
	tcs := []struct {
		name string
		spec proto.QUICFakeSpec
		size int
	}{
		{
			"v1",
			proto.QUICFakeSpec{Version: proto.QUICVersion1, DCIDLen: 8, SCIDLen: 4},
			proto.QUICMinInitialSize,
		},
		{
			"v2 padded",
			proto.QUICFakeSpec{
				Version: proto.QUICVersion2,
				DCIDLen: 16,
				SCIDLen: 0,
				PadTo:   1350,
			},
			1350,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			w := &quicWriter{}
			d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, nil)

			n, err := d.DesyncQUIC(
				context.Background(),
				quicTestConn("203.0.113.1"),
				tc.spec,
				withFakeTTL(quicFakeOpts(3), baseFakeTTL()),
			)
			require.NoError(t, err)
			assert.Equal(t, 3*tc.size, n)

			require.Len(t, w.datagrams, 3)
			for _, dg := range w.datagrams {
				assert.Equal(t, netip.MustParseAddrPort("192.168.1.11:50000"), dg.Src)
				assert.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), dg.Dst)
				assert.Equal(t, uint8(7), dg.HopLimit)
				assert.Len(t, dg.Payload, tc.size)
				assert.Equal(t, w.datagrams[0].Payload, dg.Payload, "one fake, reused")

				opened, sni := openFake(t, dg.Payload)
				assert.Equal(t, "decoy.example", sni)
				assert.Equal(t, tc.spec.Version, opened.Version)
				assert.Len(t, opened.DCID, tc.spec.DCIDLen)
				assert.Len(t, opened.SCID, tc.spec.SCIDLen)
			}
		})
	}
}

func TestUDPDesyncer_DesyncQUIC_FakeTTLFromOptions(t *testing.T) {
	spec := proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8}

	for _, tc := range fakeTTLCases {
		t.Run(tc.name, func(t *testing.T) {
			w := &quicWriter{}
			d := NewUDPDesyncer(zerolog.Nop(), w, tc.hops, nil)

			_, err := d.DesyncQUIC(
				context.Background(),
				quicTestConn("203.0.113.1"),
				spec,
				withFakeTTL(quicFakeOpts(1), tc.fakeTTL),
			)
			require.NoError(t, err)

			require.Len(t, w.datagrams, 1)
			assert.Equal(t, tc.want, w.datagrams[0].HopLimit)
		})
	}
}

func TestUDPDesyncer_DesyncQUIC_LogsWhyFakesAreSkipped(t *testing.T) {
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
			w := &quicWriter{}
			d := NewUDPDesyncer(zerolog.New(&logs), w, tc.hops, tc.caps)

			n, err := d.DesyncQUIC(
				context.Background(),
				quicTestConn(tc.remote),
				proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
				withFakeTTL(quicFakeOpts(2), baseFakeTTL()),
			)
			require.NoError(t, err)
			assert.Zero(t, n)
			assert.Empty(t, w.datagrams)
			requireSkipLog(t, &logs, tc.remote, tc.wantMsg, tc.wantErr)
		})
	}
}

func TestUDPDesyncer_DesyncQUIC_SendsNothingWithoutFakes(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts *config.DesyncOptions
	}{
		{"skip", &config.DesyncOptions{QUICSkip: true, QUICMode: config.QUICModeFake, QUICFakePreflight: 2}},
		{"drop", &config.DesyncOptions{QUICMode: config.QUICModeDrop, QUICFakePreflight: 2}},
		{"zero preflight", quicFakeOpts(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &quicWriter{}
			d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, nil)

			n, err := d.DesyncQUIC(
				context.Background(),
				quicTestConn("203.0.113.1"),
				proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
				withFakeTTL(tc.opts, baseFakeTTL()),
			)
			require.NoError(t, err)
			assert.Zero(t, n)
			assert.Empty(t, w.datagrams)
		})
	}
}

func TestUDPDesyncer_DesyncQUIC_NilReceiver(t *testing.T) {
	var d *UDPDesyncer

	n, err := d.DesyncQUIC(
		context.Background(),
		nil,
		proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
		withFakeTTL(quicFakeOpts(2), baseFakeTTL()),
	)
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestUDPDesyncer_DesyncQUIC_InvalidSpecSendsNoFakes(t *testing.T) {
	var logs bytes.Buffer
	w := &quicWriter{}
	d := NewUDPDesyncer(zerolog.New(&logs), w, stubHops{}, nil)

	n, err := d.DesyncQUIC(
		context.Background(),
		quicTestConn("203.0.113.1"),
		proto.QUICFakeSpec{DCIDLen: 2, SCIDLen: 8},
		withFakeTTL(quicFakeOpts(2), baseFakeTTL()),
	)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Empty(t, w.datagrams)
	assert.Contains(t, logs.String(), `"level":"warn"`)
}

func TestUDPDesyncer_DesyncQUIC_WriteErrorsAreSkipped(t *testing.T) {
	var logs bytes.Buffer
	w := &quicWriter{err: errors.New("boom")}
	d := NewUDPDesyncer(zerolog.New(&logs), w, stubHops{}, nil)

	n, err := d.DesyncQUIC(
		context.Background(),
		quicTestConn("203.0.113.1"),
		proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
		withFakeTTL(quicFakeOpts(2), baseFakeTTL()),
	)
	require.NoError(t, err)
	assert.Zero(t, n)

	entries := logEntries(t, &logs)
	require.Len(t, entries, 2, "one warn per copy, no sent-fakes entry")
	for _, e := range entries {
		assert.Equal(t, "warn", e["level"])
		assert.Equal(t, "failed to send fake packet", e["message"])
		assert.Equal(t, "boom", e["error"])
	}
}

func TestUDPDesyncer_DesyncQUIC_FakeHasRandomDCID(t *testing.T) {
	spec := proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8}
	dcids := make([][]byte, 2)

	for i := range dcids {
		w := &quicWriter{}
		d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, nil)
		_, err := d.DesyncQUIC(
			context.Background(),
			quicTestConn("203.0.113.1"),
			spec,
			withFakeTTL(quicFakeOpts(1), baseFakeTTL()),
		)
		require.NoError(t, err)
		require.Len(t, w.datagrams, 1)
		opened, _ := openFake(t, w.datagrams[0].Payload)
		dcids[i] = opened.DCID
	}

	assert.NotEqual(t, dcids[0], dcids[1])
	assert.NotEqual(t, make([]byte, 8), dcids[0], "not all zero")
}

func TestUDPDesyncer_DesyncQUIC_IPv6Flow(t *testing.T) {
	w := &quicWriter{}
	d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{hopLearned: true, hops: 12}, nil)
	conn := udpConn{
		local:  &net.UDPAddr{IP: net.ParseIP("2001:db8::11"), Port: 50000},
		remote: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443},
	}

	_, err := d.DesyncQUIC(
		context.Background(),
		conn,
		proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
		withFakeTTL(quicFakeOpts(1), baseFakeTTL()),
	)
	require.NoError(t, err)

	require.Len(t, w.datagrams, 1)
	assert.Equal(t, netip.MustParseAddrPort("[2001:db8::11]:50000"), w.datagrams[0].Src)
	assert.Equal(t, netip.MustParseAddrPort("[2001:db8::1]:443"), w.datagrams[0].Dst)
	assert.Equal(
		t,
		uint8(11),
		w.datagrams[0].HopLimit,
		"12 hops learned, minus 1, plus offset 0",
	)
}

// logEntries parses the JSON log lines in logs.
func logEntries(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var entries []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var e map[string]any
		require.NoError(t, json.Unmarshal(line, &e))
		entries = append(entries, e)
	}
	return entries
}

func TestUDPDesyncer_DesyncQUIC_LogsSentFakes(t *testing.T) {
	var logs bytes.Buffer
	w := &quicWriter{}
	d := NewUDPDesyncer(zerolog.New(&logs), w, stubHops{}, nil)

	n, err := d.DesyncQUIC(
		context.Background(),
		quicTestConn("203.0.113.1"),
		proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
		withFakeTTL(quicFakeOpts(2), baseFakeTTL()),
	)
	require.NoError(t, err)

	entries := logEntries(t, &logs)
	require.Len(t, entries, 1)
	assert.Equal(t, "debug", entries[0]["level"])
	assert.Equal(t, "sent fake packets", entries[0]["message"])
	assert.EqualValues(t, 2, entries[0]["count"])
	assert.EqualValues(t, n, entries[0]["bytes"])
	assert.EqualValues(t, 7, entries[0]["ttl"])
}
