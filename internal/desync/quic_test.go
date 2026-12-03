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

func quicFakeOpts(preflight uint8) *config.QUICOptions {
	return &config.QUICOptions{Mode: config.QUICModeFake, FakePreflight: preflight}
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

func TestDesyncQUIC_SendsFakesOnTheFlow(t *testing.T) {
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
				quicFakeOpts(3),
				"decoy.example",
				baseFakeTTL(),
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

func TestDesyncQUIC_FakeTTLFromOptions(t *testing.T) {
	spec := proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8}

	for _, tc := range fakeTTLCases {
		t.Run(tc.name, func(t *testing.T) {
			w := &quicWriter{}
			d := NewUDPDesyncer(zerolog.Nop(), w, tc.hops, nil)

			_, err := d.DesyncQUIC(
				context.Background(),
				quicTestConn("203.0.113.1"),
				spec,
				quicFakeOpts(1),
				"decoy.example",
				tc.fakeTTL,
			)
			require.NoError(t, err)

			require.Len(t, w.datagrams, 1)
			assert.Equal(t, tc.want, w.datagrams[0].HopLimit)
		})
	}
}

func TestDesyncQUIC_LogsWhyFakesAreSkipped(t *testing.T) {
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
				quicFakeOpts(2),
				"decoy.example",
				baseFakeTTL(),
			)
			require.NoError(t, err)
			assert.Zero(t, n)
			assert.Empty(t, w.datagrams)
			requireSkipLog(t, &logs, tc.remote, tc.wantMsg, tc.wantErr)
		})
	}
}

func TestDesyncQUIC_SendsNothingWithoutFakes(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts *config.QUICOptions
	}{
		{"skip", &config.QUICOptions{Skip: true, Mode: config.QUICModeFake, FakePreflight: 2}},
		{"drop", &config.QUICOptions{Mode: config.QUICModeDrop, FakePreflight: 2}},
		{"zero preflight", quicFakeOpts(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &quicWriter{}
			d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, nil)

			n, err := d.DesyncQUIC(
				context.Background(),
				quicTestConn("203.0.113.1"),
				proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
				tc.opts,
				"decoy.example",
				baseFakeTTL(),
			)
			require.NoError(t, err)
			assert.Zero(t, n)
			assert.Empty(t, w.datagrams)
		})
	}
}

func TestDesyncQUIC_NilReceiver(t *testing.T) {
	var d *UDPDesyncer

	n, err := d.DesyncQUIC(
		context.Background(),
		nil,
		proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
		quicFakeOpts(2),
		"decoy.example",
		baseFakeTTL(),
	)
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestDesyncQUIC_InvalidSpecSendsNoFakes(t *testing.T) {
	var logs bytes.Buffer
	w := &quicWriter{}
	d := NewUDPDesyncer(zerolog.New(&logs), w, stubHops{}, nil)

	n, err := d.DesyncQUIC(
		context.Background(),
		quicTestConn("203.0.113.1"),
		proto.QUICFakeSpec{DCIDLen: 2, SCIDLen: 8},
		quicFakeOpts(2),
		"decoy.example",
		baseFakeTTL(),
	)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Empty(t, w.datagrams)
	assert.Contains(t, logs.String(), `"level":"warn"`)
}

func TestDesyncQUIC_WriteErrorsAreSkipped(t *testing.T) {
	var logs bytes.Buffer
	w := &quicWriter{err: errors.New("boom")}
	d := NewUDPDesyncer(zerolog.New(&logs), w, stubHops{}, nil)

	n, err := d.DesyncQUIC(
		context.Background(),
		quicTestConn("203.0.113.1"),
		proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
		quicFakeOpts(2),
		"decoy.example",
		baseFakeTTL(),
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

func TestDesyncQUIC_FakeHasRandomDCID(t *testing.T) {
	spec := proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8}
	dcids := make([][]byte, 2)

	for i := range dcids {
		w := &quicWriter{}
		d := NewUDPDesyncer(zerolog.Nop(), w, stubHops{}, nil)
		_, err := d.DesyncQUIC(
			context.Background(),
			quicTestConn("203.0.113.1"),
			spec,
			quicFakeOpts(1),
			"decoy.example",
			baseFakeTTL(),
		)
		require.NoError(t, err)
		require.Len(t, w.datagrams, 1)
		opened, _ := openFake(t, w.datagrams[0].Payload)
		dcids[i] = opened.DCID
	}

	assert.NotEqual(t, dcids[0], dcids[1])
	assert.NotEqual(t, make([]byte, 8), dcids[0], "not all zero")
}

func TestDesyncQUIC_IPv6Flow(t *testing.T) {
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
		quicFakeOpts(1),
		"decoy.example",
		baseFakeTTL(),
	)
	require.NoError(t, err)

	require.Len(t, w.datagrams, 1)
	assert.Equal(t, netip.MustParseAddrPort("[2001:db8::11]:50000"), w.datagrams[0].Src)
	assert.Equal(t, netip.MustParseAddrPort("[2001:db8::1]:443"), w.datagrams[0].Dst)
	assert.Equal(t, uint8(11), w.datagrams[0].HopLimit, "12 hops learned, offset -1")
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

func TestDesyncQUIC_LogsSentFakes(t *testing.T) {
	var logs bytes.Buffer
	w := &quicWriter{}
	d := NewUDPDesyncer(zerolog.New(&logs), w, stubHops{}, nil)

	n, err := d.DesyncQUIC(
		context.Background(),
		quicTestConn("203.0.113.1"),
		proto.QUICFakeSpec{DCIDLen: 8, SCIDLen: 8},
		quicFakeOpts(2),
		"decoy.example",
		baseFakeTTL(),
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
