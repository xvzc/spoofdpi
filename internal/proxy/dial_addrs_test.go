package proxy

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/config"
)

func TestAllowedAddrs(t *testing.T) {
	ruleWith := func(ipv6 *bool) *config.Rule {
		r := &config.Rule{IPv6: ipv6}
		if ipv6 != nil {
			r.Config.IPv6 = *ipv6
		}
		return r
	}
	off, on := false, true

	tcs := []struct {
		name    string
		matched *config.Rule
		addrs   []netip.Addr
		want    []netip.Addr
		wantErr error
	}{
		{
			"no rule",
			nil,
			ips("2001:db8::1", "192.0.2.1"),
			ips("2001:db8::1", "192.0.2.1"),
			nil,
		},
		{"inherited off", ruleWith(nil), ips("2001:db8::1"), ips("2001:db8::1"), nil},
		{"rule on", ruleWith(&on), ips("2001:db8::1"), ips("2001:db8::1"), nil},
		{
			"rule off drops IPv6",
			ruleWith(&off),
			ips("2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"),
			ips("192.0.2.1", "192.0.2.2"),
			nil,
		},
		{
			"rule off keeps an IPv4-mapped address",
			ruleWith(&off),
			ips("::ffff:192.0.2.1"),
			ips("::ffff:192.0.2.1"),
			nil,
		},
		{"rule off without IPv4", ruleWith(&off), ips("2001:db8::1"), nil, ErrIPv4Only},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := allowedAddrs(tc.matched, tc.addrs, nil)
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestAllowedAddrs_NAT64(t *testing.T) {
	off := false
	ipv4Only := &config.Rule{IPv6: &off}
	translator := wellKnownTranslator(t)

	got, err := allowedAddrs(
		ipv4Only,
		ips("2001:db8::1", "64:ff9b::102:304", "192.0.2.1"),
		translator,
	)
	require.NoError(t, err)
	assert.Equal(t, ips("64:ff9b::102:304", "192.0.2.1"), got,
		"a NAT64 address counts as IPv4")

	_, err = allowedAddrs(ipv4Only, ips("64:ff9b::102:304"), nil)
	assert.ErrorIs(t, err, ErrIPv4Only, "without a translator it is IPv6")
}

func TestLiteralDialAddr(t *testing.T) {
	translator := wellKnownTranslator(t)
	tcs := []struct {
		name    string
		in      string
		want    string
		wantLog bool
	}{
		{"global IPv4", "1.2.3.4", "64:ff9b::102:304", true},
		{"private IPv4 kept", "10.0.0.1", "10.0.0.1", false},
		{"loopback kept", "127.0.0.1", "127.0.0.1", false},
		{"IPv6 kept", "2001:db8::1", "2001:db8::1", false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.DebugLevel)

			got := literalDialAddr(logger, translator, netip.MustParseAddr(tc.in))

			assert.Equal(t, tc.want, got.String())
			if tc.wantLog {
				assert.Contains(t, buf.String(),
					`"dst":"`+tc.in+`","via":"`+tc.want+`","message":"dial via nat64"`)
			} else {
				assert.Empty(t, buf.String())
			}
		})
	}

	t.Run("nil translator", func(t *testing.T) {
		ip := netip.MustParseAddr("1.2.3.4")
		assert.Equal(t, ip, literalDialAddr(zerolog.Nop(), nil, ip))
	})
}

func TestAnswerDialAddrs(t *testing.T) {
	off := false
	ipv4Only := &config.Rule{IPv6: &off}
	translator := wellKnownTranslator(t)
	tcs := []struct {
		name    string
		matched *config.Rule
		in      []netip.Addr
		want    []netip.Addr
		wantErr error
		// wantVia is the address the debug line names, "" for no line.
		wantVia string
	}{
		{
			name: "A and AAAA: AAAA dialed",
			in:   ips("2001:db8::5", "1.2.3.5"),
			want: ips("2001:db8::5"),
		},
		{
			name:    "A only: synthesized",
			in:      ips("1.2.3.5", "1.2.3.6"),
			want:    ips("64:ff9b::102:305", "64:ff9b::102:306"),
			wantVia: "64:ff9b::102:305",
		},
		{
			name: "DNS64 answer: NAT64 address dialed",
			in:   ips("64:ff9b::102:305", "1.2.3.5"),
			want: ips("64:ff9b::102:305"),
		},
		{
			name:    "ipv6 = false, A and AAAA: NAT64 form of the A record",
			matched: ipv4Only,
			in:      ips("2001:db8::5", "1.2.3.5"),
			want:    ips("64:ff9b::102:305"),
			wantVia: "64:ff9b::102:305",
		},
		{
			name:    "ipv6 = false, AAAA only: left to allowedAddrs",
			matched: ipv4Only,
			in:      ips("2001:db8::5"),
			want:    ips("2001:db8::5"),
		},
		{
			name:    "private A only: not found",
			in:      ips("10.0.0.1"),
			wantErr: ErrNoNAT64Address,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zerolog.New(&buf).Level(zerolog.DebugLevel)

			got, err := answerDialAddrs(logger, tc.matched, "example.com", tc.in, translator)

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
			if tc.wantVia == "" {
				assert.Empty(t, buf.String())
				return
			}
			assert.Equal(t,
				`{"level":"debug","name":"example.com","via":"`+tc.wantVia+
					`","message":"dial via nat64"}`+"\n",
				buf.String())
		})
	}

	t.Run("nil translator: unchanged", func(t *testing.T) {
		var buf bytes.Buffer
		logger := zerolog.New(&buf).Level(zerolog.DebugLevel)
		in := ips("2001:db8::5", "1.2.3.5", "10.0.0.1")

		got, err := answerDialAddrs(logger, ipv4Only, "example.com", in, nil)

		require.NoError(t, err)
		assert.Equal(t, in, got)
		assert.Empty(t, buf.String())
	})
}
