package nat64

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ips(ss ...string) []net.IP {
	out := make([]net.IP, 0, len(ss))
	for _, s := range ss {
		out = append(out, net.ParseIP(s))
	}
	return out
}

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// ipStrings returns the text forms of ips, which compare an IPv4 address
// in its 4- and 16-byte forms as equal.
func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// newTestTranslator returns a Translator for the prefixes ss.
func newTestTranslator(t *testing.T, ss ...string) *Translator {
	t.Helper()
	var prefixes []Prefix
	for _, s := range ss {
		prefixes = append(prefixes, mustParsePrefix(t, s))
	}
	tr := NewTranslator(prefixes)
	require.NotNil(t, tr)
	return tr
}

func TestNewTranslator(t *testing.T) {
	assert.Nil(t, NewTranslator(nil))
	assert.False(t, NewTranslator(nil).Active())
	assert.True(t, newTestTranslator(t, "64:ff9b::/96").Active())
}

func TestTranslator_DialAddr(t *testing.T) {
	tr := newTestTranslator(t, "64:ff9b::/96")
	tcs := []struct {
		name string
		in   string
		want string
	}{
		{"global IPv4", "1.2.3.4", "64:ff9b::102:304"},
		{"IPv4-mapped", "::ffff:8.8.8.8", "64:ff9b::808:808"},
		{"private IPv4 kept", "192.168.1.1", "192.168.1.1"},
		{"loopback kept", "127.0.0.1", "127.0.0.1"},
		{"IPv6 kept", "2001:db8::1", "2001:db8::1"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, net.ParseIP(tc.want), tr.DialAddr(net.ParseIP(tc.in)))
		})
	}

	t.Run("nil receiver", func(t *testing.T) {
		var nilT *Translator
		ip := net.ParseIP("1.2.3.4")
		assert.Equal(t, ip, nilT.DialAddr(ip))
	})
}

func TestTranslator_DialAddrs(t *testing.T) {
	tr := newTestTranslator(t, "64:ff9b::/96")
	in := ips("2001:db8::1", "1.2.3.4", "10.0.0.1", "8.8.8.8")
	assert.Equal(t,
		ips("2001:db8::1", "64:ff9b::102:304", "10.0.0.1", "64:ff9b::808:808"),
		tr.DialAddrs(in),
	)
	assert.Equal(t, ips("2001:db8::1", "1.2.3.4", "10.0.0.1", "8.8.8.8"), in,
		"the input is left alone")

	t.Run("nil receiver", func(t *testing.T) {
		var nilT *Translator
		assert.Equal(t, in, nilT.DialAddrs(in))
	})
}

func TestTranslator_PolicyAddrs(t *testing.T) {
	tr := newTestTranslator(t, "64:ff9b::/96", "2001:db8:64::/96")
	tcs := []struct {
		name string
		in   []net.IP
		want []net.IP
	}{
		{
			name: "synthesizing prefix",
			in:   ips("64:ff9b::102:304"),
			want: ips("64:ff9b::102:304", "1.2.3.4"),
		},
		{
			name: "other prefix",
			in:   ips("2001:db8:64::808:808"),
			want: ips("2001:db8:64::808:808", "8.8.8.8"),
		},
		{
			name: "outside the prefixes",
			in:   ips("2001:db8::1", "10.0.0.1"),
			want: ips("2001:db8::1", "10.0.0.1"),
		},
		{
			name: "IPv4 address: NAT64 form first",
			in:   ips("1.2.3.4"),
			want: ips("64:ff9b::102:304", "1.2.3.4"),
		},
		{
			name: "mixed",
			in:   ips("2001:db8::1", "64:ff9b::808:808", "1.1.1.1"),
			want: ips(
				"2001:db8::1", "64:ff9b::808:808", "64:ff9b::101:101",
				"1.1.1.1", "8.8.8.8",
			),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, ipStrings(tc.want), ipStrings(tr.PolicyAddrs(tc.in)))
		})
	}

	t.Run("nil receiver", func(t *testing.T) {
		var nilT *Translator
		in := ips("64:ff9b::102:304")
		assert.Equal(t, in, nilT.PolicyAddrs(in))
	})
}

func TestTranslator_CountsAsIPv4(t *testing.T) {
	tr := newTestTranslator(t, "64:ff9b::/96", "2001:db8:64::/96")
	var nilT *Translator
	tcs := []struct {
		in      string
		want    bool
		wantNil bool
	}{
		{"1.2.3.4", true, true},
		{"::ffff:1.2.3.4", true, true},
		{"64:ff9b::102:304", true, false},
		{"2001:db8:64::102:304", true, false},
		{"2001:db8::1", false, false},
	}
	for _, tc := range tcs {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, tr.CountsAsIPv4(net.ParseIP(tc.in)))
			assert.Equal(t, tc.wantNil, nilT.CountsAsIPv4(net.ParseIP(tc.in)), "nil receiver")
		})
	}
}

func TestTranslator_SynthesizeAnswers(t *testing.T) {
	tr := newTestTranslator(t, "64:ff9b::/96")
	tcs := []struct {
		name string
		in   []netip.Addr
		want []netip.Addr
	}{
		{
			name: "IPv6 present: IPv4 dropped",
			in:   addrs("1.2.3.4", "2001:db8::1", "8.8.8.8", "2001:db8::2"),
			want: addrs("2001:db8::1", "2001:db8::2"),
		},
		{
			name: "IPv4 only: synthesized in order",
			in:   addrs("8.8.8.8", "1.2.3.4"),
			want: addrs("64:ff9b::808:808", "64:ff9b::102:304"),
		},
		{
			name: "untranslatable IPv4 dropped",
			in:   addrs("10.0.0.1", "1.2.3.4", "127.0.0.1"),
			want: addrs("64:ff9b::102:304"),
		},
		{
			name: "nothing translatable",
			in:   addrs("10.0.0.1", "192.168.1.1"),
			want: nil,
		},
		{
			name: "NAT64 address from DNS64 kept",
			in:   addrs("64:ff9b::102:304"),
			want: addrs("64:ff9b::102:304"),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tr.SynthesizeAnswers(tc.in))
		})
	}

	t.Run("input left alone", func(t *testing.T) {
		in := addrs("1.2.3.4", "2001:db8::1")
		_ = tr.SynthesizeAnswers(in)
		assert.Equal(t, addrs("1.2.3.4", "2001:db8::1"), in)
	})
	t.Run("nil receiver", func(t *testing.T) {
		var nilT *Translator
		in := addrs("1.2.3.4", "10.0.0.1")
		assert.Equal(t, in, nilT.SynthesizeAnswers(in))
	})
}
