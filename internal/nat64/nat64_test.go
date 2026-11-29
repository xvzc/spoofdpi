package nat64

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustParsePrefix(t *testing.T, s string) Prefix {
	t.Helper()
	p, err := ParsePrefix(s)
	require.NoError(t, err)
	return p
}

func TestParsePrefix(t *testing.T) {
	tcs := []struct {
		in      string
		wantErr bool
	}{
		{"64:ff9b::/96", false},
		{"2001:db8::/32", false},
		{"2001:db8:100::/40", false},
		{"2001:db8:122::/48", false},
		{"2001:db8:122:300::/56", false},
		{"2001:db8:122:344::/64", false},
		{"2001:db8:122:344::/80", true},
		{"2001:db8::/33", true},
		{"64:ff9b::1/96", true},
		{"2001:db8:0:0:100::/96", true},
		{"::ffff:0:0/96", true},
		{"192.0.2.0/24", true},
		{"not a prefix", true},
	}
	for _, tc := range tcs {
		t.Run(tc.in, func(t *testing.T) {
			p, err := ParsePrefix(tc.in)
			if tc.wantErr {
				assert.Error(t, err)
				assert.Equal(t, Prefix{}, p)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, netip.MustParsePrefix(tc.in), p.Prefix())
		})
	}
}

func TestPrefix_Contains(t *testing.T) {
	p := mustParsePrefix(t, "64:ff9b::/96")
	assert.True(t, p.Contains(netip.MustParseAddr("64:ff9b::c000:221")))
	assert.False(t, p.Contains(netip.MustParseAddr("64:ff9b:1::c000:221")))
	assert.False(t, p.Contains(netip.MustParseAddr("192.0.2.33")))
	assert.False(t, Prefix{}.Contains(netip.MustParseAddr("64:ff9b::c000:221")))
}

// The examples of RFC 6052, section 2.4, which embed 192.0.2.33.
func TestPrefix_Extract(t *testing.T) {
	tcs := []struct {
		prefix string
		addr   string
	}{
		{"2001:db8::/32", "2001:db8:c000:221::"},
		{"2001:db8:100::/40", "2001:db8:1c0:2:21::"},
		{"2001:db8:122::/48", "2001:db8:122:c000:2:2100::"},
		{"2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"},
		{"2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"},
		{"2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"},
		{"64:ff9b::/96", "64:ff9b::192.0.2.33"},
	}
	for _, tc := range tcs {
		t.Run(tc.prefix, func(t *testing.T) {
			v4, ok := mustParsePrefix(t, tc.prefix).Extract(netip.MustParseAddr(tc.addr))
			require.True(t, ok)
			assert.Equal(t, netip.MustParseAddr("192.0.2.33"), v4)
		})
	}
}

func TestPrefix_ExtractRefuses(t *testing.T) {
	tcs := []struct {
		name   string
		prefix string
		addr   string
	}{
		{"outside the prefix", "64:ff9b::/96", "64:ff9b:1::c000:221"},
		{"u-octet set below 96", "2001:db8::/32", "2001:db8:c000:221:100::"},
		{"IPv4 address", "64:ff9b::/96", "192.0.2.33"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, ok := mustParsePrefix(t, tc.prefix).Extract(netip.MustParseAddr(tc.addr))
			assert.False(t, ok)
		})
	}
}

// lookupOf returns a LookupFunc that answers with addrs and err, and
// records the hosts it is asked for in asked.
func lookupOf(asked *[]string, err error, addrs ...string) LookupFunc {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		*asked = append(*asked, host)
		if err != nil {
			return nil, err
		}
		out := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

func TestDiscover(t *testing.T) {
	tcs := []struct {
		name  string
		addrs []string
		want  []string
	}{
		{
			name:  "well-known prefix",
			addrs: []string{"64:ff9b::c000:aa", "64:ff9b::c000:ab"},
			want:  []string{"64:ff9b::/96"},
		},
		{
			name:  "one answer",
			addrs: []string{"64:ff9b::192.0.0.171"},
			want:  []string{"64:ff9b::/96"},
		},
		{
			name:  "network-specific /64",
			addrs: []string{"2001:db8:122:344:c0:0:aa00:0"},
			want:  []string{"2001:db8:122:344::/64"},
		},
		{
			name:  "network-specific /40",
			addrs: []string{"2001:db8:1c0:0:ab::"},
			want:  []string{"2001:db8:100::/40"},
		},
		{
			name: "two prefixes",
			addrs: []string{
				"2001:db8:64::c000:aa",
				"64:ff9b::c000:aa",
				"2001:db8:64::c000:ab",
				"64:ff9b::c000:ab",
			},
			want: []string{"2001:db8:64::/96", "64:ff9b::/96"},
		},
		{
			name:  "duplicate answers",
			addrs: []string{"64:ff9b::c000:aa", "64:ff9b::c000:aa"},
			want:  []string{"64:ff9b::/96"},
		},
		{
			name:  "answers without a well-known address are skipped",
			addrs: []string{"64:ff9b::c000:221", "64:ff9b:1::c000:aa"},
			want:  []string{"64:ff9b:1::/96"},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			got, err := Discover(context.Background(), lookupOf(&asked, nil, tc.addrs...))
			require.NoError(t, err)
			want := make([]Prefix, 0, len(tc.want))
			for _, w := range tc.want {
				want = append(want, mustParsePrefix(t, w))
			}
			assert.Equal(t, want, got)
			assert.Equal(t, []string{"ipv4only.arpa"}, asked)
		})
	}
}

func TestDiscover_Fails(t *testing.T) {
	nxdomain := &net.DNSError{Err: "no such host", Name: DiscoveryHost, IsNotFound: true}
	tcs := []struct {
		name  string
		err   error
		addrs []string
	}{
		{"no answer", nil, nil},
		{
			"wrong well-known address",
			nil,
			[]string{"64:ff9b::c000:ac", "64:ff9b::c000:221"},
		},
		{"u-octet set", nil, []string{"2001:db8:c000:aa:100::"}},
		{"NXDOMAIN", nxdomain, nil},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			got, err := Discover(context.Background(), lookupOf(&asked, tc.err, tc.addrs...))
			assert.Error(t, err)
			assert.Nil(t, got)
			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
			}
		})
	}
}

// An address that holds a well-known address at two positions is
// ambiguous and yields no prefix.
func TestDiscover_AmbiguousAnswer(t *testing.T) {
	// 192.0.0.170 at /32 (bytes 4-7) and at /96 (bytes 12-15).
	ambiguous := "2001:db8:c000:aa::c000:aa"
	var asked []string
	_, err := Discover(context.Background(), lookupOf(&asked, nil, ambiguous))
	assert.Error(t, err)

	got, err := Discover(
		context.Background(),
		lookupOf(&asked, nil, ambiguous, "64:ff9b::c000:ab"),
	)
	require.NoError(t, err)
	assert.Equal(t, []Prefix{mustParsePrefix(t, "64:ff9b::/96")}, got)
}

func TestDiscover_Timeout(t *testing.T) {
	var deadline time.Time
	blocking := func(ctx context.Context, _ string) ([]netip.Addr, error) {
		deadline, _ = ctx.Deadline()
		<-ctx.Done()
		return nil, ctx.Err()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Discover(ctx, blocking)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), time.Second)

	// Without a deadline of its own, the lookup gets DiscoveryTimeout.
	quick, cancelQuick := context.WithCancel(context.Background())
	cancelQuick()
	start = time.Now()
	_, err = Discover(quick, blocking)
	assert.ErrorIs(t, err, context.Canceled)
	assert.WithinDuration(t, start.Add(DiscoveryTimeout), deadline, time.Second)
}

func TestDiscover_FailedLookup(t *testing.T) {
	var asked []string
	_, err := Discover(context.Background(), lookupOf(&asked, errors.New("boom")))
	assert.ErrorContains(t, err, "boom")
}

func TestCheckUsable(t *testing.T) {
	tcs := []struct {
		prefix string
		ok     bool
	}{
		{"64:ff9b::/96", true},
		{"64:ff9b:1::/48", true},
		{"64:ff9b:1:2::/64", true},
		{"64:ff9b:2::/48", false},
		{"64::/32", false},
		{"64:ff9b::/32", false},
		{"2001:db8:64::/96", true},
		{"fd00:64::/64", true},
		{"::/96", false},
		{"::/32", false},
		{"0:ff9b::/96", false},
		{"fe80::/96", false},
		{"febf:ffff::/32", false},
		{"ff02::/96", false},
	}
	for _, tc := range tcs {
		t.Run(tc.prefix, func(t *testing.T) {
			err := CheckUsable(mustParsePrefix(t, tc.prefix))
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}
