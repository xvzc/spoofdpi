package tun

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/nat64"
	"github.com/xvzc/spoofdpi/internal/server"
)

type fakeAddAction struct {
	err error
	ran int
}

func (a *fakeAddAction) Run() error {
	a.ran++
	return a.err
}

func (a *fakeAddAction) String() string { return "fake add" }

func TestIPv6Switch_DefaultRefuses(t *testing.T) {
	var sw ipv6Switch
	assert.False(t, sw.on.Load())
}

func TestIPv6ForwardJob(t *testing.T) {
	var sw ipv6Switch
	job := ipv6ForwardJob(&sw)

	assert.True(t, job.Optional)
	assert.Equal(t, ipv6EgressGroup, job.Group)
	assert.Equal(t, "forward IPv6 in the TUN netstack", job.Apply.String())
	assert.Equal(t, "refuse IPv6 in the TUN netstack", job.Reset.String())

	assert.NoError(t, job.Apply.Run())
	assert.True(t, sw.on.Load())
	assert.NoError(t, job.Reset.Run())
	assert.False(t, sw.on.Load())
}

func TestIPv6CaptureStartAction_Run(t *testing.T) {
	tcs := []struct {
		name    string
		on      bool
		addErr  error
		wantLog string
		wantMsg string
	}{
		{
			name:    "forwarding logs info",
			on:      true,
			wantLog: `"level":"info"`,
			wantMsg: ipv6ForwardNotice,
		},
		{
			name:    "refusing logs warning",
			on:      false,
			wantLog: `"level":"warn"`,
			wantMsg: ipv6RejectWarning,
		},
		{name: "failed add logs nothing", on: true, addErr: errors.New("boom")},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			sw := &ipv6Switch{}
			sw.on.Store(tc.on)
			add := &fakeAddAction{err: tc.addErr}
			var action server.NetworkAction = ipv6CaptureStartAction{
				add: add, sw: sw, logger: zerolog.New(&buf),
			}

			err := action.Run()

			assert.Equal(t, tc.addErr, err)
			assert.Equal(t, 1, add.ran)
			assert.Equal(t, "fake add", action.String())
			if tc.wantLog == "" {
				assert.Empty(t, buf.String())
				return
			}
			assert.Contains(t, buf.String(), tc.wantLog)
			assert.Contains(t, buf.String(), tc.wantMsg)
		})
	}
}

func TestULAConflict(t *testing.T) {
	tcs := []struct {
		name      string
		addrs     map[int][]netip.Addr
		wantIface int
		wantFound bool
	}{
		{name: "none", addrs: map[int][]netip.Addr{}},
		{
			name:  "same interface is ignored",
			addrs: map[int][]netip.Addr{7: {netip.MustParseAddr("fd53:7064::1")}},
		},
		{
			name: "other interface inside the site",
			addrs: map[int][]netip.Addr{
				2: {netip.MustParseAddr("fe80::1")},
				3: {netip.MustParseAddr("fd53:7064:0:5::9")},
			},
			wantIface: 3, wantFound: true,
		},
		{
			name:      "zoned address inside the site",
			addrs:     map[int][]netip.Addr{4: {netip.MustParseAddr("fd53:7064::2%x")}},
			wantIface: 4, wantFound: true,
		},
		{
			name:  "4in6 address is not inside the site",
			addrs: map[int][]netip.Addr{4: {netip.MustParseAddr("::ffff:10.0.0.1")}},
		},
		{
			name: "lowest conflicting interface wins",
			addrs: map[int][]netip.Addr{
				9: {netip.MustParseAddr("fd53:7064::9")},
				3: {netip.MustParseAddr("fd53:7064::3")},
				5: {netip.MustParseAddr("fd53:7064::5")},
			},
			wantIface: 3, wantFound: true,
		},
		{
			name: "outside the site",
			addrs: map[int][]netip.Addr{
				2: {netip.MustParseAddr("fd53:7065::1"), netip.MustParseAddr("2001:db8::1")},
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			iface, found := ulaConflict(tc.addrs, 7)
			assert.Equal(t, tc.wantFound, found)
			assert.Equal(t, tc.wantIface, iface)
		})
	}
}

func TestTUNULA_InsideSite(t *testing.T) {
	assert.True(t, tunULA.IsSingleIP())
	assert.True(t, tunULASite.Contains(tunULA.Addr()))
	assert.NotEqual(t, ipv6CaptureGroup, ipv6EgressGroup)
}

func TestSelectNAT64Prefixes(t *testing.T) {
	var found []nat64.Prefix
	for _, s := range []string{
		"64:ff9b::/96",
		"::/96",
		"fe80::/64",
		"ff0e::/96",
		"fd53:7064::/48",
		"fd53:7064::/32",
		"fd53:7064:0:1::/64",
		"2001:db8:64::/96",
	} {
		p, err := nat64.ParsePrefix(s)
		require.NoError(t, err)
		found = append(found, p)
	}
	var logs bytes.Buffer

	got := SelectNAT64Prefixes(zerolog.New(&logs).Level(zerolog.DebugLevel), found)

	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("2001:db8:64::/96"),
	}, got)
	assert.Equal(
		t,
		6,
		bytes.Count(logs.Bytes(), []byte(`"message":"nat64 prefix ignored"`)),
	)
	assert.Contains(t, logs.String(), `"level":"info","prefix":"64:ff9b::/96",`+
		`"source":"ipv4only.arpa","message":"nat64"`)
	assert.Contains(t, logs.String(), "overlaps fd53:7064::/48, which the TUN uses")
	assert.Nil(t, SelectNAT64Prefixes(zerolog.Nop(), nil))
}
