//go:build linux

package netconfig

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

func TestCaptureRunOf(t *testing.T) {
	info := linuxTestInfo(t, []netip.Prefix{
		netip.MustParsePrefix("2001:db8:1::/64"),
		netip.MustParsePrefix("2001:db8:2::/64"),
	})
	assert.Equal(t, captureRun{
		table: 0x53504400,
		prefs: map[netutil.Family][]uint32{
			netutil.FamilyV4: {32763, 32764, 32765},
			netutil.FamilyV6: {32762, 32763, 32764, 32765},
		},
	}, captureRunOf(info))

	info.IPv6MainRulePref, info.IPv6FromRulePrefs, info.IPv6CaptureRulePref = 0, nil, 0
	assert.Equal(t, captureRun{
		table: 0x53504400,
		prefs: map[netutil.Family][]uint32{netutil.FamilyV4: {32763, 32764, 32765}},
	}, captureRunOf(info))
}

func TestCaptureRunOf_IPv6Only(t *testing.T) {
	info := linuxTestInfoIPv6Only(
		t,
		[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")},
	)
	assert.Equal(t, captureRun{
		table: 0x53504400,
		prefs: map[netutil.Family][]uint32{netutil.FamilyV6: {32763, 32764, 32765}},
	}, captureRunOf(info))
}
