package route

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
	"github.com/xvzc/spoofdpi/internal/testutil"
)

// TestRulesAndRoutes_Live dumps the real rules and routes, which needs no
// privileges.
func TestRulesAndRoutes_Live(t *testing.T) {
	for _, fam := range []netutil.Family{netutil.FamilyV4, netutil.FamilyV6} {
		rules, err := Rules(fam)
		require.NoError(t, err, fam)
		for _, r := range rules {
			t.Logf("rule: %s", r)
		}
		routes, err := List(fam)
		require.NoError(t, err, fam)
		t.Logf("%s: %d routes", fam, len(routes))
	}

	supported, err := RuleProtocolSupported()
	require.NoError(t, err)
	t.Logf("FRA_PROTOCOL supported: %v", supported)
}

// TestIsNotExist checks the errnos of missing objects against the kernel's
// answer, a syscall.Errno that the netlink package wraps.
func TestIsNotExist(t *testing.T) {
	kernelErr := func(errno syscall.Errno) error {
		return fmt.Errorf("delete: %w", fmt.Errorf("netlink: %w", errno))
	}
	for _, errno := range []syscall.Errno{
		syscall.EADDRNOTAVAIL, syscall.ENODEV, syscall.ENOENT, syscall.ESRCH,
	} {
		assert.True(t, IsNotExist(kernelErr(errno)), errno)
	}
	assert.False(t, IsNotExist(kernelErr(syscall.EEXIST)))
	assert.False(t, IsNotExist(kernelErr(syscall.EPERM)))
	assert.False(t, IsNotExist(nil))
}

// The tests below change the host's rules, routes and links. They use a
// preference, a table, protocol tags and a link name that nothing else is
// expected to use, refuse to run when any of them is taken, and remove
// what they add even when they fail.
const (
	testRulePref      uint32 = 27183
	testTable         uint32 = 0x7e570001
	testProtocol      uint8  = 249
	testOtherProtocol uint8  = 248
	testLinkName             = "spdtest0"
)

// skipWithoutIPv6 skips the test when the host has no IPv6 or has it
// disabled.
func skipWithoutIPv6(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	if err != nil {
		t.Skipf("no IPv6: %v", err)
	}
	if strings.TrimSpace(string(b)) == "1" {
		t.Skip("IPv6 is disabled")
	}
}

// skipIfIPv6Refused skips the test when err is the kernel refusing IPv6:
// EAFNOSUPPORT without IPv6 support, EACCES with IPv6 disabled on a link.
func skipIfIPv6Refused(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EACCES) {
		t.Skipf("IPv6 unavailable: %v", err)
	}
}

// isTestRule reports whether r is a rule that these tests add.
func isTestRule(r Rule) bool {
	return r.Priority == testRulePref &&
		(r.Protocol == testProtocol || r.Protocol == testOtherProtocol)
}

// rulesAt returns the rules of fam with preference pref.
func rulesAt(t *testing.T, fam netutil.Family, pref uint32) []Rule {
	t.Helper()
	rules, err := Rules(fam)
	skipIfIPv6Refused(t, err)
	require.NoError(t, err)
	return slices.DeleteFunc(rules, func(r Rule) bool { return r.Priority != pref })
}

// deleteTestRules deletes the rules of fam that these tests add, one at a
// time as a fresh dump shows them, and reports any that stay.
func deleteTestRules(t *testing.T, fam netutil.Family) {
	t.Helper()
	for range 16 {
		rules, err := Rules(fam)
		if err != nil {
			t.Errorf("cleanup: %v", err)
			return
		}
		i := slices.IndexFunc(rules, isTestRule)
		if i < 0 {
			return
		}
		if err := DeleteRule(rules[i]); err != nil && !IsNotExist(err) {
			t.Errorf("cleanup: %v", err)
			return
		}
	}
	t.Errorf("cleanup: test rules of %s stay", fam)
}

// cleanupTestRules deletes the rules of fam that these tests add when the
// test ends, in case the test failed before it did.
func cleanupTestRules(t *testing.T, fam netutil.Family) {
	t.Cleanup(func() { deleteTestRules(t, fam) })
}

// routesIn returns the routes of fam in table.
func routesIn(t *testing.T, fam netutil.Family, table uint32) []LinuxEntry {
	t.Helper()
	routes, err := List(fam)
	skipIfIPv6Refused(t, err)
	require.NoError(t, err)
	return slices.DeleteFunc(routes, func(r LinuxEntry) bool { return r.Table != table })
}

// cleanupRoute deletes r when the test ends, in case the test failed
// before it did. A route that is already gone is fine.
func cleanupRoute(t *testing.T, r LinuxEntry) {
	t.Cleanup(func() {
		if err := Delete(r); err != nil && !IsNotExist(err) {
			t.Errorf("cleanup: %v", err)
		}
	})
}

// requireRuleProtocol skips the test when the kernel drops rule tags.
func requireRuleProtocol(t *testing.T) {
	t.Helper()
	supported, err := RuleProtocolSupported()
	require.NoError(t, err)
	if !supported {
		t.Skip("the kernel does not keep FRA_PROTOCOL (Linux before 4.17)")
	}
}

// taggedTestRule returns r at testRulePref, looking up a table, with
// testProtocol.
func taggedTestRule(r Rule) Rule {
	r.Priority = testRulePref
	r.Action = RuleActionToTable
	r.Protocol, r.HasProtocol = testProtocol, true
	return r
}

func TestRuleModify_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	requireRuleProtocol(t)

	tcs := []struct {
		name string
		rule Rule
	}{
		{
			name: "ipv4 lookup main suppress_prefixlength 0",
			rule: taggedTestRule(Rule{
				Family:               netutil.FamilyV4,
				Table:                254,
				HasSuppressPrefixlen: true,
			}),
		},
		{
			name: "ipv4 from a host lookup main",
			rule: taggedTestRule(Rule{
				Family: netutil.FamilyV4,
				Table:  254,
				Src:    netip.MustParsePrefix("192.0.2.1/32"),
			}),
		},
		{
			name: "ipv4 fwmark 0/0xffffffff lookup a 32-bit table",
			rule: taggedTestRule(Rule{
				Family:    netutil.FamilyV4,
				Table:     testTable,
				Fwmask:    0xffffffff,
				HasFwmask: true,
			}),
		},
		{
			name: "ipv6 lookup main suppress_prefixlength 0",
			rule: taggedTestRule(Rule{
				Family:               netutil.FamilyV6,
				Table:                254,
				HasSuppressPrefixlen: true,
			}),
		},
		{
			name: "ipv6 fwmark 0/0xffffffff lookup a 32-bit table",
			rule: taggedTestRule(Rule{
				Family:    netutil.FamilyV6,
				Table:     testTable,
				Fwmask:    0xffffffff,
				HasFwmask: true,
			}),
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.rule
			if r.Family == netutil.FamilyV6 {
				skipWithoutIPv6(t)
			}
			require.Empty(t, rulesAt(t, r.Family, testRulePref),
				"preference %d is taken", testRulePref)
			cleanupTestRules(t, r.Family)

			err := AddRule(r)
			skipIfIPv6Refused(t, err)
			require.NoError(t, err)
			require.ErrorIs(t, AddRule(r), syscall.EEXIST)

			// A rule of the same shape with another tag, which the
			// delete must leave alone.
			twin := r
			twin.Protocol = testOtherProtocol
			err = AddRule(twin)
			hasTwin := err == nil
			if !hasTwin {
				require.ErrorIs(t, err, syscall.EEXIST)
				t.Log("the kernel takes rules that differ only in their tag as the same")
			}

			got := rulesAt(t, r.Family, testRulePref)
			for _, g := range got {
				t.Logf("dumped: %s", g)
			}
			want := []Rule{r}
			if hasTwin {
				want = append(want, twin)
			}
			assert.ElementsMatch(t, want, got)
			// The helper is conservative: with a twin at the same pref,
			// table and action, a delete may hit either rule.
			assert.Equal(t, hasTwin, RuleDeleteAmbiguous(r, got))

			require.NoError(t, DeleteRule(r))
			assert.ElementsMatch(t, want[1:], rulesAt(t, r.Family, testRulePref))
			err = DeleteRule(r)
			require.ErrorIs(t, err, syscall.ENOENT)
			assert.True(t, IsNotExist(err))

			if hasTwin {
				require.NoError(t, DeleteRule(twin))
			}
			assert.Empty(t, rulesAt(t, r.Family, testRulePref), "left behind")
		})
	}
}

// TestRuleDeleteFilter_RequireRoot adds a tagged rule and a twin that
// differs in one attribute the kernel's delete may take as a wildcard,
// deletes the rule, and checks that RuleDeleteAmbiguous reports every
// delete that hits the twin. It logs which rule the kernel removed, so the
// kernel's filter shows. The twin goes first when the kernel takes it, so
// that a wildcard shows.
func TestRuleDeleteFilter_RequireRoot(t *testing.T) {
	testutil.RequireRoot(t)
	requireRuleProtocol(t)

	base := taggedTestRule(Rule{
		Family:    netutil.FamilyV4,
		Table:     testTable,
		Fwmask:    0xffffffff,
		HasFwmask: true,
	})
	with := func(edit func(r *Rule)) Rule {
		r := base
		edit(&r)
		return r
	}
	marked := with(func(r *Rule) { r.Fwmark, r.HasFwmark = 0x1, true })
	fromHost := with(func(r *Rule) { r.Src = netip.MustParsePrefix("192.0.2.1/32") })
	inverted := with(func(r *Rule) { r.Invert = true })
	otherTag := with(func(r *Rule) { r.Protocol = testOtherProtocol })

	tcs := []struct {
		name   string
		target Rule
		twin   Rule
	}{
		{name: "mark 0 and a marked twin", target: base, twin: marked},
		{name: "mark 1 and an unmarked twin", target: marked, twin: base},
		{name: "no source and a twin from a host", target: base, twin: fromHost},
		{name: "a source and a twin from all", target: fromHost, twin: base},
		{name: "an inverted twin", target: base, twin: inverted},
		// Shows whether this kernel compares the tag; RuleDeleteAmbiguous
		// does not rely on it.
		{name: "a twin with another tag", target: base, twin: otherTag},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			fam := tc.target.Family
			require.Empty(t, rulesAt(t, fam, testRulePref),
				"preference %d is taken", testRulePref)
			cleanupTestRules(t, fam)

			order, ok := addRulePair(t, tc.twin, tc.target)
			if !ok {
				order, ok = addRulePair(t, tc.target, tc.twin)
			}
			if !ok {
				t.Logf("outcome: the kernel takes %s and %s as the same rule",
					tc.target, tc.twin)
				return
			}

			dump := rulesAt(t, fam, testRulePref)
			for _, r := range dump {
				t.Logf("dumped: %s", r)
			}
			require.Len(t, dump, 2)
			i := slices.IndexFunc(dump, func(r Rule) bool { return rulesEqual(r, tc.target) })
			require.GreaterOrEqual(t, i, 0, "target %s not in the dump", tc.target)
			target := dump[i]
			ambiguous := RuleDeleteAmbiguous(target, dump)

			require.NoError(t, DeleteRule(target))
			after := rulesAt(t, fam, testRulePref)
			require.Len(t, after, 1)
			deleted := dump[0]
			if rulesEqual(after[0], dump[0]) {
				deleted = dump[1]
			}
			hitTwin := !rulesEqual(deleted, target)
			t.Logf("outcome: added %s; ambiguous=%v; the delete removed the %s",
				order, ambiguous, map[bool]string{true: "twin", false: "target"}[hitTwin])
			if hitTwin {
				assert.True(t, ambiguous, "the delete hit the twin")
			}

			deleteTestRules(t, fam)
			assert.Empty(t, rulesAt(t, fam, testRulePref), "left behind")
		})
	}
}

// addRulePair adds first and then second. It reports false, with neither
// rule left, when the kernel refuses second as a duplicate of first.
func addRulePair(t *testing.T, first, second Rule) (order string, ok bool) {
	t.Helper()
	require.NoError(t, AddRule(first))
	err := AddRule(second)
	if errors.Is(err, syscall.EEXIST) {
		deleteTestRules(t, first.Family)
		return "", false
	}
	require.NoError(t, err)
	return first.String() + " then " + second.String(), true
}

// addDummyLink creates a dummy link named testLinkName with ip and deletes
// it when the test ends. It skips the test when ip or the dummy driver is
// missing.
func addDummyLink(t *testing.T) *net.Interface {
	t.Helper()
	if _, err := net.InterfaceByName(testLinkName); err == nil {
		t.Fatalf("link %s exists", testLinkName)
	}
	bin, err := exec.LookPath("ip")
	if err != nil {
		t.Skip("ip not found")
	}
	out, err := exec.Command(bin, "link", "add", testLinkName, "type", "dummy").
		CombinedOutput()
	if err != nil {
		t.Skipf("ip link add %s type dummy: %v: %s", testLinkName, err, out)
	}
	t.Cleanup(func() {
		out, err := exec.Command(bin, "link", "del", testLinkName).CombinedOutput()
		if err != nil {
			t.Errorf("cleanup: ip link del %s: %v: %s", testLinkName, err, out)
		}
	})
	link, err := net.InterfaceByName(testLinkName)
	require.NoError(t, err)
	return link
}

// The rules spoofdpi's Linux TUN mode sets, tagged with protocol 213.
var (
	ruleP1 = Rule{
		Family:               netutil.FamilyV4,
		Priority:             32763,
		Table:                254,
		Action:               RuleActionToTable,
		SuppressPrefixlen:    0,
		HasSuppressPrefixlen: true,
		Protocol:             213,
		HasProtocol:          true,
	}
	ruleP2 = Rule{
		Family:      netutil.FamilyV4,
		Priority:    32764,
		Table:       254,
		Action:      RuleActionToTable,
		Src:         netip.MustParsePrefix("192.168.1.10/32"),
		Protocol:    213,
		HasProtocol: true,
	}
	ruleP3 = Rule{
		Family:      netutil.FamilyV4,
		Priority:    32765,
		Table:       0x53504401,
		Action:      RuleActionToTable,
		Fwmask:      0xffffffff,
		HasFwmask:   true,
		Protocol:    213,
		HasProtocol: true,
	}
)

// TestRuleMessageConversion checks that every field of a Rule reaches the
// netlink message that AddRule and DeleteRule send, and that a dumped
// message converts back to the same Rule.
func TestRuleMessageConversion(t *testing.T) {
	full := Rule{
		Family:               netutil.FamilyV6,
		Priority:             200,
		Table:                51820,
		Action:               6,
		Invert:               true,
		Src:                  netip.MustParsePrefix("2001:db8::/64"),
		TOS:                  4,
		Fwmark:               0xca6c,
		HasFwmark:            true,
		Fwmask:               0xff,
		HasFwmask:            true,
		SuppressPrefixlen:    8,
		HasSuppressPrefixlen: true,
		Protocol:             213,
		HasProtocol:          true,
		OtherAttrs:           []uint16{3, 20},
	}
	assert.Equal(t, netlink.RuleMessage{
		Family:                  netutil.FamilyV6,
		Priority:                200,
		Table:                   51820,
		Action:                  6,
		Invert:                  true,
		Source:                  netip.MustParsePrefix("2001:db8::/64"),
		TOS:                     4,
		FirewallMark:            0xca6c,
		HasFirewallMark:         true,
		FirewallMask:            0xff,
		HasFirewallMask:         true,
		SuppressPrefixLength:    8,
		HasSuppressPrefixLength: true,
		Protocol:                213,
		HasProtocol:             true,
		OtherAttributes:         []uint16{3, 20},
	}, netlinkRuleMessage(full))

	for _, r := range []Rule{full, ruleP1, ruleP2, ruleP3, {}} {
		assert.Equal(t, r, ruleFromMessage(netlinkRuleMessage(r)), r.String())
	}
}

func TestRuleString(t *testing.T) {
	assert.Equal(t,
		"ipv4 pref 32765 from all fwmark 0x0/0xffffffff lookup 1397769217 proto 213",
		ruleP3.String())
	assert.Equal(t,
		"ipv4 pref 32763 from all lookup 254 suppress_prefixlength 0 proto 213",
		ruleP1.String())
	assert.Equal(t,
		"ipv6 pref 200 not from 2001:db8::/64 attrs [3] action 6 table 0",
		Rule{
			Family:     netutil.FamilyV6,
			Priority:   200,
			Invert:     true,
			Src:        netip.MustParsePrefix("2001:db8::/64"),
			Action:     6,
			OtherAttrs: []uint16{3},
		}.String())
}

func TestCheckRuleDelete(t *testing.T) {
	with := func(edit func(r *Rule)) Rule {
		r := ruleP3
		edit(&r)
		return r
	}

	tcs := []struct {
		name    string
		rule    Rule
		wantErr bool
	}{
		{name: "tagged rule", rule: ruleP3},
		{
			name:    "no preference",
			rule:    with(func(r *Rule) { r.Priority = 0 }),
			wantErr: true,
		},
		{name: "no table", rule: with(func(r *Rule) { r.Table = 0 }), wantErr: true},
		{name: "no action", rule: with(func(r *Rule) { r.Action = 0 }), wantErr: true},
		{
			name:    "no protocol attribute",
			rule:    with(func(r *Rule) { r.HasProtocol = false }),
			wantErr: true,
		},
		{name: "protocol 0", rule: with(func(r *Rule) { r.Protocol = 0 }), wantErr: true},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRuleDelete(tc.rule)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestRuleDeleteAmbiguous(t *testing.T) {
	with := func(r Rule, edit func(r *Rule)) Rule {
		edit(&r)
		return r
	}
	markedP3 := with(ruleP3, func(r *Rule) { r.Fwmark, r.HasFwmark = 0x1, true })

	tcs := []struct {
		name   string
		target Rule
		dump   []Rule
		want   bool
	}{
		{name: "empty dump", target: ruleP3},
		{name: "only the target", target: ruleP3, dump: []Rule{ruleP1, ruleP2, ruleP3}},
		{
			name:   "a sent mark of 0 is the dumped rule",
			target: with(ruleP3, func(r *Rule) { r.HasFwmark = true }),
			dump:   []Rule{ruleP3},
		},
		{
			name:   "a zero mark matches a marked twin with the same mask",
			target: ruleP3,
			dump:   []Rule{markedP3, ruleP3},
			want:   true,
		},
		{
			name:   "a nonzero mark matches an unmarked twin",
			target: markedP3,
			dump:   []Rule{ruleP3, markedP3},
			want:   true,
		},
		{
			name:   "a twin with another mask matches",
			target: ruleP3,
			dump: []Rule{
				with(ruleP3, func(r *Rule) { r.Fwmask = 0xff }),
				ruleP3,
			},
			want: true,
		},
		{
			name:   "no source matches a twin with one",
			target: with(ruleP2, func(r *Rule) { r.Src = netip.Prefix{} }),
			dump: []Rule{
				ruleP2,
				with(ruleP2, func(r *Rule) { r.Src = netip.Prefix{} }),
			},
			want: true,
		},
		{
			name:   "a source matches a twin without one",
			target: ruleP2,
			dump:   []Rule{with(ruleP2, func(r *Rule) { r.Src = netip.Prefix{} }), ruleP2},
			want:   true,
		},
		{
			name:   "invert is not compared",
			target: ruleP3,
			dump:   []Rule{with(ruleP3, func(r *Rule) { r.Invert = true }), ruleP3},
			want:   true,
		},
		{
			name:   "selectors the delete does not send are not compared",
			target: ruleP3,
			dump: []Rule{
				with(ruleP3, func(r *Rule) { r.OtherAttrs = []uint16{3} }),
				ruleP3,
			},
			want: true,
		},
		{
			name:   "an absent suppress_prefixlength matches a twin with one",
			target: with(ruleP1, func(r *Rule) { r.HasSuppressPrefixlen = false }),
			dump:   []Rule{ruleP1},
			want:   true,
		},
		{
			name:   "a suppress_prefixlength matches a twin without one",
			target: ruleP1,
			dump: []Rule{
				with(ruleP1, func(r *Rule) { r.HasSuppressPrefixlen = false }),
				ruleP1,
			},
			want: true,
		},
		{
			name:   "a twin with another tag matches",
			target: ruleP3,
			dump:   []Rule{with(ruleP3, func(r *Rule) { r.Protocol = 4 }), ruleP3},
			want:   true,
		},
		{
			name:   "other tables, actions, preferences and families are left",
			target: ruleP3,
			dump: []Rule{
				with(ruleP3, func(r *Rule) { r.Action = 2 }),
				with(ruleP3, func(r *Rule) { r.Table = 254 }),
				with(ruleP3, func(r *Rule) { r.Family = netutil.FamilyV6 }),
				with(ruleP3, func(r *Rule) { r.Priority = 1 }),
				ruleP3,
			},
		},
		{
			name:   "target missing but another rule matches",
			target: ruleP3,
			dump:   []Rule{markedP3},
			want:   true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, RuleDeleteAmbiguous(tc.target, tc.dump))
		})
	}
}

func TestCheckRuleAdd(t *testing.T) {
	assert.NoError(t, checkRuleAdd(ruleP3))
	noPref := ruleP3
	noPref.Priority = 0
	assert.Error(t, checkRuleAdd(noPref))
}
