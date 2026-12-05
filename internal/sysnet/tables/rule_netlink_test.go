package tables

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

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
