//go:build linux

package netlink

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xvzc/spoofdpi/internal/netutil"
)

// nlRuleHdr encodes a fib_rule_hdr followed by attrs.
func nlRuleHdr(
	family, srcLen, table, action uint8,
	flags uint32,
	attrs ...[]byte,
) []byte {
	b := []byte{family, 0, srcLen, 0, table, 0, 0, action}
	b = append(b, nlU32(flags)...)
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}

func nlU8Attr(typ uint16, v uint8) []byte { return nlAttr(typ, []byte{v}) }

// The rules spoofdpi's Linux TUN mode sets, tagged with protocol 213.
var (
	ruleP1 = RuleMessage{
		Family:                  netutil.FamilyV4,
		Priority:                32763,
		Table:                   254,
		Action:                  RuleActionToTable,
		SuppressPrefixLength:    0,
		HasSuppressPrefixLength: true,
		Protocol:                213,
		HasProtocol:             true,
	}
	ruleP2 = RuleMessage{
		Family:      netutil.FamilyV4,
		Priority:    32764,
		Table:       254,
		Action:      RuleActionToTable,
		Source:      netip.MustParsePrefix("192.168.1.10/32"),
		Protocol:    213,
		HasProtocol: true,
	}
	ruleP3 = RuleMessage{
		Family:          netutil.FamilyV4,
		Priority:        32765,
		Table:           0x53504401,
		Action:          RuleActionToTable,
		FirewallMask:    0xffffffff,
		HasFirewallMask: true,
		Protocol:        213,
		HasProtocol:     true,
	}
)

func TestEncodeRuleModify(t *testing.T) {
	tcs := []struct {
		name      string
		rule      RuleMessage
		add       bool
		wantTyp   uint16
		wantFlags uint16
		wantHdr   []byte
		wantAttrs [][]byte
	}{
		{
			name:      "add P3 sends the mask of a zero mark",
			rule:      ruleP3,
			add:       true,
			wantTyp:   rtmNewRule,
			wantFlags: addFlags,
			wantHdr:   nlRuleHdr(linuxAFInet, 0, 0, frActToTbl, 0),
			wantAttrs: [][]byte{
				nlAttr(fraPriority, nlU32(32765)),
				nlAttr(fraTable, nlU32(0x53504401)),
				nlAttr(fraFwmask, nlU32(0xffffffff)),
				nlU8Attr(fraProtocol, 213),
			},
		},
		{
			name:      "delete P3 carries pref, table, mask and protocol",
			rule:      ruleP3,
			wantTyp:   rtmDelRule,
			wantFlags: delFlags,
			wantHdr:   nlRuleHdr(linuxAFInet, 0, 0, frActToTbl, 0),
			wantAttrs: [][]byte{
				nlAttr(fraPriority, nlU32(32765)),
				nlAttr(fraTable, nlU32(0x53504401)),
				nlAttr(fraFwmask, nlU32(0xffffffff)),
				nlU8Attr(fraProtocol, 213),
			},
		},
		{
			name:      "add P1 with suppress_prefixlength 0",
			rule:      ruleP1,
			add:       true,
			wantTyp:   rtmNewRule,
			wantFlags: addFlags,
			wantHdr:   nlRuleHdr(linuxAFInet, 0, 0, frActToTbl, 0),
			wantAttrs: [][]byte{
				nlAttr(fraPriority, nlU32(32763)),
				nlAttr(fraTable, nlU32(254)),
				nlAttr(fraSuppressPrefixlen, nlU32(0)),
				nlU8Attr(fraProtocol, 213),
			},
		},
		{
			name:      "add P2 with a source",
			rule:      ruleP2,
			add:       true,
			wantTyp:   rtmNewRule,
			wantFlags: addFlags,
			wantHdr:   nlRuleHdr(linuxAFInet, 32, 0, frActToTbl, 0),
			wantAttrs: [][]byte{
				nlAttr(fraPriority, nlU32(32764)),
				nlAttr(fraTable, nlU32(254)),
				nlAttr(fraSrc, nlAddr("192.168.1.10")),
				nlU8Attr(fraProtocol, 213),
			},
		},
		{
			name: "add ipv6 inverted mark with defaults",
			rule: RuleMessage{
				Family:          netutil.FamilyV6,
				Priority:        100,
				Table:           51820,
				Invert:          true,
				FirewallMark:    0xca6c,
				HasFirewallMark: true,
			},
			add:       true,
			wantTyp:   rtmNewRule,
			wantFlags: addFlags,
			wantHdr:   nlRuleHdr(linuxAFInet6, 0, 0, frActToTbl, fibRuleInvert),
			wantAttrs: [][]byte{
				nlAttr(fraPriority, nlU32(100)),
				nlAttr(fraTable, nlU32(51820)),
				nlAttr(fraFwmark, nlU32(0xca6c)),
			},
		},
		{
			name:      "delete keeps a zero action",
			rule:      RuleMessage{Family: netutil.FamilyV6, Priority: 100},
			wantTyp:   rtmDelRule,
			wantFlags: delFlags,
			wantHdr:   nlRuleHdr(linuxAFInet6, 0, 0, 0, 0),
			wantAttrs: [][]byte{
				nlAttr(fraPriority, nlU32(100)),
				nlAttr(fraTable, nlU32(0)),
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			m := parseOneRequest(t, encodeRuleModify(13, tc.rule, tc.add))
			assert.Equal(t, tc.wantTyp, m.typ)
			assert.Equal(t, tc.wantFlags, m.flags)
			assert.Equal(t, uint32(13), m.seq)
			require.GreaterOrEqual(t, len(m.data), fibRuleHdrLen)
			assert.Equal(t, tc.wantHdr, m.data[:fibRuleHdrLen])
			var wantAttrs []byte
			for _, a := range tc.wantAttrs {
				wantAttrs = append(wantAttrs, a...)
			}
			assert.Equal(t, wantAttrs, m.data[fibRuleHdrLen:])
		})
	}
}

func TestEncodeRuleDump(t *testing.T) {
	m := parseOneRequest(t, encodeRuleDump(3, netutil.FamilyV6))
	assert.Equal(t, uint16(rtmGetRule), m.typ)
	assert.Equal(t, uint16(nlmFRequest|nlmFDump), m.flags)
	assert.Equal(t, uint32(3), m.seq)
	assert.Equal(t, nlRuleHdr(linuxAFInet6, 0, 0, 0, 0), m.data)
}

func TestRulesFromDump(t *testing.T) {
	msg := func(payload []byte) message {
		return message{typ: rtmNewRule, data: payload}
	}
	unsetSuppress := nlAttr(fraSuppressPrefixlen, nlU32(suppressPrefixlenUnset))

	tcs := []struct {
		name  string
		fam   netutil.Family
		reply []message
		want  []RuleMessage
	}{
		{
			name: "4.17+ kernel defaults and P1 to P3",
			fam:  netutil.FamilyV4,
			reply: []message{
				// 0: from all lookup local; pref 0 has no FRA_PRIORITY.
				msg(nlRuleHdr(linuxAFInet, 0, 255, frActToTbl, 0,
					nlAttr(fraTable, nlU32(255)),
					unsetSuppress,
					nlU8Attr(fraProtocol, 2),
				)),
				msg(nlRuleHdr(linuxAFInet, 0, 254, frActToTbl, 0,
					nlAttr(fraTable, nlU32(254)),
					nlAttr(fraSuppressPrefixlen, nlU32(0)),
					nlU8Attr(fraProtocol, 213),
					nlAttr(fraPriority, nlU32(32763)),
				)),
				msg(nlRuleHdr(linuxAFInet, 32, 254, frActToTbl, 0,
					nlAttr(fraTable, nlU32(254)),
					unsetSuppress,
					nlU8Attr(fraProtocol, 213),
					nlAttr(fraPriority, nlU32(32764)),
					nlAttr(fraSrc, nlAddr("192.168.1.10")),
				)),
				// The kernel dumps the mask of a zero mark, not the mark.
				msg(nlRuleHdr(linuxAFInet, 0, 252, frActToTbl, 0,
					nlAttr(fraTable, nlU32(0x53504401)),
					unsetSuppress,
					nlU8Attr(fraProtocol, 213),
					nlAttr(fraPriority, nlU32(32765)),
					nlAttr(fraFwmask, nlU32(0xffffffff)),
				)),
				// Another family and other message types are skipped.
				msg(nlRuleHdr(linuxAFInet6, 0, 254, frActToTbl, 0)),
				{typ: rtmNewRoute, data: nlRuleHdr(linuxAFInet, 0, 1, 0, 0)},
			},
			want: []RuleMessage{
				{
					Family:      netutil.FamilyV4,
					Table:       255,
					Action:      RuleActionToTable,
					Protocol:    2,
					HasProtocol: true,
				},
				ruleP1,
				ruleP2,
				ruleP3,
			},
		},
		{
			name: "pre-4.17 kernel without FRA_PROTOCOL",
			fam:  netutil.FamilyV4,
			reply: []message{
				msg(nlRuleHdr(linuxAFInet, 0, 254, frActToTbl, 0,
					nlAttr(fraTable, nlU32(254)),
					unsetSuppress,
					nlAttr(fraPriority, nlU32(32766)),
				)),
			},
			want: []RuleMessage{{
				Family:   netutil.FamilyV4,
				Priority: 32766,
				Table:    254,
				Action:   RuleActionToTable,
			}},
		},
		{
			name: "wg-quick rules: inverted mark without mask, and a nonzero mask",
			fam:  netutil.FamilyV6,
			reply: []message{
				msg(nlRuleHdr(linuxAFInet6, 0, 252, frActToTbl, fibRuleInvert,
					nlAttr(fraTable, nlU32(51820)),
					unsetSuppress,
					nlU8Attr(fraProtocol, 4),
					nlAttr(fraPriority, nlU32(32765)),
					nlAttr(fraFwmark, nlU32(0xca6c)),
					nlAttr(fraFwmask, nlU32(0xffffffff)),
				)),
				msg(nlRuleHdr(linuxAFInet6, 0, 0, frActToTbl, 0,
					nlAttr(fraPriority, nlU32(100)),
					nlAttr(fraFwmark, nlU32(0x1)),
					nlAttr(fraFwmask, nlU32(0xff)),
				)),
			},
			want: []RuleMessage{
				{
					Family:          netutil.FamilyV6,
					Priority:        32765,
					Table:           51820,
					Action:          RuleActionToTable,
					Invert:          true,
					FirewallMark:    0xca6c,
					HasFirewallMark: true,
					FirewallMask:    0xffffffff,
					HasFirewallMask: true,
					Protocol:        4,
					HasProtocol:     true,
				},
				{
					Family:          netutil.FamilyV6,
					Priority:        100,
					Action:          RuleActionToTable,
					FirewallMark:    0x1,
					HasFirewallMark: true,
					FirewallMask:    0xff,
					HasFirewallMask: true,
				},
			},
		},
		{
			name: "ipv6 source and other selectors",
			fam:  netutil.FamilyV6,
			reply: []message{
				msg(nlRuleHdr(linuxAFInet6, 64, 254, frActToTbl, 0,
					nlAttr(fraPriority, nlU32(200)),
					nlAttr(fraSrc, nlAddr("2001:db8::")),
					nlAttr(3, []byte("eth0\x00")), // FRA_IIFNAME
					nlAttr(20, make([]byte, 8)),   // FRA_UID_RANGE
					unsetSuppress,
					nlU8Attr(fraProtocol, 0),
				)),
			},
			want: []RuleMessage{{
				Family:          netutil.FamilyV6,
				Priority:        200,
				Table:           254,
				Action:          RuleActionToTable,
				Source:          netip.MustParsePrefix("2001:db8::/64"),
				HasProtocol:     true,
				OtherAttributes: []uint16{3, 20},
			}},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rulesFromDump(tc.reply, tc.fam)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("short message", func(t *testing.T) {
		_, err := rulesFromDump([]message{msg([]byte{linuxAFInet, 0})},
			netutil.FamilyV4)
		assert.Error(t, err)
	})
	t.Run("source of another family", func(t *testing.T) {
		_, err := rulesFromDump([]message{msg(nlRuleHdr(linuxAFInet, 32, 254,
			frActToTbl, 0, nlAttr(fraSrc, nlAddr("2001:db8::1"))))}, netutil.FamilyV4)
		assert.Error(t, err)
	})
	t.Run("encoded adds parse back", func(t *testing.T) {
		for _, want := range []RuleMessage{ruleP1, ruleP2, ruleP3} {
			m := parseOneRequest(t, encodeRuleModify(1, want, true))
			m.typ = rtmNewRule
			got, err := rulesFromDump([]message{m}, netutil.FamilyV4)
			require.NoError(t, err)
			assert.Equal(t, []RuleMessage{want}, got)
		}
	})
}
