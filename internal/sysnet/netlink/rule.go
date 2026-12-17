//go:build linux

package netlink

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
)

// Linux policy routing rule constants (<linux/rtnetlink.h>,
// <linux/fib_rules.h>); see netlink.go for why they are kept here.
const (
	rtmNewRule    = 32
	rtmDelRule    = 33
	rtmGetRule    = 34
	fibRuleHdrLen = 12

	fraSrc               = 2
	fraPriority          = 6
	fraFwmark            = 10
	fraSuppressPrefixlen = 14
	fraTable             = 15
	fraFwmask            = 16
	fraProtocol          = 21

	frActToTbl    = 1
	fibRuleInvert = 0x2

	// suppressPrefixlenUnset is the FRA_SUPPRESS_PREFIXLEN the kernel
	// dumps for a rule without suppress_prefixlength: -1 as a u32.
	suppressPrefixlenUnset = 0xffffffff
)

// RuleActionToTable is the action of a rule that looks up a table
// (FR_ACT_TO_TBL).
const RuleActionToTable = frActToTbl

// RuleMessage is a policy routing rule, as RTM_NEWRULE carries it. The Has
// fields report whether the attribute is there: a dump sets them, and a
// request sends only the attributes whose Has field is set.
type RuleMessage struct {
	Family netutil.Family
	// Priority is FRA_PRIORITY, which requests always send.
	Priority uint32
	// Table is FRA_TABLE, or the 8-bit table of the header without it.
	// Requests always send it as FRA_TABLE.
	Table uint32
	// Action is the fib_rule_hdr action. An add request sends
	// RuleActionToTable when it is zero.
	Action uint8
	// Invert is the FIB_RULE_INVERT flag.
	Invert bool
	// Source is FRA_SRC and src_len, or the zero Prefix for none.
	Source netip.Prefix
	// TOS is the fib_rule_hdr tos, the type of service.
	TOS uint8

	FirewallMark    uint32 // FRA_FWMARK
	HasFirewallMark bool
	FirewallMask    uint32 // FRA_FWMASK
	HasFirewallMask bool

	// SuppressPrefixLength is FRA_SUPPRESS_PREFIXLEN. A dumped value of
	// -1, which the kernel sends for none, leaves it unset.
	SuppressPrefixLength    uint32
	HasSuppressPrefixLength bool

	Protocol    uint8 // FRA_PROTOCOL
	HasProtocol bool

	// OtherAttributes are the types of the attributes of a dumped rule
	// that the fields above do not hold. Requests do not send them.
	OtherAttributes []uint16
}

// encodeRuleModify returns an RTM_NEWRULE (add) or RTM_DELRULE request for
// r. The table goes in FRA_TABLE, so that tables above 255 work.
func encodeRuleModify(seq uint32, r RuleMessage, add bool) []byte {
	u32 := func(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

	var attrs []byte
	attrs = appendAttr(attrs, fraPriority, u32(r.Priority))
	attrs = appendAttr(attrs, fraTable, u32(r.Table))
	var srcLen uint8
	if r.Source.IsValid() {
		srcLen = uint8(r.Source.Bits())
		attrs = appendAttr(attrs, fraSrc, r.Source.Addr().AsSlice())
	}
	if r.HasFirewallMark {
		attrs = appendAttr(attrs, fraFwmark, u32(r.FirewallMark))
	}
	if r.HasFirewallMask {
		attrs = appendAttr(attrs, fraFwmask, u32(r.FirewallMask))
	}
	if r.HasSuppressPrefixLength {
		attrs = appendAttr(attrs, fraSuppressPrefixlen, u32(r.SuppressPrefixLength))
	}
	if r.HasProtocol {
		attrs = appendAttr(attrs, fraProtocol, []byte{r.Protocol})
	}

	typ := uint16(rtmDelRule)
	action := r.Action
	if add {
		typ = rtmNewRule
		if action == 0 {
			action = frActToTbl
		}
	}
	var flags uint32
	if r.Invert {
		flags = fibRuleInvert
	}
	b := appendModifyHeader(nil, fibRuleHdrLen+len(attrs), typ, seq, add)
	b = append(b,
		AddressFamily(r.Family),
		0,      // dst_len
		srcLen, // src_len
		r.TOS,
		0,    // table: FRA_TABLE instead
		0, 0, // res1, res2
		action,
	)
	b = binary.NativeEndian.AppendUint32(b, flags)
	return append(b, attrs...)
}

// encodeRuleDump returns an RTM_GETRULE request that dumps the rules of
// fam.
func encodeRuleDump(seq uint32, fam netutil.Family) []byte {
	b := appendHeader(nil, fibRuleHdrLen, rtmGetRule, nlmFRequest|nlmFDump, seq)
	b = append(b, AddressFamily(fam))
	return append(b, make([]byte, fibRuleHdrLen-1)...)
}

// parseRule decodes data, the payload of an RTM_NEWRULE message of fam.
// FRA_TABLE, when present, overrides the 8-bit table of the header.
func parseRule(data []byte, fam netutil.Family) (RuleMessage, error) {
	if len(data) < fibRuleHdrLen {
		return RuleMessage{}, errors.New("netlink: short rule message")
	}
	r := RuleMessage{
		Family: fam,
		TOS:    data[3],
		Table:  uint32(data[4]),
		Action: data[7],
		Invert: binary.NativeEndian.Uint32(data[8:12])&fibRuleInvert != 0,
	}
	srcLen := int(data[2])
	u32 := func(val []byte) (uint32, bool) {
		if len(val) < 4 {
			return 0, false
		}
		return binary.NativeEndian.Uint32(val), true
	}
	var srcErr error
	err := walkAttrs(data[fibRuleHdrLen:], func(typ uint16, val []byte) {
		switch typ {
		case fraPriority:
			r.Priority, _ = u32(val)
		case fraTable:
			if v, ok := u32(val); ok {
				r.Table = v
			}
		case fraSrc:
			addr, ok := netip.AddrFromSlice(val)
			if !ok || netutil.FamilyOf(addr) != fam || srcLen > addr.BitLen() {
				srcErr = errors.New("netlink: rule with a bad source")
				return
			}
			r.Source = netip.PrefixFrom(addr, srcLen)
		case fraFwmark:
			r.FirewallMark, r.HasFirewallMark = u32(val)
		case fraFwmask:
			r.FirewallMask, r.HasFirewallMask = u32(val)
		case fraSuppressPrefixlen:
			v, ok := u32(val)
			if ok && v != suppressPrefixlenUnset {
				r.SuppressPrefixLength, r.HasSuppressPrefixLength = v, true
			}
		case fraProtocol:
			if len(val) >= 1 {
				r.Protocol, r.HasProtocol = val[0], true
			}
		default:
			r.OtherAttributes = append(r.OtherAttributes, typ)
		}
	})
	return r, errors.Join(err, srcErr)
}

// rulesFromDump decodes the rules of fam from reply, the answer to
// encodeRuleDump.
func rulesFromDump(reply []message, fam netutil.Family) ([]RuleMessage, error) {
	var rules []RuleMessage
	for _, m := range reply {
		if m.typ != rtmNewRule || len(m.data) == 0 || m.data[0] != AddressFamily(fam) {
			continue
		}
		r, err := parseRule(m.data, fam)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, nil
}
