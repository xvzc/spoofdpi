//go:build linux

package netlink

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"golang.org/x/sys/unix"
)

// fibRuleHdrLen is the size of fib_rule_hdr of <linux/fib_rules.h>, which
// x/sys/unix lacks: family, dst_len, src_len, tos, table, res1, res2, action
// and a u32 of flags.
const fibRuleHdrLen = 12

// suppressPrefixlenUnset is the FRA_SUPPRESS_PREFIXLEN the kernel dumps for
// a rule without suppress_prefixlength: -1 as a u32.
const suppressPrefixlenUnset = 0xffffffff

// RuleActionToTable is the action of a rule that looks up a table
// (FR_ACT_TO_TBL).
const RuleActionToTable = unix.FR_ACT_TO_TBL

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
	attrs = appendAttr(attrs, unix.FRA_PRIORITY, u32(r.Priority))
	attrs = appendAttr(attrs, unix.FRA_TABLE, u32(r.Table))
	var srcLen uint8
	if r.Source.IsValid() {
		srcLen = uint8(r.Source.Bits())
		attrs = appendAttr(attrs, unix.FRA_SRC, r.Source.Addr().AsSlice())
	}
	if r.HasFirewallMark {
		attrs = appendAttr(attrs, unix.FRA_FWMARK, u32(r.FirewallMark))
	}
	if r.HasFirewallMask {
		attrs = appendAttr(attrs, unix.FRA_FWMASK, u32(r.FirewallMask))
	}
	if r.HasSuppressPrefixLength {
		attrs = appendAttr(attrs, unix.FRA_SUPPRESS_PREFIXLEN, u32(r.SuppressPrefixLength))
	}
	if r.HasProtocol {
		attrs = appendAttr(attrs, unix.FRA_PROTOCOL, []byte{r.Protocol})
	}

	typ := uint16(unix.RTM_DELRULE)
	action := r.Action
	if add {
		typ = unix.RTM_NEWRULE
		if action == 0 {
			action = unix.FR_ACT_TO_TBL
		}
	}
	var flags uint32
	if r.Invert {
		flags = unix.FIB_RULE_INVERT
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
	b := appendHeader(
		nil,
		fibRuleHdrLen,
		unix.RTM_GETRULE,
		unix.NLM_F_REQUEST|unix.NLM_F_DUMP,
		seq,
	)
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
		Invert: binary.NativeEndian.Uint32(data[8:12])&unix.FIB_RULE_INVERT != 0,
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
		case unix.FRA_PRIORITY:
			r.Priority, _ = u32(val)
		case unix.FRA_TABLE:
			if v, ok := u32(val); ok {
				r.Table = v
			}
		case unix.FRA_SRC:
			addr, ok := netip.AddrFromSlice(val)
			if !ok || netutil.FamilyOf(addr) != fam || srcLen > addr.BitLen() {
				srcErr = errors.New("netlink: rule with a bad source")
				return
			}
			r.Source = netip.PrefixFrom(addr, srcLen)
		case unix.FRA_FWMARK:
			r.FirewallMark, r.HasFirewallMark = u32(val)
		case unix.FRA_FWMASK:
			r.FirewallMask, r.HasFirewallMask = u32(val)
		case unix.FRA_SUPPRESS_PREFIXLEN:
			v, ok := u32(val)
			if ok && v != suppressPrefixlenUnset {
				r.SuppressPrefixLength, r.HasSuppressPrefixLength = v, true
			}
		case unix.FRA_PROTOCOL:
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
		if m.typ != unix.RTM_NEWRULE || len(m.data) == 0 ||
			m.data[0] != AddressFamily(fam) {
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
