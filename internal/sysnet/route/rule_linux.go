package route

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

// RuleActionToTable is the action of a rule that looks up a table
// (FR_ACT_TO_TBL), the `lookup` of `ip rule`.
const RuleActionToTable uint8 = netlink.RuleActionToTable

// Rule is a Linux policy routing rule, as RTM_NEWRULE carries it. The Has
// fields report whether the attribute is there: a dump sets them from the
// kernel's reply, and AddRule and DeleteRule send only the attributes whose
// Has field is set. A delete is not exact: see RuleDeleteAmbiguous.
type Rule struct {
	Family netutil.Family
	// Priority is the rule's preference (FRA_PRIORITY). AddRule and
	// DeleteRule refuse 0 and always send it, so the kernel never picks
	// one.
	Priority uint32
	// Table is the table the rule looks up (FRA_TABLE), which may be above
	// 255.
	Table uint32
	// Action is the fib_rule_hdr action. AddRule sends RuleActionToTable
	// when it is zero.
	Action uint8
	// Invert reports the `not` of `ip rule` (FIB_RULE_INVERT). The
	// kernel's delete does not compare it.
	Invert bool
	// Src is the source prefix the rule selects (FRA_SRC and src_len), or
	// the zero Prefix for any source.
	Src netip.Prefix
	// TOS is the type of service the rule selects, or 0 for any.
	TOS uint8

	// Fwmark is the mark the rule selects (FRA_FWMARK). The kernel does
	// not dump a mark of 0, so a dumped rule for unmarked packets has
	// HasFwmark false and only the mask.
	Fwmark    uint32
	HasFwmark bool
	// Fwmask is the mask of Fwmark (FRA_FWMASK). Without it, the kernel
	// uses 0xffffffff for a nonzero mark and 0 for a zero mark, and a
	// mark and mask of 0 match every packet, so a rule for unmarked
	// packets has to send it.
	Fwmask    uint32
	HasFwmask bool

	SuppressPrefixlen    uint32
	HasSuppressPrefixlen bool

	// Protocol is the tag of the rule's origin (FRA_PROTOCOL). Kernels
	// before 4.17 neither keep nor dump it.
	Protocol    uint8
	HasProtocol bool

	// OtherAttrs are the types of the attributes of a dumped rule that the
	// fields above do not hold, such as FRA_DST, FRA_IIFNAME,
	// FRA_OIFNAME or FRA_UID_RANGE: selectors that make the rule
	// narrower. AddRule and DeleteRule do not send them.
	OtherAttrs []uint16
}

func (r Rule) String() string {
	s := fmt.Sprintf("%s pref %d", r.Family, r.Priority)
	if r.Invert {
		s += " not"
	}
	if r.Src.IsValid() {
		s += " from " + r.Src.String()
	} else {
		s += " from all"
	}
	if r.TOS != 0 {
		s += fmt.Sprintf(" tos %#x", r.TOS)
	}
	if r.HasFwmark || r.HasFwmask {
		s += fmt.Sprintf(" fwmark %#x", r.Fwmark)
		if r.HasFwmask {
			s += fmt.Sprintf("/%#x", r.Fwmask)
		}
	}
	if len(r.OtherAttrs) > 0 {
		s += fmt.Sprintf(" attrs %v", r.OtherAttrs)
	}
	if r.Action == RuleActionToTable || r.Action == 0 {
		s += fmt.Sprintf(" lookup %d", r.Table)
	} else {
		s += fmt.Sprintf(" action %d table %d", r.Action, r.Table)
	}
	if r.HasSuppressPrefixlen {
		s += fmt.Sprintf(" suppress_prefixlength %d", r.SuppressPrefixlen)
	}
	if r.HasProtocol {
		s += fmt.Sprintf(" proto %d", r.Protocol)
	}
	return s
}

// checkRuleAdd returns an error when r has no preference: the kernel
// would pick one, and a later delete could not name the rule.
func checkRuleAdd(r Rule) error {
	if r.Priority == 0 {
		return errors.New("no preference")
	}
	return nil
}

// checkRuleDelete returns an error when r is not a tagged rule of a chosen
// preference, table and action: the kernel takes a zero table, action or
// protocol as any, so such a delete could remove a rule that someone else
// added.
func checkRuleDelete(r Rule) error {
	switch {
	case r.Priority == 0:
		return errors.New("no preference")
	case r.Table == 0:
		return errors.New("no table")
	case r.Action == 0:
		return errors.New("no action")
	case !r.HasProtocol || r.Protocol == 0:
		return errors.New("no protocol tag")
	}
	return nil
}

// netlinkRuleMessage returns r as netlink sends it.
func netlinkRuleMessage(r Rule) netlink.RuleMessage {
	return netlink.RuleMessage{
		Family:                  r.Family,
		Priority:                r.Priority,
		Table:                   r.Table,
		Action:                  r.Action,
		Invert:                  r.Invert,
		Source:                  r.Src,
		TOS:                     r.TOS,
		FirewallMark:            r.Fwmark,
		HasFirewallMark:         r.HasFwmark,
		FirewallMask:            r.Fwmask,
		HasFirewallMask:         r.HasFwmask,
		SuppressPrefixLength:    r.SuppressPrefixlen,
		HasSuppressPrefixLength: r.HasSuppressPrefixlen,
		Protocol:                r.Protocol,
		HasProtocol:             r.HasProtocol,
		OtherAttributes:         r.OtherAttrs,
	}
}

// ruleFromMessage returns the Rule of m, a dumped rule.
func ruleFromMessage(m netlink.RuleMessage) Rule {
	return Rule{
		Family:               m.Family,
		Priority:             m.Priority,
		Table:                m.Table,
		Action:               m.Action,
		Invert:               m.Invert,
		Src:                  m.Source,
		TOS:                  m.TOS,
		Fwmark:               m.FirewallMark,
		HasFwmark:            m.HasFirewallMark,
		Fwmask:               m.FirewallMask,
		HasFwmask:            m.HasFirewallMask,
		SuppressPrefixlen:    m.SuppressPrefixLength,
		HasSuppressPrefixlen: m.HasSuppressPrefixLength,
		Protocol:             m.Protocol,
		HasProtocol:          m.HasProtocol,
		OtherAttrs:           m.OtherAttributes,
	}
}

// RuleDeleteAmbiguous reports whether DeleteRule(target) could delete a
// rule of dump, a fresh Rules dump of target's family, other than target:
// when the delete filter may match more than one rule of dump, or one rule
// that is not target. Pass a rule of dump as target: a rule that only
// resembles one, such as one without the protocol that the kernel dumps,
// counts as another rule.
//
// It is strictly conservative, so that it holds on every kernel from 4.17
// on: any other rule of target's preference, table and action counts as a
// possible match, whatever its mark, mask, source, TOS, invert flag,
// suppress_prefixlength, protocol or other selectors. Kernels differ in
// which of these the delete compares; older ones may compare neither
// suppress_prefixlength nor the protocol.
func RuleDeleteAmbiguous(target Rule, dump []Rule) bool {
	var matches []Rule
	for _, r := range dump {
		if ruleDeleteMayMatch(target, r) {
			matches = append(matches, r)
		}
	}
	return len(matches) > 1 || len(matches) == 1 && !rulesEqual(matches[0], target)
}

// ruleDeleteMayMatch reports whether a delete of filter, as DeleteRule
// sends it, may remove r on some kernel (rule_find in
// net/core/fib_rules.c): r has filter's family and preference, and its
// table and action unless filter leaves them zero, which match any value.
// Every other attribute is taken as a possible wildcard.
func ruleDeleteMayMatch(filter, r Rule) bool {
	if r.Family != filter.Family || r.Priority != filter.Priority {
		return false
	}
	if filter.Action != 0 && r.Action != filter.Action {
		return false
	}
	return filter.Table == 0 || r.Table == filter.Table
}

// ruleMark returns the mark the kernel keeps for r.
func ruleMark(r Rule) uint32 {
	if r.HasFwmark {
		return r.Fwmark
	}
	return 0
}

// ruleMask returns the mask the kernel keeps for r: FRA_FWMASK, or else
// 0xffffffff for a nonzero mark.
func ruleMask(r Rule) uint32 {
	switch {
	case r.HasFwmask:
		return r.Fwmask
	case r.HasFwmark && r.Fwmark != 0:
		return 0xffffffff
	default:
		return 0
	}
}

// rulesEqual reports whether a and b are the same rule to the kernel: the
// same in every field, with the mark and mask the kernel keeps.
func rulesEqual(a, b Rule) bool {
	return a.Family == b.Family && a.Priority == b.Priority && a.Table == b.Table &&
		a.Action == b.Action && a.Invert == b.Invert && a.Src == b.Src &&
		a.TOS == b.TOS && ruleMark(a) == ruleMark(b) && ruleMask(a) == ruleMask(b) &&
		a.SuppressPrefixlen == b.SuppressPrefixlen &&
		a.HasSuppressPrefixlen == b.HasSuppressPrefixlen &&
		a.Protocol == b.Protocol && a.HasProtocol == b.HasProtocol &&
		slices.Equal(a.OtherAttrs, b.OtherAttrs)
}

// The functions below change the kernel's rules over netlink, which needs
// CAP_NET_ADMIN. A failure the kernel reports wraps its syscall.Errno, so
// that callers can test it with errors.Is: syscall.EEXIST for an add of an
// existing rule, and for a missing one the errno that IsNotExist lists.

// IsNotExist reports whether err is the kernel's answer to a change of an
// object that does not exist: ENOENT for a rule and ESRCH for a route, and
// EADDRNOTAVAIL for an address and ENODEV for a link, which netif changes.
func IsNotExist(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENODEV) ||
		errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH)
}

// AddRule adds r, like `ip rule add`. It refuses a rule without a
// preference.
func AddRule(r Rule) error {
	if err := checkRuleAdd(r); err != nil {
		return fmt.Errorf("add rule %s: %w", r, err)
	}
	if err := netlink.AddRule(netlinkRuleMessage(r)); err != nil {
		return fmt.Errorf("add rule %s: %w", r, err)
	}
	return nil
}

// DeleteRule deletes the first rule of r's preference that the kernel's
// filter matches, like `ip rule del`. It refuses a rule without a
// preference, table, action or protocol tag. The kernel takes a zero mark,
// source length and TOS, an absent suppress_prefixlength, the invert flag
// and the selectors in OtherAttrs as wildcards, and older kernels may
// compare neither suppress_prefixlength nor the protocol, so a delete can
// remove another rule than r; RuleDeleteAmbiguous tells beforehand.
func DeleteRule(r Rule) error {
	if err := checkRuleDelete(r); err != nil {
		return fmt.Errorf("delete rule %s: %w", r, err)
	}
	if err := netlink.DeleteRule(netlinkRuleMessage(r)); err != nil {
		return fmt.Errorf("delete rule %s: %w", r, err)
	}
	return nil
}

// Rules returns the policy routing rules of fam, in the kernel's order.
func Rules(fam netutil.Family) ([]Rule, error) {
	msgs, err := netlink.DumpRules(fam)
	if err != nil {
		return nil, fmt.Errorf("%s rules: %w", fam, err)
	}
	var rules []Rule
	for _, m := range msgs {
		rules = append(rules, ruleFromMessage(m))
	}
	return rules, nil
}

// RuleProtocolSupported reports whether the kernel keeps the protocol tag
// of rules (FRA_PROTOCOL, Linux 4.17+): kernels that do dump it for every
// rule, so any IPv4 rule, such as the default ones, shows it. Older kernels
// drop the tag without an error. It reports false when there is no IPv4
// rule at all.
func RuleProtocolSupported() (bool, error) {
	rules, err := Rules(netutil.FamilyV4)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(rules, func(r Rule) bool { return r.HasProtocol }), nil
}
