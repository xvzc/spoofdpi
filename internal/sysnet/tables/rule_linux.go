package tables

import (
	"errors"
	"fmt"
	"slices"
	"syscall"

	"github.com/xvzc/spoofdpi/internal/netutil"
	"github.com/xvzc/spoofdpi/internal/sysnet/netlink"
)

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
