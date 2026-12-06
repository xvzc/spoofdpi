package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

func isOk[T any](p *T, err error) bool {
	if err != nil {
		return false
	}

	if p == nil {
		return false
	}

	return true
}

func checkHTTPSSplitMode(v string) error {
	_, _, err := parseSplitMode(v)
	return err
}

func checkOneOf(allowed ...string) func(string) error {
	return func(v string) error {
		if slices.Contains(allowed, v) {
			return nil
		}

		return fmt.Errorf(
			"value '%s' is invalid (allowed: %s)",
			v,
			strings.Join(allowed, ", "),
		)
	}
}

// hostnameLabelPattern matches one DNS label: letters, digits and hyphens,
// without a leading or trailing hyphen.
var hostnameLabelPattern = regexp.MustCompile(
	`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`,
)

// maxHostnameLen is the longest DNS name, without a trailing dot.
const maxHostnameLen = 253

// CheckHostname returns an error unless v is a DNS host name: at most 253
// characters, in labels of 1 to 63 letters, digits and hyphens. An IP
// literal is not a host name, as it would not do as a TLS server name.
func CheckHostname(v string) error {
	if v == "" {
		return errors.New("host name must not be empty")
	}
	if len(v) > maxHostnameLen {
		return fmt.Errorf("host name is longer than %d characters", maxHostnameLen)
	}
	if net.ParseIP(v) != nil {
		return fmt.Errorf("'%s' is an IP address, not a host name", v)
	}
	for label := range strings.SplitSeq(v, ".") {
		if !hostnameLabelPattern.MatchString(label) {
			return fmt.Errorf(
				"'%s' is not a valid host name: label '%s' must be 1-63 letters, "+
					"digits or hyphens, not starting or ending with a hyphen",
				v, label,
			)
		}
	}
	return nil
}

func int64Range(mini, maxi int64) func(int64) error {
	return func(v int64) error {
		if v < mini || v > maxi {
			// Using the same error format as your previous examples
			return fmt.Errorf("value %d out of range[%d-%d]", v, mini, maxi)
		}

		return nil
	}
}

// maxConnTimeoutMs is the largest tcp-timeout and udp-idle-timeout, in
// milliseconds: one hour.
const maxConnTimeoutMs = 3600000

var (
	checkUint8  = int64Range(0, math.MaxUint8)
	checkInt8   = int64Range(math.MinInt8, math.MaxInt8)
	checkUint16 = int64Range(0, math.MaxUint16)
	// checkDNSTimeout rejects 0 because an unbounded lookup can hang forever.
	checkDNSTimeout = int64Range(1, math.MaxUint16)
	// checkConnTimeout rejects 0 because a dial without a timeout can hang
	// forever and an idle UDP flow would never be closed.
	checkConnTimeout  = int64Range(1, maxConnTimeoutMs)
	checkUint8NonZero = int64Range(1, math.MaxUint8)
	// checkSeqOffset accepts offsets with |N| < 2^32.
	checkSeqOffset    = int64Range(-math.MaxUint32, math.MaxUint32)
	checkAppMode      = checkOneOf(availableAppModeValues...)
	checkDNSMode      = checkOneOf(availableDNSModeValues...)
	checkLogLevel     = checkOneOf(availableLogLevelValues...)
	checkSegmentFrom  = checkOneOf(availableSegmentFromValues...)
	checkFreeBSDFibID = int64Range(1, 15)
)

func checkDomainPattern(v string) error {
	// Label must start/end with alphanumeric, can contain hyphens in between.
	// Wildcards '*' and '**' are allowed as standalone segments.
	rs := `^((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)|\*{2}|\*)(?:\.((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)|\*{2}|\*))*$`
	r, err := regexp.Compile(rs)
	if err != nil {
		return err
	}

	if !r.MatchString(v) {
		return fmt.Errorf("invalid domain pattern")
	}

	return nil
}

func checkHostPort(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return err
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("invalid IP address format")
	}

	portInt, err := strconv.Atoi(port)
	if err != nil {
		return err
	}

	return checkUint16(int64(portInt))
}

// CanonicalCIDR parses cidr and returns the prefix it matches, masked. An
// IPv4-mapped IPv6 prefix, ::ffff:a.b.c.d/N, is the IPv4 prefix
// a.b.c.d/(N-96), as IPv4-mapped addresses are matched as IPv4; N must be
// at least 96. Two spellings of the same prefix, such as 10.0.0.1/8 and
// ::ffff:10.0.0.0/104, give the same result.
func CanonicalCIDR(cidr string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Prefix{}, err
	}

	if addr := prefix.Addr(); addr.Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, errors.New(
				"an IPv4-mapped prefix must be at least /96",
			)
		}
		prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

// checkCIDR accepts the CIDRs a rule set accepts: an IPv4-mapped prefix,
// which matches IPv4 addresses, must not reach beyond ::ffff:0:0/96.
func checkCIDR(v string) error {
	if _, err := CanonicalCIDR(v); err != nil {
		// The parse error is already descriptive enough,
		// but we wrap it to give context about the specific value.
		return fmt.Errorf("wrongCIDR '%s': %w", v, err)
	}
	return nil
}

func checkHTTPSEndpoint(v string) error {
	if v != "" {
		if ok, err := regexp.MatchString("^https?://", v); !ok ||
			err != nil {
			return fmt.Errorf("should start with 'https://'")
		}
	}

	return nil
}

func checkHexBytesStr(s string) error {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}

	r := regexp.MustCompile(
		`^(\s*0x[0-9a-fA-F]{2}\s*)(,\s*0x[0-9a-fA-F]{2}\s*)*$`,
	)

	if !r.MatchString(trimmed) {
		return fmt.Errorf("invalid byte array format")
	}

	return nil
}

func checkRule(r legacyRule) error {
	if r.Match == nil {
		return fmt.Errorf("rule must have match attribute")
	}

	return nil
}

// validateLegacyRules checks the resolved [[rules]] entries, which are not
// kept in the Config.
//
// TODO(deprecated): '[[rules]]' is read until 2.0.0; remove this with
// appendLegacyRules.
func validateLegacyRules(rules []legacyRule) error {
	for i, rule := range rules {
		if err := checkRule(rule); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		if err := checkFakeTTLRange(rule.Config.Desync.FakeTTL); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
	}
	return nil
}

func checkMatchAttrs(m MatchAttrs) error {
	if len(m.Domains) == 0 && len(m.CIDRs) == 0 {
		return fmt.Errorf("match must have at least one 'domains' or 'cidrs' entry")
	}
	return nil
}

// Validate runs cross-field semantic checks on the resolved Config.
// Format-level validation (e.g. "valid log level") happens earlier
// during UnmarshalTOML / CLI Validators; this pass catches issues that
// can only be detected once defaults+TOML+CLI are merged and rules are
// eager-resolved.
func (c *Config) Validate() error {
	if err := c.validateBase(); err != nil {
		return err
	}
	return c.validateRules()
}

// validateBase checks the options outside the rules.
func (c *Config) validateBase() error {
	if err := checkFakeTTLRange(c.Desync.FakeTTL); err != nil {
		return err
	}
	return checkFreeBSDFIBSet(runtime.GOOS, c.App)
}

// validateRules checks the rules of each kind.
func (c *Config) validateRules() error {
	for i, rule := range c.Rules.TLS {
		if err := checkFakeTTLRange(rule.Settings.FakeTTL); err != nil {
			return fmt.Errorf("%s: %w", kindRuleLabel(tlsRulesPath, i), err)
		}
	}
	for i, rule := range c.Rules.QUIC {
		if err := checkFakeTTLRange(rule.Settings.FakeTTL); err != nil {
			return fmt.Errorf("%s: %w", kindRuleLabel(quicRulesPath, i), err)
		}
	}
	for i, rule := range c.Rules.UDP {
		if err := checkFakeTTLRange(rule.Settings.FakeTTL); err != nil {
			return fmt.Errorf("%s: %w", kindRuleLabel(udpRulesPath, i), err)
		}
	}

	return nil
}

// checkFreeBSDFIBSet returns an error when o runs in tun mode on goos
// FreeBSD without 'freebsd-fib': spoofdpi's own traffic must leave through
// a FIB of its own there, or the TUN's routes would carry it back into the
// TUN.
func checkFreeBSDFIBSet(goos string, o AppOptions) error {
	if goos != "freebsd" || o.Mode != AppModeTUN || o.FreebsdFIB != 0 {
		return nil
	}
	return errors.New(
		"'freebsd-fib' is required in tun mode on FreeBSD: set it to a FIB " +
			"from 1 to net.fibs-1 that only spoofdpi uses; if the system has " +
			"one FIB (net.fibs=1), add one with 'sysctl net.fibs=2' or " +
			"net.fibs=\"2\" in /boot/loader.conf",
	)
}

// checkFakeTTLRange returns an error when o.Min is greater than o.Max, which
// would leave no TTL to choose. Each value's own range is checked on parsing.
func checkFakeTTLRange(o FakeTTLOptions) error {
	if o.Min > o.Max {
		return fmt.Errorf(
			"fake TTL min (%d) must not be greater than max (%d)",
			o.Min, o.Max,
		)
	}
	return nil
}
