package proxy

import (
	"encoding/json"
	"net/netip"

	"github.com/rs/zerolog"
	"github.com/xvzc/spoofdpi/internal/config"
	"github.com/xvzc/spoofdpi/internal/ipv6/nat64"
	"github.com/xvzc/spoofdpi/internal/rule"
)

// Policy answers which settings apply to a destination, for each kind of
// rule. A kind without a matching rule gets the base settings. Build it with
// NewPolicy.
//
// The settings that a method returns are shared and must not be modified.
type Policy struct {
	// base holds the settings that apply when no rule matches, taken when
	// the policy was built.
	base struct {
		dns    config.DNSOptions
		conn   config.ConnSettings
		desync config.DesyncOptions
	}
	// The rule sets are nil for a kind without rules, which match nothing.
	dns  *rule.Set[config.DNSOptions]
	conn *rule.Set[config.ConnSettings]
	tls  *rule.Set[config.DesyncOptions]
	quic *rule.Set[config.DesyncOptions]
	udp  *rule.Set[config.DesyncOptions]
}

// NewPolicy returns the Policy of base and rules, which must hold their final
// values: the policy does not follow later changes, such as
// Config.DisableIPv6 or Config.SetSafeSNI. The translator, which may be nil,
// makes address matches cover the IPv4 addresses behind NAT64 addresses. The
// TLS, QUIC and UDP selections each take the [[desync.rules]] entries that
// rules holds for their kind. It fails on a rule that matches nothing.
func NewPolicy(
	base *config.RuntimeConfig,
	rules config.RuleSets,
	translator *nat64.Translator,
) (*Policy, error) {
	p := &Policy{}
	p.base.dns = base.DNS
	p.base.conn = base.BaseConn()
	p.base.desync = base.Desync

	var err error
	if p.dns, err = buildRuleSet("dns.rules", rules.DNS, translator); err != nil {
		return nil, err
	}
	if p.conn, err = buildRuleSet(
		"connection.rules",
		rules.Conn,
		translator,
	); err != nil {
		return nil, err
	}
	if p.tls, err = buildRuleSet("desync.rules", rules.TLS, translator); err != nil {
		return nil, err
	}
	if p.quic, err = buildRuleSet("desync.rules", rules.QUIC, translator); err != nil {
		return nil, err
	}
	if p.udp, err = buildRuleSet("desync.rules", rules.UDP, translator); err != nil {
		return nil, err
	}
	return p, nil
}

// buildRuleSet returns the Set of rules, the rule array named kind, and nil
// for no rules, which a nil Set matches as an empty one does.
func buildRuleSet[S any](
	kind string,
	rules []config.Rule[S],
	translator *nat64.Translator,
) (*rule.Set[S], error) {
	if len(rules) == 0 {
		return nil, nil
	}
	set := rule.NewSet[S](kind)
	set.SetTranslator(translator)
	for i := range rules {
		if err := set.Add(&rules[i]); err != nil {
			return nil, err
		}
	}
	return set, nil
}

// DNSFor returns the DNS options to look name, a domain name, up with: those
// of the dns rule it matches, else the base's. The record types follow the
// ipv6 of the connection rule that name alone matches, else they are the
// options' own.
func (p *Policy) DNSFor(logger zerolog.Logger, name string) *config.DNSOptions {
	// Only a domain name is looked up, and rules match it by name alone.
	if _, isIP := ipLiteral(name); isIP {
		name = ""
	}
	dns := selectSettings(logger, "dns", p.dns, &p.base.dns, "", name, nil)

	connRule, _ := selectRule(p.conn, "", name, nil)
	if connRule == nil {
		return dns
	}
	qType := config.DNSQueryIPv4
	if connRule.Settings.IPv6 {
		qType = config.DNSQueryAll
	}
	if qType == dns.QType {
		return dns
	}
	// The options may be shared, so the types go on a copy.
	withTypes := *dns
	withTypes.QType = qType
	return &withTypes
}

// ConnFor returns the connection settings for a destination given by its
// name, its addresses, or both.
func (p *Policy) ConnFor(
	logger zerolog.Logger,
	name string,
	addrs []netip.Addr,
) *config.ConnSettings {
	return selectSettings(logger, "connection", p.conn, &p.base.conn, "", name, addrs)
}

// TLSFor returns the desync options of a TLS flow to a destination, of which
// the tls-* and common options apply. Domain rules are matched against sni,
// the server name of the handshake, when it is a domain name, else against
// name.
func (p *Policy) TLSFor(
	logger zerolog.Logger,
	sni, name string,
	addrs []netip.Addr,
) *config.DesyncOptions {
	return selectSettings(logger, "tls", p.tls, &p.base.desync, sni, name, addrs)
}

// QUICFor returns the desync options of a QUIC flow to a destination, of
// which the quic-* and common options apply, matching sni and name as TLSFor
// does.
func (p *Policy) QUICFor(
	logger zerolog.Logger,
	sni, name string,
	addrs []netip.Addr,
) *config.DesyncOptions {
	return selectSettings(logger, "quic", p.quic, &p.base.desync, sni, name, addrs)
}

// UDPFor returns the desync options of a UDP flow that is not QUIC to a
// destination given by its name, its addresses, or both, of which the udp-*
// and fake-ttl options apply.
func (p *Policy) UDPFor(
	logger zerolog.Logger,
	name string,
	addrs []netip.Addr,
) *config.DesyncOptions {
	return selectSettings(logger, "udp", p.udp, &p.base.desync, "", name, addrs)
}

// The ways a rule can match a destination, as logged.
const (
	byDomain = "domain"
	bySNI    = "sni"
	byAddr   = "addr"
)

// selectSettings returns the settings of the rule of set that matches the
// destination, which it logs at trace level, else base.
func selectSettings[S any](
	logger zerolog.Logger,
	kind string,
	set *rule.Set[S],
	base *S,
	sni, name string,
	addrs []netip.Addr,
) *S {
	r, by := selectRule(set, sni, name, addrs)
	if r == nil {
		return base
	}
	logMatch(logger, kind, by, r)
	return &r.Settings
}

// selectRule returns the rule of set for a destination, and how it matched
// (byDomain, bySNI or byAddr); nil when none does. Domain rules are matched
// against sni when it is a domain name, else against name; address rules
// against addrs. The higher priority wins and a tie goes to the address.
//
// A name that is an IP literal without a zone is not a domain name; it is
// the address when addrs is empty.
func selectRule[S any](
	set *rule.Set[S],
	sni, name string,
	addrs []netip.Addr,
) (*config.Rule[S], string) {
	if ip, ok := ipLiteral(name); ok {
		if len(addrs) == 0 {
			addrs = []netip.Addr{ip.Unmap()}
		}
		name = ""
	}

	domain, by := name, byDomain
	if _, isIP := ipLiteral(sni); sni != "" && !isIP {
		domain, by = sni, bySNI
	}

	byAddress := set.MatchAddrs(addrs)
	byName := set.MatchName(domain)
	switch matched := rule.HigherPriority(byAddress, byName); matched {
	case nil:
		return nil, ""
	case byAddress:
		return matched, byAddr
	default:
		return matched, by
	}
}

// ipLiteral parses s as an IP address without a zone.
func ipLiteral(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	return ip, err == nil && ip.Zone() == ""
}

// matchSummary is the trace line of a matched rule.
type matchSummary struct {
	Kind     string `json:"kind"`
	By       string `json:"by"`
	Name     string `json:"name"`
	Priority uint16 `json:"priority"`
	Match    struct {
		Domains int `json:"domains"`
		CIDRs   int `json:"cidrs"`
	} `json:"match"`
	Settings any `json:"settings"`
}

// logMatch logs the matched rule r of a kind at trace level.
func logMatch[S any](
	logger zerolog.Logger,
	kind, by string,
	r *config.Rule[S],
) {
	if logger.GetLevel() != zerolog.TraceLevel {
		return
	}
	summary := matchSummary{
		Kind:     kind,
		By:       by,
		Name:     r.Name,
		Priority: r.Priority,
		Settings: r.Settings,
	}
	summary.Match.Domains = len(r.Match.Domains)
	summary.Match.CIDRs = len(r.Match.CIDRs)
	raw, err := json.Marshal(summary)
	if err != nil {
		logger.Trace().Err(err).Msg("match")
		return
	}
	logger.Trace().RawJSON("summary", raw).Msg("match")
}
