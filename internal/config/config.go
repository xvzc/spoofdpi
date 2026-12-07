package config

import (
	"fmt"
	"maps"
	"net"
	"slices"
)

// Config is the fully-loaded configuration.
//
//   - App is read once at boot (logger setup, mode selection, network
//     setup) and is not needed at request time.
//   - Rules holds the rules of each kind, such as [[desync.rules]].
//     Load resolves them with resolveRuleSets after defaults+TOML+CLI are
//     merged, so each rule's Settings are pre-filled from the base
//     RuntimeConfig and overlaid with the rule's own options, of which
//     only those in Rule.Keys are read. The rules that match a flow are
//     merged over the base with RuleOptions.Merge.
//   - The embedded RuntimeConfig is the base per-request configuration. Its
//     sections are promoted, so they are accessed as cfg.Conn, cfg.Desync, etc.
type Config struct {
	App   AppOptions
	Rules RuleSets
	RuntimeConfig
	// set holds the dotted TOML path, such as "desync.safe-sni", of every
	// option that the TOML or a flag set; see IsSet.
	set map[string]bool
}

// RuntimeConfig holds the sections accessed on the request hot path.
// Handlers take a pointer to RuntimeConfig (not the individual *XOptions)
// so adding a new section doesn't require touching every signature, and
// rule overrides can swap the whole RuntimeConfig in a single assignment.
type RuntimeConfig struct {
	Conn   ConnOptions   `json:"conn"`
	DNS    DNSOptions    `json:"dns"`
	Desync DesyncOptions `json:"desync"`
	// IPv6 is the ipv6 option of the connection: the rule's own value, else
	// the global one (AppOptions.IPv6), which Finalize copies here.
	IPv6 bool `json:"ipv6"`
}

// configKeys is the tree of keys that the config file accepts. A key whose
// value is nil is an option, or an array of rules that Load resolves itself.
var configKeys = keyTree{
	"app": leafKeys("no-tui", "log-level", "silent", "auto-configure-network",
		"mode", "listen-addr", "freebsd-fib", "ipv6"),
	"connection": leafKeys("tcp-timeout", "udp-idle-timeout", "rules"),
	"dns":        leafKeys("mode", "addr", "https-url", "timeout", "rules"),
	"desync":     leafKeys(append(slices.Clone(desyncKeys), "rules")...),
}

// keyTree maps the keys of a table to the keys of the tables below them.
type keyTree map[string]keyTree

func leafKeys(keys ...string) keyTree {
	tree := keyTree{}
	for _, key := range keys {
		tree[key] = nil
	}
	return tree
}

// checkKeys returns an error naming the dotted path of the first key of v, a
// table at path ("" for the top level), that tree does not list. A v that is
// not a table is left to its parser to report.
func checkKeys(path string, v any, tree keyTree) error {
	table, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	for _, key := range slices.Sorted(maps.Keys(table)) {
		sub, known := tree[key]
		if !known {
			return fmt.Errorf("unknown key '%s%s'", path, key)
		}
		if sub == nil {
			continue
		}
		if err := checkKeys(path+key+".", table[key], sub); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) UnmarshalTOML(data any) (err error) {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("non-table type config file")
	}
	if err := checkKeys("", m, configKeys); err != nil {
		return err
	}

	if v, ok := m["app"]; ok && err == nil {
		err = c.App.UnmarshalTOML(v)
	}
	if v, ok := m["connection"]; ok && err == nil {
		err = c.Conn.UnmarshalTOML(v)
	}
	if v, ok := m["dns"]; ok && err == nil {
		err = c.DNS.UnmarshalTOML(v)
	}
	if v, ok := m["desync"]; ok && err == nil {
		err = c.Desync.UnmarshalTOML(v)
	}
	for key := range tomlKeyPaths(m) {
		c.markSet(key)
	}

	return
}

// markSet records that the option at the dotted TOML path key was set.
func (c *Config) markSet(key string) {
	if c.set == nil {
		c.set = map[string]bool{}
	}
	c.set[key] = true
}

// IsSet reports whether the TOML or a flag set the option at the dotted
// TOML path key, such as "desync.safe-sni". A table, such as "desync", is
// not an option and is never set. An option left at its default is not
// set, whatever its value. The rules' own options are not counted.
func (c *Config) IsSet(key string) bool {
	return c != nil && c.set[key]
}

// NeedsTCPStack reports whether a TLS flow can get fake packets, by the base
// config and the tls rules that can apply to it (see
// flowFeature.possible). The TCP raw packet IO (sniffer + writer) is only
// set up when this returns true.
func (c *Config) NeedsTCPStack() bool {
	return tlsPreflightFakes.possible(&c.Desync, c.Rules.TLS) ||
		tlsStutterFakes.possible(&c.Desync, c.Rules.TLS)
}

// NeedsUDPStack is the UDP counterpart of NeedsTCPStack. It also counts the
// fake packets of QUIC flows; dropping them needs no raw socket.
func (c *Config) NeedsUDPStack() bool {
	return udpFakes.possible(&c.Desync, c.Rules.UDP) ||
		quicFakes.possible(&c.Desync, c.Rules.QUIC)
}

// flowFeature is a feature of the desync options of a flow of one kind,
// such as sending fake packets: the options have it when their skip is off
// and every one of conds holds.
type flowFeature struct {
	options *RuleOptions[DesyncOptions]
	conds   []optionCond
}

// optionCond is a condition on the option key of a flowFeature.
type optionCond struct {
	key   string
	holds func(o *DesyncOptions) bool
}

// The features that need the raw packet IO or a safe-sni, as
// DesyncOptions.TLSUsesFakes, QUICUsesFakes and UDPUsesFakes give them.
var (
	tlsPreflightFakes = flowFeature{
		&TLSRuleOptions,
		[]optionCond{
			{
				"tls-fake-preflight",
				func(o *DesyncOptions) bool { return o.TLSFakePreflight > 0 },
			},
		},
	}
	tlsStutterFakes = flowFeature{&TLSRuleOptions, []optionCond{
		{"tls-fake-stutter", func(o *DesyncOptions) bool { return o.TLSFakeStutter > 0 }},
	}}
	// tlsClientHelloFakes are preflight fakes without their own data, which
	// are a Client Hello for the safe-sni.
	tlsClientHelloFakes = flowFeature{
		&TLSRuleOptions,
		[]optionCond{
			{
				"tls-fake-preflight",
				func(o *DesyncOptions) bool { return o.TLSFakePreflight > 0 },
			},
			{"tls-fake-preflight-data", func(o *DesyncOptions) bool {
				return len(o.TLSFakePreflightData) == 0
			}},
		},
	}
	quicFakes = flowFeature{
		&QUICRuleOptions,
		[]optionCond{
			{"quic-mode", func(o *DesyncOptions) bool { return o.QUICMode == QUICModeFake }},
			{
				"quic-fake-preflight",
				func(o *DesyncOptions) bool { return o.QUICFakePreflight > 0 },
			},
		},
	}
	udpFakes = flowFeature{
		&UDPRuleOptions,
		[]optionCond{
			{
				"udp-fake-preflight",
				func(o *DesyncOptions) bool { return o.UDPFakePreflight > 0 },
			},
		},
	}
)

// has reports whether o has the feature.
func (f flowFeature) has(o *DesyncOptions) bool {
	if *f.options.skip(o) {
		return false
	}
	for _, c := range f.conds {
		if !c.holds(o) {
			return false
		}
	}
	return true
}

// possible reports whether a flow can get the feature from base and any of
// rules, the rules of its kind, merged by f.options. Which rules match a flow
// together depends on the flow, so it checks each condition, and the skip,
// on its own: it may report a feature that no flow gets, never miss one that
// a flow gets. A condition can hold when it holds in base or in a rule that
// sets its option. The skip can be off when it is off in base, when a rule
// sets it off, or when a rule sets an option of the kind without setting the
// skip.
func (f flowFeature) possible(base *DesyncOptions, rules []Rule[DesyncOptions]) bool {
	if f.has(base) {
		return true
	}
	for _, c := range f.conds {
		holds := c.holds(base) ||
			slices.ContainsFunc(rules, func(r Rule[DesyncOptions]) bool {
				return r.IsSet(c.key) && c.holds(&r.Settings)
			})
		if !holds {
			return false
		}
	}
	return !*f.options.skip(base) ||
		slices.ContainsFunc(rules, func(r Rule[DesyncOptions]) bool {
			if r.IsSet(f.options.skipKey) {
				return !*f.options.skip(&r.Settings)
			}
			return r.setsKeyWithPrefix(f.options.prefix)
		})
}

// NeedsNetworkStack reports whether the TCP or UDP network stack (raw
// packet capture and injection) is needed.
func (c *Config) NeedsNetworkStack() bool {
	return c.NeedsTCPStack() || c.NeedsUDPStack()
}

// IPv6Enabled reports whether IPv6 is enabled: by the global ipv6 option,
// or, outside TUN mode, by any connection rule. TUN mode ignores the rules'
// ipv6, as the OS and the applications choose the address family there.
func (c *Config) IPv6Enabled() bool {
	if c.App.IPv6 {
		return true
	}
	if c.App.Mode == AppModeTUN {
		return false
	}
	for _, r := range c.Rules.Conn {
		if r.Settings.IPv6 {
			return true
		}
	}
	return false
}

// DisableIPv6 turns IPv6 off for this run, as if the ipv6 option were off
// everywhere: the global option and the ipv6 that the base config and every
// connection rule apply become false, and the base's DNS record types
// follow, as Finalize derives them; the dns rules take the base's. IPv4Only
// is kept, so a rule that sets ipv6 = false still keeps its connections on
// IPv4.
func (c *Config) DisableIPv6() {
	c.App.IPv6 = false
	c.IPv6 = false
	c.DNS.QType = dnsQueryType(c.IPv6)
	for i := range c.Rules.Conn {
		c.Rules.Conn[i].Settings.IPv6 = false
	}
}

// safeSNIKey is the TOML path of the safe-sni option, and safeSNIRuleKey
// its key in a [[desync.rules]] entry.
const (
	safeSNIKey     = "desync.safe-sni"
	safeSNIRuleKey = "safe-sni"
)

// NeedsPickedSafeSNI reports whether a safe-sni must be picked at startup:
// the base config leaves safe-sni unset and a flow that no rule with its own
// safe-sni matches can send fakes that carry it. Those are TLS preflight
// fakes without fake-preflight-data, which are a Client Hello for it, and
// fake QUIC packets, outside HTTP mode, which has no UDP path. A safe-sni
// set for the base config is set for every flow without a rule of its own,
// as the rules inherit it.
func (c *Config) NeedsPickedSafeSNI() bool {
	if c.IsSet(safeSNIKey) {
		return false
	}
	// A flow that a rule with its own safe-sni matches carries a set one.
	withoutSafeSNI := func(rules []Rule[DesyncOptions]) []Rule[DesyncOptions] {
		return slices.DeleteFunc(slices.Clone(rules), func(r Rule[DesyncOptions]) bool {
			return r.IsSet(safeSNIRuleKey)
		})
	}
	if tlsClientHelloFakes.possible(&c.Desync, withoutSafeSNI(c.Rules.TLS)) {
		return true
	}
	return c.App.Mode != AppModeHTTP &&
		quicFakes.possible(&c.Desync, withoutSafeSNI(c.Rules.QUIC))
}

// SetSafeSNI sets the safe-sni of the base config to name, unless the user
// set it. A flow that no rule with its own safe-sni matches takes the
// base's; a safe-sni the user set, for the base config or a rule, is kept.
func (c *Config) SetSafeSNI(name string) {
	if c.IsSet(safeSNIKey) {
		return
	}
	c.Desync.SafeSNI = name
}

// NeedsRoute reports whether the IPv4 egress, or the IPv6 one on an
// IPv6-only network, must be discovered at startup: packet capture runs on
// its interface and fake packets follow it, and TUN mode routes its own
// traffic out of the TUN through it. The egress needs no gateway.
func (c *Config) NeedsRoute() bool {
	return c.NeedsNetworkStack() || c.App.Mode == AppModeTUN
}

// Finalize applies defaults that depend on other fields (e.g. ListenAddr
// per Mode). Called after defaults+TOML+CLI layers are merged, before
// Validate. Rule resolution is handled separately by Load via
// resolveRuleSets so Config doesn't need to carry load-time scratch
// state into the runtime config.
func (c *Config) Finalize() error {
	if c.App.ListenAddr.IP == nil && c.App.ListenAddr.Port == 0 {
		port := 8080
		if c.App.Mode == AppModeSOCKS5 {
			port = 1080
		}
		c.App.ListenAddr = net.TCPAddr{
			IP:   net.ParseIP("127.0.0.1"),
			Port: port,
		}
	}

	switch c.App.Mode {
	case AppModeSOCKS5:
		AddWarnMsg("'socks5' mode is an experimental feature")
	case AppModeTUN:
		AddWarnMsg("'tun' mode is an experimental feature")
	}

	// Rules are resolved from the base RuntimeConfig after Finalize, so
	// they inherit the global value unless they set their own.
	c.IPv6 = c.App.IPv6
	c.DNS.QType = dnsQueryType(c.IPv6)

	return nil
}
