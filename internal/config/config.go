// Package config defines the configuration of spoofdpi and loads it from
// its three sources, in precedence order: the defaults, the TOML file, and
// the command line flags. It then fills in the cross-field defaults, checks
// the values, and resolves the rules, such as [[desync.rules]], over the base
// options.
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
//     merged, so that each rule's Patch holds the options that the rule
//     sets. The rules that match a flow are merged over the base with
//     RuleKind.Merge.
//   - The embedded RuntimeConfig is the base per-request configuration. Its
//     sections are promoted, so they are accessed as cfg.Conn, cfg.Desync, etc.
type Config struct {
	App   AppOptions
	Rules RuleSets
	RuntimeConfig
	// safeSNISet reports whether the config file or a flag sets the
	// safe-sni of the base config; see SafeSNISet.
	safeSNISet bool
}

// RuntimeConfig holds the sections accessed on the request hot path.
// Handlers take a pointer to RuntimeConfig (not the individual *XOptions)
// so adding a new section doesn't require touching every signature, and
// rule overrides can swap the whole RuntimeConfig in a single assignment.
type RuntimeConfig struct {
	Conn   ConnOptions   `json:"conn"`
	DNS    DNSOptions    `json:"dns"`
	Desync DesyncOptions `json:"desync"`
}

// configKeys is the tree of keys that the config file accepts. A key whose
// value is nil is an option, or an array of rules that Load resolves itself.
var configKeys = keyTree{
	"app": leafKeys("no-tui", "log-level", "silent", "auto-configure-network",
		"mode", "listen-addr", "freebsd-fib"),
	"conn":   leafKeys(append(slices.Clone(connRuleKeys), "rules")...),
	"dns":    leafKeys("mode", "addr", "https-url", "timeout", "rules"),
	"desync": leafKeys(append(slices.Clone(desyncKeys), "rules")...),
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

// UnmarshalTOML reads the top-level table data of the config file: [app]
// into c.App, and the options of the runtime sections over
// c.RuntimeConfig. The rule arrays are left to Load.
func (c *Config) UnmarshalTOML(data any) error {
	m, ok := data.(map[string]any)
	if !ok {
		return fmt.Errorf("non-table type config file")
	}
	if err := checkKeys("", m, configKeys); err != nil {
		return err
	}

	if v, ok := m["app"]; ok {
		if err := c.App.UnmarshalTOML(v); err != nil {
			return err
		}
	}
	var file RuntimePatch
	if err := file.UnmarshalTOML(m); err != nil {
		return err
	}
	c.applyPatch(&file)

	return nil
}

// applyPatch applies p, the patch of the config file or of the flags, over
// the runtime sections, and records whether it sets safe-sni.
func (c *Config) applyPatch(p *RuntimePatch) {
	p.ApplyTo(&c.RuntimeConfig)
	c.safeSNISet = c.safeSNISet || p.Desync.SafeSNI != nil
}

// SafeSNISet reports whether the config file or a flag sets the safe-sni of
// the base config, even to its default. The rules' own safe-sni do not
// count.
func (c *Config) SafeSNISet() bool {
	return c != nil && c.safeSNISet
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
	kind *RuleKind[DesyncOptions, DesyncPatch]
	// conds each read one option of the kind, or a common one.
	conds []func(o *DesyncOptions) bool
}

// The features that need the raw packet IO or a safe-sni, as
// DesyncOptions.TLSUsesFakes, QUICUsesFakes and UDPUsesFakes give them.
var (
	tlsPreflightFakes = flowFeature{&TLSRuleKind, []func(o *DesyncOptions) bool{
		func(o *DesyncOptions) bool { return o.TLSFakePreflight > 0 },
	}}
	tlsStutterFakes = flowFeature{&TLSRuleKind, []func(o *DesyncOptions) bool{
		func(o *DesyncOptions) bool { return o.TLSFakeStutter > 0 },
	}}
	// tlsClientHelloFakes are preflight fakes without their own data, which
	// are a Client Hello for the safe-sni.
	tlsClientHelloFakes = flowFeature{&TLSRuleKind, []func(o *DesyncOptions) bool{
		func(o *DesyncOptions) bool { return o.TLSFakePreflight > 0 },
		func(o *DesyncOptions) bool { return len(o.TLSFakePreflightData) == 0 },
	}}
	quicFakes = flowFeature{&QUICRuleKind, []func(o *DesyncOptions) bool{
		func(o *DesyncOptions) bool { return o.QUICMode == QUICModeFake },
		func(o *DesyncOptions) bool { return o.QUICFakePreflight > 0 },
	}}
	udpFakes = flowFeature{&UDPRuleKind, []func(o *DesyncOptions) bool{
		func(o *DesyncOptions) bool { return o.UDPFakePreflight > 0 },
	}}
)

// has reports whether o has the feature.
func (f flowFeature) has(o *DesyncOptions) bool {
	if *f.kind.skip(o) {
		return false
	}
	for _, holds := range f.conds {
		if !holds(o) {
			return false
		}
	}
	return true
}

// possible reports whether a flow can get the feature from base and any of
// rules, the rules of its kind. Which rules match a flow together depends on
// the flow, so it checks each condition, and the skip, on its own: it may
// report a feature that no flow gets, never miss one that a flow gets. A
// condition, or the skip being off, is possible when it holds in base or in
// base with one of rules merged over it.
func (f flowFeature) possible(base *DesyncOptions, rules []Rule[DesyncPatch]) bool {
	if f.has(base) {
		return true
	}
	merged := make([]DesyncOptions, len(rules))
	for i := range rules {
		merged[i] = f.kind.Merge(base, []*Rule[DesyncPatch]{&rules[i]})
	}
	for _, holds := range f.conds {
		if !holds(base) && !slices.ContainsFunc(merged, func(o DesyncOptions) bool {
			return holds(&o)
		}) {
			return false
		}
	}
	return !*f.kind.skip(base) ||
		slices.ContainsFunc(merged, func(o DesyncOptions) bool {
			return !*f.kind.skip(&o)
		})
}

// NeedsNetworkStack reports whether the TCP or UDP network stack (raw
// packet capture and injection) is needed.
func (c *Config) NeedsNetworkStack() bool {
	return c.NeedsTCPStack() || c.NeedsUDPStack()
}

// IPFamiliesInUse returns the families that some connection may use: those
// of the global ip-families and, outside TUN and intercept modes, those of
// every connection rule. These modes ignore the rules' ip-families, as the
// OS and the applications choose the address family there.
func (c *Config) IPFamiliesInUse() IPFamily {
	families := c.Conn.IPFamilies
	if c.App.Mode == AppModeTUN || c.App.Mode == AppModeIntercept {
		return families
	}
	for _, r := range c.Rules.Conn {
		if r.Patch.IPFamilies != nil {
			families |= *r.Patch.IPFamilies
		}
	}
	return families
}

// NeedsPickedSafeSNI reports whether a safe-sni must be picked at startup:
// the base config leaves safe-sni unset and a flow that no rule with its own
// safe-sni matches can send fakes that carry it. Those are TLS preflight
// fakes without fake-preflight-data, which are a Client Hello for it, and
// fake QUIC packets, outside HTTP and intercept modes, which have no UDP
// path. A safe-sni set for the base config is set for every flow without a
// rule of its own, as the rules inherit it.
func (c *Config) NeedsPickedSafeSNI() bool {
	if c.safeSNISet {
		return false
	}
	// A flow that a rule with its own safe-sni matches carries a set one.
	withoutSafeSNI := func(rules []Rule[DesyncPatch]) []Rule[DesyncPatch] {
		return slices.DeleteFunc(slices.Clone(rules), func(r Rule[DesyncPatch]) bool {
			return r.Patch.SafeSNI != nil
		})
	}
	if tlsClientHelloFakes.possible(&c.Desync, withoutSafeSNI(c.Rules.TLS)) {
		return true
	}
	return c.App.Mode != AppModeHTTP && c.App.Mode != AppModeIntercept &&
		quicFakes.possible(&c.Desync, withoutSafeSNI(c.Rules.QUIC))
}

// SetSafeSNI sets the safe-sni of the base config to name, unless the user
// set it. A flow that no rule with its own safe-sni matches takes the
// base's; a safe-sni the user set, for the base config or a rule, is kept.
func (c *Config) SetSafeSNI(name string) {
	if c.safeSNISet {
		return
	}
	c.Desync.SafeSNI = name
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
	case AppModeIntercept:
		AddWarnMsg("'intercept' mode is an experimental feature")
	}

	return nil
}
