package config

import (
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
)

// Config is the fully-loaded configuration.
//
//   - App is read once at boot (logger setup, mode selection, network
//     setup) and is not needed at request time.
//   - Rules holds the rules of each kind, such as [[desync.tls.rules]].
//     Load resolves them with resolveRuleSets after defaults+TOML+CLI are
//     merged, so each rule's Settings are pre-filled from the base
//     RuntimeConfig and consumers can use rule.Settings.X directly without
//     re-merging at request time.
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
	"desync": {
		"safe-sni": nil,
		"fake-ttl": leafKeys("default", "offset", "min", "max"),
		"tls": leafKeys("disorder", "fake-preflight", "fake-stutter",
			"fake-preflight-data", "fake-seq-offset", "fake-ack-offset",
			"fake-bad-md5sig", "syn-ack-timeout", "split-mode", "skip",
			"custom-split", "rules"),
		"udp":  leafKeys("skip", "fake-preflight", "fake-preflight-data", "rules"),
		"quic": leafKeys("skip", "mode", "fake-preflight", "rules"),
	},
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
// TOML path key, such as "desync.safe-sni", or any option below it:
// "desync.quic" is set when "desync.quic.mode" is. An option left at its
// default is not set, whatever its value. The rules' own options are not
// counted.
func (c *Config) IsSet(key string) bool {
	return c != nil && hasKeyPath(c.set, key)
}

// hasKeyPath reports whether set holds the dotted path key or a path below
// it.
func hasKeyPath(set map[string]bool, key string) bool {
	if set[key] {
		return true
	}
	prefix := key + "."
	for path := range set {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// NeedsTCPStack reports whether any TCP fake-packet feature is enabled —
// either in the base config or in any tls rule. The TCP raw packet IO
// (sniffer + writer) is only set up when this returns true.
func (c *Config) NeedsTCPStack() bool {
	if c.Desync.TLS.UsesFakes() {
		return true
	}
	for _, r := range c.Rules.TLS {
		if r.Settings.TLS.UsesFakes() {
			return true
		}
	}
	return false
}

// NeedsUDPStack is the UDP counterpart of NeedsTCPStack. It also counts the
// fake packets of QUIC flows; dropping them needs no raw socket.
func (c *Config) NeedsUDPStack() bool {
	if c.Desync.UDP.UsesFakes() || c.Desync.QUIC.UsesFakes() {
		return true
	}
	for _, r := range c.Rules.UDP {
		if r.Settings.UDP.UsesFakes() {
			return true
		}
	}
	for _, r := range c.Rules.QUIC {
		if r.Settings.QUIC.UsesFakes() {
			return true
		}
	}
	return false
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
// connection rule apply become false, and the DNS record types follow, as
// Finalize and resolveRuleSets derive them. IPv4Only is kept, so a rule that
// sets ipv6 = false still keeps its connections on IPv4.
func (c *Config) DisableIPv6() {
	c.App.IPv6 = false
	c.IPv6 = false
	c.DNS.QType = dnsQueryType(c.IPv6)
	for i := range c.Rules.Conn {
		c.Rules.Conn[i].Settings.IPv6 = false
	}
	// The dns rules take the record types of the base config.
	for i := range c.Rules.DNS {
		c.Rules.DNS[i].Settings.QType = c.DNS.QType
	}
}

// safeSNIKey is the TOML path of the safe-sni option, and safeSNIRuleKey
// its path in a tls or quic rule.
const (
	safeSNIKey     = "desync.safe-sni"
	safeSNIRuleKey = "safe-sni"
)

// NeedsPickedSafeSNI reports whether a safe-sni must be picked at startup:
// the base config, a tls rule or a quic rule leaves safe-sni unset and sends
// fakes that carry it. Those are TLS preflight fakes without
// fake-preflight-data, which are a Client Hello for it, and fake QUIC
// packets, outside HTTP mode, which has no UDP path. A safe-sni set for the
// base config is set for every rule without its own too, as they inherit it.
func (c *Config) NeedsPickedSafeSNI() bool {
	if c.IsSet(safeSNIKey) {
		return false
	}
	quic := c.App.Mode != AppModeHTTP
	if sendsClientHelloFakes(c.Desync.TLS) || (quic && c.Desync.QUIC.UsesFakes()) {
		return true
	}
	for _, r := range c.Rules.TLS {
		if !r.IsSet(safeSNIRuleKey) && sendsClientHelloFakes(r.Settings.TLS) {
			return true
		}
	}
	if !quic {
		return false
	}
	for _, r := range c.Rules.QUIC {
		if !r.IsSet(safeSNIRuleKey) && r.Settings.QUIC.UsesFakes() {
			return true
		}
	}
	return false
}

// sendsClientHelloFakes reports whether o sends TLS preflight fakes that are
// a Client Hello for the safe-sni.
func sendsClientHelloFakes(o HTTPSOptions) bool {
	return !o.Skip && o.FakePreflight > 0 && len(o.FakePreflightData) == 0
}

// SetSafeSNI sets the safe-sni to name where the user left it unset: in the
// base config, unless it is set there, and then in every tls rule and quic
// rule without its own. A safe-sni the user set, for the base config or a
// rule, is kept.
func (c *Config) SetSafeSNI(name string) {
	if c.IsSet(safeSNIKey) {
		return
	}
	c.Desync.SafeSNI = name
	for i := range c.Rules.TLS {
		if !c.Rules.TLS[i].IsSet(safeSNIRuleKey) {
			c.Rules.TLS[i].Settings.SafeSNI = name
		}
	}
	for i := range c.Rules.QUIC {
		if !c.Rules.QUIC[i].IsSet(safeSNIRuleKey) {
			c.Rules.QUIC[i].Settings.SafeSNI = name
		}
	}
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
