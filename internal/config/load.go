package config

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/urfave/cli/v3"
)

// configNotFoundMsg is the warning Load adds when it searches the default
// locations and finds no config file.
const configNotFoundMsg = "config file not found"

// Load assembles the effective Config from three sources, in precedence
// order: defaults → TOML → CLI flags. After all layers are merged it
// runs Finalize (cross-field defaults), resolveRules and resolveRuleSets
// (eager-resolve rules on top of the finalized base RuntimeConfig),
// appendLegacyRules (adds each [[rules]] entry to the rules of the kinds it
// sets), and the semantic checks of Validate, with those of the [[rules]]
// entries (validateLegacyRules) between its base and rule checks. Returns
// the resolved Config and the path of the TOML file that was used (or ""
// if none).
//
// cliOverrides is the slice of closures appended by Flag.Action
// callbacks during cmd.Run — one per flag the user actually set.
// Applying them after loadTOML is what makes CLI win over TOML.
func Load(cmd *cli.Command, cliOverrides []func(*Config)) (*Config, string, error) {
	cfg := DefaultConfig()

	configPath, m, err := loadTOML(cmd, cfg)
	if err != nil {
		return nil, "", err
	}
	rawRules := rulesFromMap(m)
	rawKindRules, err := kindRulesFromMap(m)
	if err != nil {
		return nil, "", fmt.Errorf("error parsing '%s': %w", configPath, err)
	}

	for _, apply := range cliOverrides {
		apply(cfg)
	}

	if err := cfg.Finalize(); err != nil {
		return nil, "", err
	}

	configDir := filepath.Dir(configPath)
	for i, rule := range rawRules {
		if v, ok := rule["match"]; ok {
			if err := expandFileMatchList(
				v,
				fmt.Sprintf("rule %d", i),
				configDir,
			); err != nil {
				return nil, "", err
			}
		}
	}
	for _, path := range ruleArrayPaths {
		for i, rule := range rawKindRules[path] {
			if v, ok := rule["match"]; ok {
				label := kindRuleLabel(path, i)
				if err := expandFileMatchList(v, label, configDir); err != nil {
					return nil, "", err
				}
			}
		}
	}

	rules, err := resolveRules(rawRules, cfg.RuntimeConfig)
	if err != nil {
		return nil, "", err
	}
	if cfg.Rules, err = resolveRuleSets(rawKindRules, &cfg.RuntimeConfig); err != nil {
		return nil, "", err
	}
	if err := appendLegacyRules(&cfg.Rules, rules, &cfg.RuntimeConfig); err != nil {
		return nil, "", err
	}

	warnUDPFakesWithoutQUIC(cfg, rules)

	// Validate's checks in order, with the [[rules]] entries between the base
	// config and the rules of each kind.
	if err := cfg.validateBase(); err != nil {
		return nil, "", err
	}
	if err := validateLegacyRules(rules); err != nil {
		return nil, "", err
	}
	if err := cfg.validateRules(); err != nil {
		return nil, "", err
	}

	return cfg, configPath, nil
}

// loadTOML resolves the TOML config path (custom --config flag, env var,
// or one of the default locations), then decodes it onto cfg if found.
// The decode-into-defaults trick preserves cfg's pre-populated values
// for any TOML key that's absent. Returns the path of the decoded file (or
// "" if none was loaded) and the decoded map, from which the raw rules are
// extracted so no second file read is needed. A search that finds no file
// adds a warning; --clean, which skips the search, does not.
func loadTOML(cmd *cli.Command, cfg *Config) (string, map[string]any, error) {
	if cmd.Bool("clean") {
		return "", nil, nil
	}

	configPath, err := findConfigFile(cmd.String("config"))
	if err != nil {
		return "", nil, err
	}
	if configPath == "" {
		AddWarnMsg(configNotFoundMsg)
		AddWarnMsg(
			" please try 'sudo -E spoofdpi' if you expect a configuration to be loaded",
		)
		return "", nil, nil
	}

	m, err := fromTomlFile(configPath, cfg)
	if err != nil {
		return "", nil, fmt.Errorf("error parsing '%s': %w", configPath, err)
	}

	return configPath, m, nil
}

// findConfigFile returns explicitPath if it is not empty (an error if it
// does not exist), otherwise the first default TOML config location that
// exists, or "" if there is none.
func findConfigFile(explicitPath string) (string, error) {
	const configFilename = "spoofdpi.toml"
	configDirs := []string{
		path.Join(string(os.PathSeparator), "etc", configFilename),
		path.Join(os.Getenv("XDG_CONFIG_HOME"), "spoofdpi", configFilename),
		path.Join(determineRealHome(), ".config", "spoofdpi", configFilename),
	}

	return searchTomlFile(explicitPath, configDirs)
}

// rulesFromMap extracts raw [[rules]] entries from an already-decoded TOML
// map.
func rulesFromMap(m map[string]any) []map[string]any {
	rules, _ := m["rules"].([]map[string]any)
	return rules
}

// kindRulesFromMap extracts the raw entries of each rule array, such as
// [[desync.tls.rules]], from an already-decoded TOML map, keyed by the
// array's path. An array may be written as [[...]] tables or as an inline
// array of tables; anything else is an error.
func kindRulesFromMap(m map[string]any) (map[string][]map[string]any, error) {
	raw := map[string][]map[string]any{}
	for _, path := range ruleArrayPaths {
		var v any = m
		for key := range strings.SplitSeq(path, ".") {
			table, _ := v.(map[string]any)
			v = table[key]
		}
		switch rules := v.(type) {
		case nil:
		case []map[string]any:
			raw[path] = rules
		case []any:
			for _, item := range rules {
				table, ok := item.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("'%s' must be an array of tables", path)
				}
				raw[path] = append(raw[path], table)
			}
		default:
			return nil, fmt.Errorf("'%s' must be an array of tables", path)
		}
	}
	return raw, nil
}

// resolveRules expands raw legacy [[rules]] tables into a slice of
// fully-populated legacyRules. Each rule's Config is pre-filled from the
// finalized base RuntimeConfig and then overlaid with whatever the rule's
// own TOML supplies. Because each section's UnmarshalTOML preserves existing
// values for absent keys, sparse rule overrides inherit unset fields
// from base — that's the point of doing this after Finalize rather
// than at decode time.
func resolveRules(raw []map[string]any, base RuntimeConfig) ([]legacyRule, error) {
	rules := make([]legacyRule, 0, len(raw))
	var blockRules []string
	for i, item := range raw {
		r := legacyRule{ //exhaustruct:enforce
			Name:     "",
			Priority: 0,
			Match:    nil,
			IPv6:     nil,
			Config:   base,
			set:      nil,
		}

		// Override semantics: desync.tls.skip, desync.udp.skip and desync.quic.skip are
		// intentionally NOT inherited from base. Rules always start with
		// skip=false; only the rule's own TOML can set it to true. This way
		// a global skip=true on the static config can leave non-matched
		// traffic alone without silently turning rules into no-ops.
		// The rule's desync UnmarshalTOML below will overwrite this
		// only if the rule explicitly sets skip.
		r.Config.Desync.TLS.Skip = false
		r.Config.Desync.UDP.Skip = false
		r.Config.Desync.QUIC.Skip = false

		if v, ok := item["name"].(string); ok {
			r.Name = v
		}
		if v, ok := item["priority"]; ok {
			pv, perr := parseIntFn[uint16](checkUint16)(v)
			if perr != nil {
				return nil, fmt.Errorf("rule %d: priority: %w", i, perr)
			}
			r.Priority = pv
		}
		if _, ok := item["block"]; ok {
			blockRules = append(blockRules, ruleLabel(i, r.Name))
		}
		// Config.IPv6 already holds the global value, which a rule without
		// its own ipv6 inherits.
		if v, ok := item["ipv6"]; ok {
			ipv6, perr := parseBoolFn()(v)
			if perr != nil {
				return nil, fmt.Errorf("rule %d: ipv6: %w", i, perr)
			}
			r.IPv6 = &ipv6
			r.Config.IPv6 = ipv6
		}
		if v, ok := item["match"]; ok {
			r.Match = &MatchAttrs{} //exhaustruct:enforce
			if err := r.Match.UnmarshalTOML(v); err != nil {
				return nil, fmt.Errorf("rule %d: match: %w", i, err)
			}
		}
		if v, ok := item["dns"]; ok {
			if err := unmarshalScoped(i, r.Config.DNS.UnmarshalTOML, v); err != nil {
				return nil, fmt.Errorf("rule %d: dns: %w", i, err)
			}
		}
		var desync any
		var hasDesync bool
		_ = scopeWarnings(fmt.Sprintf("rule %d", i), func() error {
			desync, hasDesync = legacyDesyncTable(item, false)
			return nil
		})
		if hasDesync {
			if err := unmarshalScoped(i, r.Config.Desync.UnmarshalTOML, desync); err != nil {
				return nil, fmt.Errorf("rule %d: desync: %w", i, err)
			}
		}
		r.set = tomlKeyPaths(item, desync)
		if v, ok := item["connection"]; ok {
			if err := unmarshalScoped(i, r.Config.Conn.UnmarshalTOML, v); err != nil {
				return nil, fmt.Errorf("rule %d: connection: %w", i, err)
			}
		}

		rules = append(rules, r)
	}
	warnBlockRemoved(blockRules)
	return rules, nil
}

// warnUDPFakesWithoutQUIC warns, once for the base config and once for each
// [[rules]] entry, that sends [desync.udp] fakes without configuring QUIC at
// all. A [[desync.udp.rules]] entry is not warned about: its user already
// knows the sections of the desync table.
//
// QUIC flows used the [desync.udp] options before [desync.quic] existed, so
// such a config used to fake them. Now they follow [desync.quic], whose
// fake-preflight defaults to 0: upgrading silently stops those fakes. The
// default stays 0 because fake QUIC Initials are a new technique that the
// user must opt in to, so the warning is the only notice. Any [desync.quic]
// key or --desync-quic-* flag, even skip or an explicit 0, shows that the
// user knows the section and needs no warning. Only IsSet can tell that
// from the defaults.
//
// A scope has UDP fakes when its udp is not skipped and its fake-preflight
// is above 0.
//
// A quic option set for the base config, in TOML or by flag, counts for the
// rules too, as they inherit it. A rule is warned about only when its own
// desync.udp.fake-preflight differs from the base's, as it would repeat the
// base warning otherwise.
func warnUDPFakesWithoutQUIC(cfg *Config, rules []legacyRule) {
	const msg = "QUIC flows use [desync.quic] and get no [desync.udp] fakes; " +
		"set 'desync.quic.fake-preflight' (or 'desync.quic.mode = \"drop\"')"

	usesFakes := func(o UDPOptions) bool { return !o.Skip && o.FakePreflight > 0 }

	baseSet := cfg.IsSet("desync.quic")
	base := cfg.Desync.UDP
	if usesFakes(base) && !baseSet {
		AddWarnMsg(msg)
	}
	for i, rule := range rules {
		udp := rule.Config.Desync.UDP
		if !usesFakes(udp) || (usesFakes(base) && udp.FakePreflight == base.FakePreflight) {
			continue
		}
		if baseSet || rule.isSet("desync.quic") {
			continue
		}
		AddWarnMsg(fmt.Sprintf("rule %d: %s", i, msg))
	}
}

// warnBlockRemoved adds one warning for the rules, given by ruleLabel,
// that set the removed 'block' option.
//
// TODO(deprecated): 'block' was removed after v1.6.0. Remove this warning,
// its legacyKeyPaths entry (legacy.go) and the note in
// docs/user-guide/rules.md.
func warnBlockRemoved(blockRules []string) {
	if len(blockRules) == 0 {
		return
	}
	scope := "rule "
	if len(blockRules) > 1 {
		scope = "rules "
	}
	AddWarnMsg(scope + strings.Join(blockRules, ", ") +
		": 'block' is removed and ignored; the traffic it matched is no longer blocked")
}

// ruleLabel names rule i in a warning: its index, and its name if it has one.
func ruleLabel(i int, name string) string {
	if name == "" {
		return strconv.Itoa(i)
	}
	return fmt.Sprintf("%d (%q)", i, name)
}

// expandFileMatchList expands any file: entries in the domains/cidrs
// arrays of a raw match map in-place. Missing files emit a warning via
// AddWarnMsg; other I/O failures return an error prefixed with label, which
// names the rule.
func expandFileMatchList(v any, label string, configDir string) error {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	for _, key := range []string{"domains", "cidrs"} {
		arr, ok := m[key].([]any)
		if !ok {
			continue
		}
		entries := make([]string, 0, len(arr))
		for _, e := range arr {
			if s, ok := e.(string); ok {
				entries = append(entries, s)
			}
		}
		expanded, err := resolveEntries(entries, configDir)
		if err != nil {
			return fmt.Errorf("%s: match.%s: %w", label, key, err)
		}
		result := make([]any, len(expanded))
		for j, s := range expanded {
			result[j] = s
		}
		m[key] = result
	}
	return nil
}

// unmarshalScoped runs one section's UnmarshalTOML for rule i, prefixing
// the warnings it adds with "rule i".
func unmarshalScoped(i int, fn func(any) error, v any) error {
	return scopeWarnings(fmt.Sprintf("rule %d", i), func() error { return fn(v) })
}
