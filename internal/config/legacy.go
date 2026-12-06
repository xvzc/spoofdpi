package config

import "fmt"

// legacyDesyncTable returns the effective 'desync' table of a raw top-level
// TOML map, or of a raw rule map when topLevel is false, with the keys that
// moved into 'desync' folded in. It does not modify m.
//
// Only the names released in v1.6.1 are folded in, each with a deprecation
// warning:
//   - 'https' → 'desync.tls', as a whole table
//   - 'udp' → 'desync.udp', as a whole table
//   - 'connection.default-fake-ttl' → 'desync.fake-ttl.default', per key,
//     with its value converted from a hop count to a TTL
//
// When both the old and the new name are set, the new one wins and a
// warning says the old one is ignored. A new table that holds only its rule
// array, such as [[desync.tls.rules]], is not set: the old table's keys are
// folded into it next to the array. The ok result is false when m has
// no 'desync' table and nothing was folded in.
//
// TODO(deprecated): the names above were moved under 'desync' after v1.6.1.
// Remove this file, its calls in Config.UnmarshalTOML (config.go) and
// resolveRules (load.go), the --https-*, --udp-* and --default-fake-ttl flags
// (cli.go) and the notes in docs/user-guide/tls.md, rules.md and
// connection.md.
func legacyDesyncTable(m map[string]any, topLevel bool) (table any, ok bool) {
	raw, hasDesync := m["desync"]
	desync := map[string]any{}
	if hasDesync {
		var isTable bool
		if desync, isTable = raw.(map[string]any); !isTable {
			// Leave the wrong type to DesyncOptions.UnmarshalTOML to report.
			return raw, true
		}
	}

	merged := make(map[string]any, len(desync))
	for k, v := range desync {
		merged[k] = v
	}

	name := func(topLevelName, ruleName string) string {
		if topLevel {
			return topLevelName
		}
		return ruleName
	}
	moveWhole := func(oldKey, newKey, oldName, newName string) {
		old, has := m[oldKey]
		if !has {
			return
		}
		hasDesync = true
		target, set := merged[newKey]
		rules, onlyRules := onlyRulesTable(target)
		if set && !onlyRules {
			warnLegacyIgnored(oldName, newName)
			return
		}
		warnLegacyRenamed(oldName, newName)
		oldTable, isTable := old.(map[string]any)
		if !onlyRules || !isTable {
			// A non-table old value is left to its UnmarshalTOML to report.
			merged[newKey] = old
			return
		}
		// The new table holds only its rules array, such as
		// [[desync.tls.rules]], which sets no option of the table itself.
		withRules := make(map[string]any, len(oldTable)+1)
		for k, v := range oldTable {
			withRules[k] = v
		}
		withRules["rules"] = rules
		merged[newKey] = withRules
	}
	moveWhole("https", "tls",
		name("[https]", "https"), name("[desync.tls]", "desync.tls"))
	moveWhole("udp", "udp",
		name("[udp]", "udp"), name("[desync.udp]", "desync.udp"))

	if conn, isTable := m["connection"].(map[string]any); isTable {
		if old, has := conn["default-fake-ttl"]; has {
			hasDesync = true
			newName := name("[desync.fake-ttl] default", "desync.fake-ttl.default")
			rawFakeTTL, hasFakeTTL := merged["fake-ttl"]
			fakeTTL, fakeTTLIsTable := rawFakeTTL.(map[string]any)
			_, defaultSet := fakeTTL["default"]
			switch {
			case hasFakeTTL && !fakeTTLIsTable:
				// The old key cannot be folded into a 'fake-ttl' that is
				// not a table; FakeTTLOptions.UnmarshalTOML reports it.
			case defaultSet:
				warnLegacyIgnored("connection.default-fake-ttl", newName)
			default:
				withDefault := make(map[string]any, len(fakeTTL)+1)
				for k, v := range fakeTTL {
					withDefault[k] = v
				}
				if n, isInt := old.(int64); isInt && n >= 1 {
					ttl := legacyFakeTTLDefault(n)
					AddWarnMsg(fmt.Sprintf(
						"'connection.default-fake-ttl' is deprecated; "+
							"set '%s = %d', the TTL it gave", newName, ttl))
					withDefault["default"] = ttl
				} else {
					// Not a hop count to convert: FakeTTLOptions.UnmarshalTOML
					// reports it under its new name.
					warnLegacyRenamed("connection.default-fake-ttl", newName)
					withDefault["default"] = old
				}
				merged["fake-ttl"] = withDefault
			}
		}
	}

	return merged, hasDesync
}

// onlyRulesTable reports whether v is a table whose only key is 'rules', and
// returns that key's value.
func onlyRulesTable(v any) (rules any, ok bool) {
	table, isTable := v.(map[string]any)
	if !isTable || len(table) != 1 {
		return nil, false
	}
	rules, ok = table["rules"]
	return rules, ok
}

// legacyFakeTTLDefault returns the 'fake-ttl.default' that gives the fake
// TTL that 'default-fake-ttl' = n gave in v1.6.1. There n was the hop count
// assumed until the real one was learned, and the fake TTL was one less than
// the hop count, at least 1: max(n, 2) - 1. 'fake-ttl.default' is the TTL
// itself, with no offset applied.
func legacyFakeTTLDefault(n int64) int64 {
	return max(n, 2) - 1
}

// legacyKeyPaths maps the dotted TOML paths of deprecated keys, as found in
// a top-level or rule table with its 'desync' table taken from
// legacyDesyncTable, to their new paths. An empty new path marks a key that
// sets no option: one that legacyDesyncTable folds into that 'desync'
// table, where its new path is found, or one that is only warned about and
// otherwise ignored.
//
// TODO(deprecated): remove each entry with the fallback or the warning of
// its key, in legacyDesyncTable, the UnmarshalTOML methods (types.go) or
// warnBlockRemoved (load.go).
var legacyKeyPaths = map[string]string{
	"https":                       "",
	"udp":                         "",
	"connection.default-fake-ttl": "",
	"desync.tls.fake-count":       "desync.tls.fake-preflight",
	"desync.tls.fake-packet":      "desync.tls.fake-preflight-data",
	"desync.tls.custom-segments":  "desync.tls.custom-split",
	"desync.udp.fake-count":       "desync.udp.fake-preflight",
	"desync.udp.fake-packet":      "desync.udp.fake-preflight-data",
	"app.gateway":                 "",
	"dns.qtype":                   "",
	"dns.cache":                   "",
	"desync.tls.chunk-size":       "",
	"block":                       "",
}

func warnLegacyRenamed(oldName, newName string) {
	AddWarnMsg(fmt.Sprintf("'%s' is deprecated; rename to '%s'", oldName, newName))
}

func warnLegacyIgnored(oldName, newName string) {
	AddWarnMsg(fmt.Sprintf("'%s' is ignored because '%s' is set", oldName, newName))
}
