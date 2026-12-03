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
//   - 'connection.default-fake-ttl' → 'desync.hop-count-default', per key
//
// When both the old and the new name are set, the new one wins and a
// warning says the old one is ignored. The ok result is false when m has
// no 'desync' table and nothing was folded in.
//
// TODO(deprecated): the names above were moved under 'desync' after v1.6.1.
// Remove this file, its calls in Config.UnmarshalTOML (config.go) and
// resolveRules (load.go), the --https-* and --default-fake-ttl flags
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
		if _, set := merged[newKey]; set {
			warnLegacyIgnored(oldName, newName)
			return
		}
		warnLegacyRenamed(oldName, newName)
		merged[newKey] = old
	}
	moveWhole("https", "tls",
		name("[https]", "https"), name("[desync.tls]", "desync.tls"))
	moveWhole("udp", "udp",
		name("[udp]", "udp"), name("[desync.udp]", "desync.udp"))

	if conn, isTable := m["connection"].(map[string]any); isTable {
		if old, has := conn["default-fake-ttl"]; has {
			hasDesync = true
			if _, set := merged["hop-count-default"]; set {
				warnLegacyIgnored("connection.default-fake-ttl", "desync.hop-count-default")
			} else {
				warnLegacyRenamed("connection.default-fake-ttl", "desync.hop-count-default")
				merged["hop-count-default"] = old
			}
		}
	}

	return merged, hasDesync
}

func warnLegacyRenamed(oldName, newName string) {
	AddWarnMsg(fmt.Sprintf("'%s' is deprecated; rename to '%s'", oldName, newName))
}

func warnLegacyIgnored(oldName, newName string) {
	AddWarnMsg(fmt.Sprintf("'%s' is ignored because '%s' is set", oldName, newName))
}
