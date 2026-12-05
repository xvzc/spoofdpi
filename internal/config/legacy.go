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
//   - 'connection.default-fake-ttl' → 'desync.fake-ttl-default', per key, with
//     its value converted from a hop count to a TTL
//
// When both the old and the new name are set, the new one wins and a
// warning says the old one is ignored. The ok result is false when m has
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
			if _, set := merged["fake-ttl-default"]; set {
				warnLegacyIgnored("connection.default-fake-ttl", "desync.fake-ttl-default")
			} else if n, isInt := old.(int64); isInt && n >= 1 {
				ttl := legacyFakeTTLDefault(n)
				AddWarnMsg(fmt.Sprintf(
					"'connection.default-fake-ttl' is deprecated; "+
						"set 'desync.fake-ttl-default = %d', the TTL it gave", ttl))
				merged["fake-ttl-default"] = ttl
			} else {
				// Not a hop count to convert: DesyncOptions.UnmarshalTOML
				// reports it under its new name.
				warnLegacyRenamed("connection.default-fake-ttl", "desync.fake-ttl-default")
				merged["fake-ttl-default"] = old
			}
		}
	}

	return merged, hasDesync
}

// legacyFakeTTLDefault returns the 'fake-ttl-default' that gives the fake
// TTL that 'default-fake-ttl' = n gave in v1.6.1. There n was the hop count
// assumed until the real one was learned, and the fake TTL was one less than
// the hop count, at least 1: max(n, 2) - 1. 'fake-ttl-default' is the TTL
// itself, with no offset applied.
func legacyFakeTTLDefault(n int64) int64 {
	return max(n, 2) - 1
}

func warnLegacyRenamed(oldName, newName string) {
	AddWarnMsg(fmt.Sprintf("'%s' is deprecated; rename to '%s'", oldName, newName))
}

func warnLegacyIgnored(oldName, newName string) {
	AddWarnMsg(fmt.Sprintf("'%s' is ignored because '%s' is set", oldName, newName))
}
