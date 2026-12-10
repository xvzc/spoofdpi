package config

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/urfave/cli/v3"
)

// configNotFoundMsg is the warning Load adds when it searches the default
// locations and finds no config file.
const configNotFoundMsg = "config file not found"

// Load assembles the effective Config from three sources, in precedence
// order: defaults → TOML → CLI flags. After all layers are merged it
// runs Finalize (cross-field defaults), the semantic checks of Validate,
// and resolveRuleSets (eager-resolve rules on top of the finalized base
// RuntimeConfig), so an error of the base is reported before one of the
// rules. Returns the resolved Config and the path of the TOML file that
// was used (or "" if none).
//
// flagPatch holds the options of the runtime sections that the flags set,
// and appOverrides the closures that the app flags append during cmd.Run,
// one per flag the user actually set. Applying them after loadTOML is what
// makes CLI win over TOML.
func Load(
	cmd *cli.Command,
	flagPatch *RuntimePatch,
	appOverrides []func(*AppOptions),
) (*Config, string, error) {
	cfg := DefaultConfig()

	configPath, m, err := loadTOML(cmd, cfg)
	if err != nil {
		return nil, "", err
	}
	rawKindRules, err := kindRulesFromMap(m)
	if err != nil {
		return nil, "", fmt.Errorf("error parsing '%s': %w", configPath, err)
	}

	cfg.applyPatch(flagPatch)
	for _, apply := range appOverrides {
		apply(&cfg.App)
	}

	if err := cfg.Finalize(); err != nil {
		return nil, "", err
	}
	if err := cfg.Validate(); err != nil {
		return nil, "", err
	}

	configDir := filepath.Dir(configPath)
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

	if cfg.Rules, err = resolveRuleSets(rawKindRules, &cfg.RuntimeConfig); err != nil {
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

// kindRulesFromMap extracts the raw entries of each rule array, such as
// [[desync.rules]], from an already-decoded TOML map, keyed by the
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
