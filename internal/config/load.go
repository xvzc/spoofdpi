package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BurntSushi/toml"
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
// makes CLI win over TOML. The rule flags, such as --desync-rule, add their
// rules after those of the TOML.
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
	fileRules, err := kindRulesFromMap(m)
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

	// The rules of the flags come after those of the file, so that of two
	// equally specific rules, the flag's wins. The file's rules read their
	// file: lists before any flag is decoded, and resolveRuleSets checks the
	// file's rules of each array before the flags'. Relative file: paths
	// resolve against the config file's directory, or the working directory
	// for a flag's rule.
	configDir := filepath.Dir(configPath)
	raw := map[string][]rawRule{}
	for _, path := range ruleArrayPaths {
		for i, table := range fileRules[path] {
			rule := rawRule{label: kindRuleLabel(path, i), table: table}
			if err := expandFileMatchList(table["match"], rule.label, configDir); err != nil {
				return nil, "", err
			}
			raw[path] = append(raw[path], rule)
		}
	}
	for _, path := range ruleArrayPaths {
		flag := ruleFlagNames[path]
		values, _ := cmd.Value(flag).([]string)
		for j, value := range values {
			rule := rawRule{label: fmt.Sprintf("--%s[%d]", flag, j), table: nil}
			if rule.table, err = decodeRuleFlag(value); err != nil {
				return nil, "", fmt.Errorf("%s: %w", rule.label, err)
			}
			if err := expandFileMatchList(rule.table["match"], rule.label, ""); err != nil {
				return nil, "", err
			}
			raw[path] = append(raw[path], rule)
		}
	}

	if cfg.Rules, err = resolveRuleSets(raw, &cfg.RuntimeConfig); err != nil {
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
		// Under sudo, the default locations are root's unless -E keeps the
		// user's environment. Windows has no sudo, and a process that UAC
		// elevates keeps the user's %APPDATA%.
		if runtime.GOOS != "windows" {
			AddWarnMsg(
				" please try 'sudo -E spoofdpi' if you expect a configuration to be loaded",
			)
		}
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
	return searchTomlFile(explicitPath, defaultConfigPaths(runtime.GOOS))
}

// defaultConfigPaths returns the default TOML config locations on goos, in
// the order they are searched. On Windows it is spoofdpi\spoofdpi.toml in
// %APPDATA%, the directory os.UserConfigDir returns there, or none when
// %APPDATA% is not set.
func defaultConfigPaths(goos string) []string {
	const configFilename = "spoofdpi.toml"
	if goos == "windows" {
		appData := os.Getenv("APPDATA")
		if appData == "" {
			return nil
		}
		return []string{filepath.Join(appData, "spoofdpi", configFilename)}
	}
	return []string{
		path.Join(string(os.PathSeparator), "etc", configFilename),
		path.Join(os.Getenv("XDG_CONFIG_HOME"), "spoofdpi", configFilename),
		path.Join(determineRealHome(), ".config", "spoofdpi", configFilename),
	}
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

// decodeRuleFlag decodes the value of a rule flag, such as --desync-rule,
// which is the inside of a TOML inline table, into the entry of a rule array.
func decodeRuleFlag(value string) (map[string]any, error) {
	// An inline table is one line; a line break would let the value close it
	// and go on with other TOML, such as a [rule.match] table.
	if strings.ContainsAny(value, "\r\n") {
		return nil, fmt.Errorf("must be on one line")
	}
	var doc map[string]any
	if _, err := toml.Decode("rule = {"+value+"}", &doc); err != nil {
		// The position and the last key of a parse error are those of the
		// wrapped document, not of the value, so only the message is kept.
		if perr, ok := errors.AsType[toml.ParseError](err); ok {
			return nil, errors.New(perr.Message)
		}
		return nil, err
	}
	// The line check above leaves the value no way to close the braces and
	// add keys beside the rule, so this check is only a guard, in case the
	// parser ever allows it.
	rule, ok := doc["rule"].(map[string]any)
	if !ok || len(doc) != 1 {
		return nil, fmt.Errorf("must be the inside of one TOML inline table")
	}
	return rule, nil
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
