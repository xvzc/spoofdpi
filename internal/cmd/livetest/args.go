package livetest

import (
	"slices"
	"strings"
	"unicode"
)

// ServerFlag is a flag of the spoofdpi server command.
type ServerFlag struct {
	// Names are the flag's name and aliases, without dashes.
	Names []string
	// TakesValue is set for a flag that takes a value, that is, one that
	// is not a bool flag.
	TakesValue bool
}

// CaseFlags are the server flags a case, or the livetest command as a
// common option, may set (Allowed) and the ones the livetest command
// controls itself (Reserved).
type CaseFlags struct {
	Allowed  []ServerFlag
	Reserved []ServerFlag
}

// controlledFlags are the server flags a case cannot set, with why.
var controlledFlags = map[string]string{
	"no-tui":                 "set by livetest",
	"app-mode":               "set by livetest",
	"listen-addr":            "set by livetest",
	"log-level":              "set by livetest",
	"clean":                  "set by livetest",
	"config":                 "set by livetest",
	"auto-configure-network": "set by livetest",
	"freebsd-fib":            "set by livetest",
	"help":                   "a case runs the server",
	"version":                "a case runs the server",
}

// SplitServerFlags sorts the server's flags into those a case may set and
// those that the livetest command controls. A flag is controlled when any of its names is,
// so its aliases are controlled too.
func SplitServerFlags(flags []ServerFlag) CaseFlags {
	var split CaseFlags
	for _, f := range flags {
		if controlReason(f) != "" {
			split.Reserved = append(split.Reserved, f)
		} else {
			split.Allowed = append(split.Allowed, f)
		}
	}
	return split
}

func controlReason(f ServerFlag) string {
	for _, name := range f.Names {
		if reason, ok := controlledFlags[name]; ok {
			return reason
		}
	}
	return ""
}

// argFilter keeps the arguments of a case that spoofdpi may run with.
type argFilter struct {
	// flags maps every name of a server flag to how to filter it.
	flags map[string]filteredFlag
}

type filteredFlag struct {
	// canonical is the flag's first name, the same for all its names.
	canonical  string
	takesValue bool
	// reason is why a case cannot set the flag; empty if it can.
	reason string
}

func newArgFilter(flags CaseFlags) argFilter {
	f := argFilter{flags: map[string]filteredFlag{}}
	for _, sf := range flags.Allowed {
		for _, name := range sf.Names {
			f.flags[name] = filteredFlag{canonical: sf.Names[0], takesValue: sf.TakesValue}
		}
	}
	for _, sf := range flags.Reserved {
		reason := controlReason(sf)
		if reason == "" {
			reason = "set by livetest"
		}
		for _, name := range sf.Names {
			f.flags[name] = filteredFlag{
				canonical: sf.Names[0], takesValue: sf.TakesValue, reason: reason,
			}
		}
	}
	return f
}

// filter returns the args without the flags a case cannot set, and a
// description of each argument it dropped. The value of a flag that takes
// one is the next argument, even if it starts with '-'. Other arguments
// that are not flags are dropped too: the server ignores them, and one
// that starts with '-', such as "-5", would end its flag parsing.
func (f argFilter) filter(args []string) (kept, ignored []string) {
	kept = []string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, hasValue, isFlag := parseFlagArg(arg)
		if !isFlag {
			ignored = append(ignored, "argument "+arg)
			continue
		}

		flag, known := f.flags[name]
		if !known {
			ignored = append(ignored, "unknown flag "+arg)
			continue
		}

		tokens := []string{arg}
		if flag.takesValue && !hasValue && i+1 < len(args) {
			i++
			tokens = append(tokens, args[i])
		}
		if flag.reason == "" {
			kept = append(kept, tokens...)
			continue
		}
		ignored = append(ignored, strings.Join(tokens, " ")+" ("+flag.reason+")")
	}
	return kept, ignored
}

// flagTokens splits args into the tokens of each argument: a known flag
// that takes a value and has no "=v" part takes the next argument too. It
// returns, per group, the flag's canonical name, or "" for an argument
// that is not a known flag.
func (f argFilter) flagTokens(args []string) (groups [][]string, names []string) {
	for i := 0; i < len(args); i++ {
		tokens := []string{args[i]}
		canonical := ""
		if name, hasValue, isFlag := parseFlagArg(args[i]); isFlag {
			if flag, known := f.flags[name]; known {
				canonical = flag.canonical
				if flag.takesValue && !hasValue && i+1 < len(args) {
					i++
					tokens = append(tokens, args[i])
				}
			}
		}
		groups = append(groups, tokens)
		names = append(names, canonical)
	}
	return groups, names
}

// without returns args without the flags that others set, each with its
// value, whatever name either uses for it. spoofdpi takes most flags only
// once, so a flag both give must be given once.
func (f argFilter) without(args, others []string) []string {
	_, otherNames := f.flagTokens(others)
	groups, names := f.flagTokens(args)
	var kept []string
	for i, tokens := range groups {
		if names[i] != "" && slices.Contains(otherNames, names[i]) {
			continue
		}
		kept = append(kept, tokens...)
	}
	return kept
}

// parseFlagArg reports whether arg is a flag the way the server's flag
// parser reads one ("--name", "-name", "--name=v" or "-name=v"), and
// returns its name and whether it has an "=v" part.
func parseFlagArg(arg string) (name string, hasValue, isFlag bool) {
	switch {
	case strings.HasPrefix(arg, "--"):
		name = arg[2:]
	case len(arg) > 1 && arg[0] == '-' && unicode.IsLetter(rune(arg[1])):
		name = arg[1:]
	default:
		return "", false, false
	}
	name, _, hasValue = strings.Cut(name, "=")
	return name, hasValue, true
}
