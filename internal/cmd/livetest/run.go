package livetest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"
)

// The defaults of the livetest command's options, which a RunFunc runs
// with too.
const (
	defaultRepeat  = 10
	defaultTimeout = 6 * time.Second
)

// Target is a site that a Case requests.
type Target struct {
	// Host is a host name or an IP address, without the brackets of an
	// IPv6 address.
	Host string
	Port int
	// HTTPS requests the site over HTTPS.
	HTTPS bool
	// QUIC checks the site over QUIC, whether or not its server speaks it.
	QUIC bool
}

// Case is a case a RunFunc tests.
type Case struct {
	// Rule is the case's --desync-rule value, which must have a match.
	Rule string
	// Targets are the sites the case requests; there must be at least one.
	Targets []Target
}

// RunFunc tests cases, after the baseline, as the livetest command does
// with its default options and the server options commonArgs, which every
// case runs with. Each case requests its own targets, and the baseline
// every target of the cases, with the protocols any case tries for it.
// It checks no server for QUIC support. It writes the report to stdout and
// progress and warnings to stderr. It fails as Run does, and when there is
// no case.
type RunFunc func(
	ctx context.Context,
	commonArgs []string,
	cases []Case,
	stdout, stderr io.Writer,
) error

// NewRunFunc returns the RunFunc that runs the spoofdpi binary executable
// returns. The common options and the rules are checked as those of the
// livetest command are.
func NewRunFunc(executable func() (string, error)) RunFunc {
	return func(
		ctx context.Context,
		commonArgs []string,
		cases []Case,
		stdout, stderr io.Writer,
	) error {
		if len(cases) == 0 {
			return errors.New("no cases to test")
		}
		tcs := make([]testCase, 0, len(cases)+1)
		rules := make([]string, len(cases))
		tcs = append(tcs, testCase{id: baselineID})
		for i, c := range cases {
			targets, err := caseTargets(c.Targets)
			if err != nil {
				return fmt.Errorf("case %d: %w", i+1, err)
			}
			rules[i] = c.Rule
			tcs = append(
				tcs,
				testCase{id: strconv.Itoa(i + 1), rule: c.Rule, targets: targets},
			)
		}
		tcs[0].targets = unionTargets(tcs[1:])

		bin, err := executable()
		if err != nil {
			return fmt.Errorf("find the spoofdpi executable: %w", err)
		}
		names, err := ruleNames(ctx, commonArgs, rules)
		if err != nil {
			return err
		}
		for i, name := range names {
			tcs[i+1].name = name
		}
		opts := Options{
			Bin:        bin,
			CommonArgs: commonArgs,
			Repeat:     defaultRepeat,
			Timeout:    defaultTimeout,
			UserAgent:  DefaultUserAgent,
		}
		return run(ctx, opts, tcs, nil, stdout, stderr)
	}
}

// caseTargets returns the targets of a Case, checking that there is one,
// that each names a valid host and port and tries a protocol, and that no
// site is given twice.
func caseTargets(targets []Target) ([]target, error) {
	if len(targets) == 0 {
		return nil, errors.New("no targets to test")
	}
	parsed := make([]target, 0, len(targets))
	seen := map[string]bool{}
	for _, t := range targets {
		v := JoinHost(t.Host, t.Port)
		host, port, err := SplitHost(v)
		if err != nil {
			return nil, fmt.Errorf("target: %w", err)
		}
		s := site{host: host, port: port}
		switch {
		case !t.HTTPS && !t.QUIC:
			return nil, fmt.Errorf("target %q tries neither HTTPS nor QUIC", v)
		case seen[s.key()]:
			return nil, fmt.Errorf("target %q is given twice", v)
		}
		seen[s.key()] = true
		parsed = append(parsed, target{site: s, https: t.HTTPS, quic: t.QUIC})
	}
	return parsed, nil
}

// unionTargets returns every site of the targets of cases once, in the
// order they first appear, with every protocol that any case tries for it.
func unionTargets(cases []testCase) []target {
	var union []target
	index := map[string]int{}
	for _, c := range cases {
		for _, t := range c.targets {
			i, ok := index[t.site.key()]
			if !ok {
				index[t.site.key()] = len(union)
				union = append(union, t)
				continue
			}
			union[i].https = union[i].https || t.https
			union[i].quic = union[i].quic || t.quic
		}
	}
	return union
}
