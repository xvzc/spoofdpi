package livetest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/urfave/cli/v3"
)

// The defaults of the livetest command's options, which a RunFunc runs
// with too.
const (
	defaultRepeat  = 10
	defaultTimeout = 6 * time.Second
)

// Case is a case a RunFunc tests.
type Case struct {
	// Args are the spoofdpi options of the case, as an --add value gives
	// them.
	Args []string
	// Hosts are the hosts the case requests, each one of the run's hosts;
	// nil means every host.
	Hosts []string
}

// RunFunc tests cases, after the baseline, as the livetest command does
// with its default options and the server options commonArgs, which every
// case runs with. hosts are --host values, which the baseline requests,
// and each case requests its own hosts or every host. quicHosts are the
// hosts checked over QUIC, as --quic-host values give them; nil means
// those whose servers speak QUIC, as without --quic-host. A case checks
// over QUIC only the ones it requests. It writes the report to stdout and
// progress and warnings to stderr. It fails as Run does.
type RunFunc func(
	ctx context.Context,
	commonArgs, hosts, quicHosts []string,
	cases []Case,
	stdout, stderr io.Writer,
) error

// NewRunFunc returns the RunFunc that runs the spoofdpi binary executable
// returns. serverFlags returns the server command's flags, from which the
// flags a case may set are read, as for NewCommand; it is called only when
// the RunFunc runs. The hosts are checked as --host values are, the QUIC
// hosts as --quic-host values are, and the arguments of the cases filtered
// as those of --add values are.
func NewRunFunc(
	executable func() (string, error),
	serverFlags func() []cli.Flag,
) RunFunc {
	return func(
		ctx context.Context,
		commonArgs, hosts, quicHosts []string,
		cases []Case,
		stdout, stderr io.Writer,
	) error {
		bin, err := executable()
		if err != nil {
			return fmt.Errorf("find the spoofdpi executable: %w", err)
		}
		return runCases(ctx, bin, caseFlagsFromServer(serverFlags()), commonArgs,
			hosts, quicHosts, cases, stdout, stderr)
	}
}

// runCases is a RunFunc that runs bin, whose cases may set the flags of
// caseFlags.
func runCases(
	ctx context.Context,
	bin string,
	caseFlags CaseFlags,
	commonArgs, hosts, quicHosts []string,
	cases []Case,
	stdout, stderr io.Writer,
) error {
	if len(cases) == 0 {
		return errors.New("no cases to test")
	}
	sites, err := parseHosts(hosts)
	if err != nil {
		return err
	}
	if len(sites) == 0 {
		return errors.New("no hosts to test")
	}
	quicSites, err := parseQUICHosts(quicHosts, sites)
	if err != nil {
		return err
	}
	argsList := make([][]string, len(cases))
	for i, c := range cases {
		argsList[i] = c.Args
	}
	tcs := testCases(argsList, newArgFilter(caseFlags))
	for i, c := range cases {
		if c.Hosts == nil {
			continue
		}
		if len(c.Hosts) == 0 {
			return fmt.Errorf("case %d: no hosts to test", i+1)
		}
		named, err := matchSites(c.Hosts, sites)
		if err != nil {
			return fmt.Errorf("case %d: %w", i+1, err)
		}
		// The case lists its sites in the order of the run's.
		tcs[i+1].sites = slices.DeleteFunc(slices.Clone(sites), func(s site) bool {
			return !slices.Contains(named, s)
		})
	}
	opts := Options{
		Bin:        bin,
		CommonArgs: commonArgs,
		Repeat:     defaultRepeat,
		Timeout:    defaultTimeout,
		CaseFlags:  caseFlags,
		UserAgent:  DefaultUserAgent,
	}
	return run(ctx, opts, sites, quicSites, tcs, stdout, stderr)
}
