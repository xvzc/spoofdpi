package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/urfave/cli/v3"
	servecmd "github.com/xvzc/spoofdpi/internal/cmd/serve"
)

// Version and commit are set at build time.
var (
	version = "dev"
	commit  = "unknown"
	build   = "unknown"
)

func main() {
	info := servecmd.BuildInfo{Version: version, Commit: commit, Build: build}
	selected := newCommandRegistry(
		func() *cli.Command { return servecmd.NewCommand(info) },
		servecmd.Flags,
		os.Executable,
	).selectCommand(os.Args)
	if selected.err != nil {
		// It exits, so the nil selected.cmd is never run.
		reportServerError(selected.err)
	}
	if err := selected.cmd.Run(context.Background(), selected.args); err != nil {
		if selected.runsServer {
			reportServerError(err)
		}
		fmt.Fprintf(os.Stderr, "%s: %v\n", selected.cmd.Name, err)
		// An interrupted livetest run or probe exits with the signal's status.
		var status interface{ ExitStatus() int }
		if errors.As(err, &status) {
			os.Exit(status.ExitStatus())
		}
		os.Exit(1)
	}
}

// reportServerError prints err as a server error and exits.
func reportServerError(err error) {
	fmt.Println("application failed to start")
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
