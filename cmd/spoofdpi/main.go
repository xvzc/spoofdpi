// Spoofdpi is a proxy that bypasses Deep Packet Inspection. It fragments and
// desynchronizes TLS handshakes, and can send low-TTL fake packets, so that
// DPI middleboxes misparse a connection that the server handles normally. It
// runs as an HTTP proxy, a SOCKS5 proxy, or a TUN device. This package
// selects the command to run, the server by default, and leaves the rest to
// internal/cmd.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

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
	surviveBrokenPipes()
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

// surviveBrokenPipes makes a write to a closed pipe on stdout or stderr
// fail with EPIPE instead of killing the process with SIGPIPE. When the
// reader of such a pipe, as tee in `spoofdpi | tee`, exits first on Ctrl+C,
// spoofdpi must still restore the network and stop the processes it
// started. Notify is used rather than Ignore because an ignored SIGPIPE
// would stay ignored in the commands spoofdpi runs.
func surviveBrokenPipes() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
}

// reportServerError prints err as a server error and exits.
func reportServerError(err error) {
	fmt.Println("application failed to start")
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
