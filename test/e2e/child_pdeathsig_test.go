//go:build e2e && (linux || freebsd)

package e2e

import (
	"os/exec"
	"syscall"
)

// startChild starts cmd, spoofdpi, and makes the kernel send it SIGINT when
// the test binary dies without its cleanups, such as at the panic of go
// test's -timeout, so that spoofdpi stops and resets the network instead of
// keeping the port and the routes.
func startChild(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGINT}
	return cmd.Start()
}
