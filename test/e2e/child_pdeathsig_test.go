//go:build e2e && (linux || freebsd)

package e2e

import (
	"os/exec"
	"syscall"
)

// setParentDeathSignal makes the kernel send SIGINT to the child when the
// test binary dies without its cleanups, such as at the panic of go test's
// -timeout, so that spoofdpi stops and resets the network instead of
// keeping the port and the routes.
func setParentDeathSignal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGINT}
}
