//go:build e2e && unix && !linux && !freebsd

package e2e

import "os/exec"

// startChild starts cmd, spoofdpi, as it is: macOS has no parent death
// signal. The tests keep within -timeout instead (requireTimeLeft).
func startChild(cmd *exec.Cmd) error { return cmd.Start() }
