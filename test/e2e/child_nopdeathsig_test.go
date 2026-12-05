//go:build e2e && !linux && !freebsd

package e2e

import "os/exec"

// setParentDeathSignal does nothing: macOS has no parent death
// signal. The tests keep within -timeout instead (requireTimeLeft).
func setParentDeathSignal(*exec.Cmd) {}
