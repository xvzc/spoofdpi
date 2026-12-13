//go:build e2e

package e2e

import (
	"os"

	"golang.org/x/sys/windows"
)

// chownToSudoUser does nothing: Windows has no sudo, and the artifacts
// belong to the user who ran the tests.
func chownToSudoUser() {}

// interrupt asks spoofdpi, started as p, to stop, with a CTRL_BREAK_EVENT to
// its process group (see startChild), which Go delivers to it as
// os.Interrupt: Windows has no signals to send, and
// Process.Signal(os.Interrupt) fails there. The event reaches spoofdpi only
// through the console that the test binary shares with it.
func interrupt(p *os.Process) error {
	return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(p.Pid))
}
