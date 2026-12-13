//go:build unix

package livetest

import (
	"os"
	"syscall"
)

// spoofdpiProcAttr returns the attributes spoofdpi is started with: none
// here, as interrupt reaches it with a signal.
func spoofdpiProcAttr() *syscall.SysProcAttr {
	return nil
}

// interrupt asks spoofdpi, started as p, to stop, with SIGINT.
func interrupt(p *os.Process) error {
	return p.Signal(syscall.SIGINT)
}
