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

// interruptProcess asks spoofdpi, started as p, to stop, with SIGINT.
func interruptProcess(p *os.Process) error {
	return p.Signal(syscall.SIGINT)
}

// fakePacketsWarning returns the warning run prints when spoofdpi may not
// send fake packets, as livetest, and so spoofdpi, does not run as root,
// or "" when it runs as root.
func fakePacketsWarning() string {
	if os.Geteuid() == 0 {
		return ""
	}
	return "livetest: warning: not running as root; spoofdpi may not send fake packets"
}
