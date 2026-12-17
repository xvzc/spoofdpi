package livetest

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// spoofdpiProcAttr returns the attributes spoofdpi is started with: a
// process group of its own, so that the CTRL_BREAK_EVENT of interrupt
// reaches spoofdpi alone. Windows ignores CTRL+C in such a group, so a
// CTRL+C at the console stops spoofdpi through livetest, which interrupts
// it as it stops.
func spoofdpiProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

// interruptProcess asks spoofdpi, started as p, to stop, with a CTRL_BREAK_EVENT
// to its process group, which Go delivers to it as os.Interrupt. Windows
// has no signals to send. The event reaches spoofdpi only through a
// console that livetest shares with it.
func interruptProcess(p *os.Process) error {
	return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(p.Pid))
}

// fakePacketsWarning returns the warning run prints: spoofdpi cannot send
// fake packets on Windows yet, elevated or not.
func fakePacketsWarning() string {
	return "livetest: warning: fake packets are not supported on Windows yet; " +
		"spoofdpi does not send them"
}
