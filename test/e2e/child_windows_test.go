//go:build e2e

package e2e

import (
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// startChild starts cmd, spoofdpi, in a process group of its own, so that
// the CTRL_BREAK_EVENT of interrupt reaches spoofdpi alone, not the test
// binary and go test, which share its console. It then puts spoofdpi in
// killJob, so that it cannot outlive the test binary, such as after a
// CTRL+C or the panic of go test's -timeout, and keep its port: Windows has
// no parent death signal. spoofdpi runs before it is in the job; a test
// binary that dies in between leaves it running, and a process it starts
// in between would not be in the job, but spoofdpi starts none.
func startChild(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := assignToKillJob(uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("put spoofdpi in a job object: %w", err)
	}
	return nil
}

// killJob is a job object that kills its processes when its last handle is
// closed, which Windows does when the test binary exits, however it exits.
// Its handle stays open for the life of the test binary.
var killJob struct {
	once   sync.Once
	handle windows.Handle
	err    error
}

// assignToKillJob puts the process pid in killJob, creating killJob first.
func assignToKillJob(pid uint32) error {
	killJob.once.Do(func() {
		job, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			killJob.err = err
			return
		}
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
			BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
				LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
			},
		}
		if _, err := windows.SetInformationJobObject(
			job,
			windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)),
			uint32(unsafe.Sizeof(info)),
		); err != nil {
			_ = windows.CloseHandle(job)
			killJob.err = err
			return
		}
		killJob.handle = job
	})
	if killJob.err != nil {
		return killJob.err
	}
	// The child is alive and not yet waited for, so pid is still its own.
	process, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false,
		pid,
	)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(process) }()
	return windows.AssignProcessToJobObject(killJob.handle, process)
}
